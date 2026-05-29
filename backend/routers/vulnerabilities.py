import uuid
import base64
import threading
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from pydantic import BaseModel, Field, field_validator
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import func
from sqlalchemy.orm import joinedload

from core.database import get_db, SessionLocal
from core.audit import add_audit_log
from core.rbac import require_role, require_analyst
from models.models import User, Vulnerability, ScanTask, VulnStatusHistory, Asset
from services.engines.nuclei_engine import NucleiEngine
from services.engines.db_audit_engine import DbAuditEngine
from services.sla_checker import recalc_sla
from services.risk_scorer import calculate_risk_score, recalculate_all

router = APIRouter(tags=["vulnerabilities"])

VALID_STATUSES = {"discovered", "confirmed", "pending_fix", "fixing", "pending_verify", "verified", "failed_verify", "closed", "false_positive"}
VALID_TRANSITIONS = {
    "discovered": {"confirmed", "false_positive", "closed"},
    "confirmed": {"pending_fix", "fixing", "false_positive", "closed"},
    "pending_fix": {"fixing", "confirmed", "closed"},
    "fixing": {"pending_verify", "verified", "closed"},
    "pending_verify": {"verified", "failed_verify", "fixing"},
    "verified": {"closed"},
    "failed_verify": {"fixing", "confirmed"},
    "false_positive": {"closed"},
    "closed": {"discovered"},
}


class VulnCreate(BaseModel):
    title: str
    cve_id: str = ""
    cvss_score: float = 0.0
    severity: str = "info"
    description: str = ""
    affected_asset: Optional[str] = None
    remediation: str = ""
    reference: str = ""
    source: str = ""
    source_task_id: Optional[str] = None
    sla_deadline: Optional[str] = None
    sla_priority: str = "medium"
    risk_score: float = 0.0

    @field_validator("sla_deadline")
    @classmethod
    def validate_deadline(cls, v):
        if v is not None:
            try:
                datetime.fromisoformat(v)
            except (ValueError, TypeError):
                raise ValueError("sla_deadline must be ISO 8601 format")
        return v


VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


class VulnUpdate(BaseModel):
    assigned_to: Optional[str] = None
    title: Optional[str] = None
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    description: Optional[str] = None
    remediation: Optional[str] = None
    reference: Optional[str] = None
    notes: Optional[list] = None
    sla_priority: Optional[str] = None
    risk_score: Optional[float] = None

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v):
        if v is not None and v not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity. Must be one of: {VALID_SEVERITIES}")
        return v

    @field_validator("status")
    @classmethod
    def validate_status(cls, v):
        if v is not None and v not in VALID_STATUSES:
            raise ValueError(f"Invalid status. Must be one of: {VALID_STATUSES}")
        return v


class StatusUpdate(BaseModel):
    status: str
    comment: str = ""


class AssignUpdate(BaseModel):
    assigned_to: Optional[str] = None


def _vuln_to_dict(v: Vulnerability, include_history_count: bool = False) -> dict:
    d = {
        "id": v.id, "title": v.title, "cve_id": v.cve_id, "cvss_score": v.cvss_score,
        "severity": v.severity, "description": v.description, "affected_asset": v.affected_asset,
        "remediation": v.remediation, "reference": v.reference, "status": v.status,
        "assigned_to": v.assigned_to, "sla_deadline": v.sla_deadline.isoformat() if v.sla_deadline else None,
        "sla_priority": v.sla_priority, "risk_score": v.risk_score,
        "source": v.source, "source_task_id": v.source_task_id, "notes": v.notes,
        "created_at": v.created_at.isoformat() if v.created_at else None,
        "updated_at": v.updated_at.isoformat() if v.updated_at else None,
    }
    if include_history_count:
        d["status_history_count"] = len(v.status_history) if hasattr(v, 'status_history') else 0
    return d


def _find_duplicate(db: Session, data: dict) -> Vulnerability | None:
    if data.get("cve_id") and data.get("affected_asset"):
        return db.query(Vulnerability).filter(
            Vulnerability.cve_id == data["cve_id"],
            Vulnerability.affected_asset == data["affected_asset"],
        ).first()
    elif not data.get("cve_id") and data.get("title") and data.get("affected_asset"):
        q = db.query(Vulnerability).filter(
            Vulnerability.title == data["title"],
            Vulnerability.affected_asset == data["affected_asset"],
        )
        if data.get("source_task_id"):
            q = q.filter(Vulnerability.source_task_id == data["source_task_id"])
        return q.first()
    return None


def _reopen_if_closed(db: Session, vuln: Vulnerability, changed_by: str = ""):
    if vuln.status == "closed":
        history = VulnStatusHistory(
            vuln_id=vuln.id, from_status="closed", to_status="discovered",
            comment="已关闭漏洞再次发现，自动重新打开", changed_by=changed_by,
        )
        db.add(history)
        vuln.status = "discovered"


def _decrypt_credential(db: Session, credential_id: str):
    """解密认证凭据，返回 (username, password) 元组。"""
    from models.models import AuthCredential
    cred = db.query(AuthCredential).filter(AuthCredential.id == credential_id).first() if credential_id else None
    username = cred.username if cred else ""
    password = ""
    if cred and cred.password:
        try:
            from utils.crypto import decrypt
            password = decrypt(cred.password)
        except Exception:
            try:
                password = base64.b64decode(cred.password.encode()).decode()
            except Exception:
                pass
    return username, password


@router.get("")
def list_vulns(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None, status: Optional[str] = None,
    assigned_to: Optional[str] = None, search: Optional[str] = None, source: Optional[str] = None, db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    q = db.query(Vulnerability)
    if severity:
        if severity not in VALID_SEVERITIES:
            raise HTTPException(status_code=400, detail=f"Invalid severity. Must be one of: {VALID_SEVERITIES}")
        q = q.filter(func.lower(Vulnerability.severity) == severity.lower())
    if status:
        q = q.filter(Vulnerability.status == status)
    if assigned_to:
        q = q.filter(Vulnerability.assigned_to == assigned_to)
    if source:
        q = q.filter(Vulnerability.source.ilike(f"%{source}%"))
    if search:
        q = q.filter((Vulnerability.title.contains(search)) | (Vulnerability.cve_id.contains(search)))
    total = q.count()
    items = q.order_by(Vulnerability.created_at.desc()).offset((page - 1) * page_size).limit(page_size).options(joinedload(Vulnerability.status_history)).all()
    return {"items": [_vuln_to_dict(v, include_history_count=True) for v in items], "total": total, "page": page, "page_size": page_size}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_vuln(
    req: VulnCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    data = req.model_dump()
    if data.get("sla_deadline"):
        data["sla_deadline"] = datetime.fromisoformat(data["sla_deadline"])
    if data.get("affected_asset"):
        from models.models import Asset
        asset = db.query(Asset).filter(Asset.id == data["affected_asset"]).first()
        if not asset:
            asset = db.query(Asset).filter(Asset.ip_address == data["affected_asset"]).first()
            if asset:
                data["affected_asset"] = asset.id
            else:
                data["affected_asset"] = None
    dup = _find_duplicate(db, data)
    if dup:
        _reopen_if_closed(db, dup, changed_by=current_user.id)
        db.commit()
        db.refresh(dup)
        return _vuln_to_dict(dup)
    vuln = Vulnerability(**data, id=str(uuid.uuid4()))
    if not vuln.sla_deadline:
        recalc_sla(vuln)
    vuln.risk_score = calculate_risk_score(vuln, db)
    db.add(vuln)
    db.commit()
    db.refresh(vuln)
    add_audit_log(db, current_user.username, "create", "vulnerability", vuln.id, ip_address=request.client.host)
    return _vuln_to_dict(vuln)


@router.post("/recalculate", status_code=status.HTTP_200_OK)
def recalc_all_risks(db: Session = Depends(get_db), _: User = Depends(require_analyst())):
    recalculate_all(db)
    return {"status": "ok", "message": "All risk scores recalculated"}


@router.get("/top-risks")
def top_risks(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db), _u: User = Depends(require_role("viewer"))):
    vulns = db.query(Vulnerability).order_by(Vulnerability.risk_score.desc()).limit(limit).all()
    return [_vuln_to_dict(v) for v in vulns]


@router.get("/stats")
def vuln_stats(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    sev = db.query(Vulnerability.severity, func.count(Vulnerability.id)).group_by(Vulnerability.severity).all()
    stat = db.query(Vulnerability.status, func.count(Vulnerability.id)).group_by(Vulnerability.status).all()
    return {"by_severity": {r[0]: r[1] for r in sev}, "by_status": {r[0]: r[1] for r in stat}}


@router.get("/sla")
def vuln_sla(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    now = datetime.now(_BJT)
    vulns = db.query(Vulnerability).filter(
        Vulnerability.status.in_(["open", "confirmed", "fixing"]),
        Vulnerability.sla_deadline != None,
    ).all()
    result = []
    for v in vulns:
        remaining = (v.sla_deadline.replace(tzinfo=timezone.utc) - now).total_seconds() / 3600
        result.append({"id": v.id, "title": v.title, "severity": v.severity, "sla_deadline": v.sla_deadline.isoformat(), "hours_remaining": round(remaining, 1)})
    return result


@router.get("/sla-breached")
def vuln_sla_breached(
    sla_priority: Optional[str] = None,
    db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    now = datetime.now(_BJT)
    q = db.query(Vulnerability).filter(
        Vulnerability.status.in_(["open", "confirmed", "fixing"]),
        Vulnerability.sla_deadline != None,
        Vulnerability.sla_deadline < now,
    )
    if sla_priority:
        q = q.filter(Vulnerability.sla_priority == sla_priority)
    return [_vuln_to_dict(v) for v in q.all()]


class VulnScanRequest(BaseModel):
    target: str = Field(min_length=1)
    target_type: str = "host"
    scan_types: list[str] = ["port", "vuln"]
    cve_ids: list[str] = []
    cve_id: str = ""
    vuln_name: str = ""
    db_type: str = ""
    credential_id: str = ""
    ports: str = ""
    name: str = ""

    @field_validator("target")
    @classmethod
    def check_target(cls, v):
        from core.validators import validate_target
        if not validate_target(v):
            raise ValueError("Invalid target format")
        return v.strip()

    @field_validator("name")
    @classmethod
    def sanitize_name(cls, v):
        from core.validators import sanitize_string
        return sanitize_string(v)


@router.post("/scan", status_code=status.HTTP_201_CREATED)
def start_vuln_scan(
    req: VulnScanRequest, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    if not req.target.strip():
        raise HTTPException(status_code=400, detail="Target is required")
    task_name = req.name or f"{req.target_type} scan - {req.target}"
    task = ScanTask(
        id=str(uuid.uuid4()), name=task_name, target=req.target.strip(),
        scan_type=req.target_type, engine=req.target_type,
        cve_id=req.cve_id, vuln_name=req.vuln_name,
        db_type=req.db_type,
        credential_id=req.credential_id,
        status="running", progress=0, created_by=current_user.id,
        started_at=datetime.now(_BJT),
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    add_audit_log(db, current_user.username, "create", "scan_task", task.id, ip_address=request.client.host)
    threading.Thread(target=_run_scan_task, args=(task.id, req.scan_types, req.cve_ids), daemon=True).start()
    return {"task_id": task.id, "status": "running", "target": task.target}


@router.get("/scan/{task_id}")
def get_scan_status(task_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    task = db.query(ScanTask).filter(ScanTask.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return {
        "task_id": task.id, "name": task.name, "target": task.target,
        "status": task.status, "progress": task.progress,
        "result_summary": task.result_summary,
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
    }


@router.get("/{vuln_id}")
def get_vuln(vuln_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return _vuln_to_dict(vuln)


@router.put("/{vuln_id}")
def update_vuln(
    vuln_id: str, req: VulnUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    for k, v in req.model_dump(exclude_unset=True).items():
        setattr(vuln, k, v)
    if "severity" in req.model_dump(exclude_unset=True) or "sla_priority" in req.model_dump(exclude_unset=True):
        recalc_sla(vuln, new_severity=req.severity, new_priority=req.sla_priority)
    vuln.risk_score = calculate_risk_score(vuln, db)
    db.commit()
    db.refresh(vuln)
    add_audit_log(db, current_user.username, "update", "vulnerability", vuln.id, ip_address=request.client.host)
    return _vuln_to_dict(vuln)


@router.delete("/{vuln_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_vuln(
    vuln_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    db.delete(vuln)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "vulnerability", vuln_id, ip_address=request.client.host)


@router.post("/batch-delete", status_code=status.HTTP_200_OK)


@router.get("/{vuln_id}/notes")
def get_vuln_notes(
    vuln_id: str, db: Session = Depends(get_db),
    _: User = Depends(require_role("viewer")),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return {"notes": vuln.notes or []}


@router.post("/{vuln_id}/notes")
def add_vuln_note(
    vuln_id: str, body: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    notes = vuln.notes or []
    notes.append({"text": body.get("note", ""), "added_at": datetime.now(_BJT).isoformat(), "user": current_user.username})
    vuln.notes = notes
    db.commit()
    add_audit_log(db, current_user.username, "add_note", "vulnerability", vuln.id, ip_address=request.client.host)
    return {"notes": notes}

def batch_delete_vulns(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    """批量删除漏洞"""
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    deleted = db.query(Vulnerability).filter(Vulnerability.id.in_(ids)).delete(synchronize_session=False)
    db.commit()
    add_audit_log(db, current_user.username, "batch_delete", "vulnerability", f"batch({len(ids)} items)",
                  detail={"deleted": deleted}, ip_address=request.client.host)
    return {"deleted": deleted}

def update_status(
    vuln_id: str, req: StatusUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    if req.status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of: {VALID_STATUSES}")
    if req.status == vuln.status:
        return _vuln_to_dict(vuln)
    allowed = VALID_TRANSITIONS.get(vuln.status, set())
    if req.status not in allowed:
        allowed_str = ', '.join(sorted(allowed)) if allowed else 'none'
        raise HTTPException(status_code=400,
            detail=f"Invalid transition: {vuln.status} -> {req.status}. Allowed: {allowed_str}")
    if not (vuln.status == "discovered" and req.status == "confirmed"):
        if not req.comment.strip():
            raise HTTPException(status_code=400, detail="comment is required for this transition")
    old_status = vuln.status
    vuln.status = req.status
    if req.status in ("closed", "verified"):
        vuln.sla_deadline = None
    history = VulnStatusHistory(
        vuln_id=vuln.id, from_status=old_status, to_status=req.status,
        comment=req.comment, changed_by=current_user.id,
    )
    db.add(history)
    db.commit()
    add_audit_log(db, current_user.username, "status_change", "vulnerability", vuln.id,
                  detail={"from": old_status, "to": req.status}, ip_address=request.client.host)
    return _vuln_to_dict(vuln)


@router.get("/{vuln_id}/history")
def get_vuln_history(
    vuln_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    records = db.query(VulnStatusHistory).filter(VulnStatusHistory.vuln_id == vuln_id).order_by(VulnStatusHistory.changed_at.desc()).all()
    return [{
        "id": r.id, "from_status": r.from_status, "to_status": r.to_status,
        "comment": r.comment, "changed_by": r.changed_by,
        "changed_at": r.changed_at.isoformat() if r.changed_at else None,
    } for r in records]


@router.patch("/{vuln_id}/assign")
def assign_vuln(
    vuln_id: str, req: AssignUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    vuln.assigned_to = req.assigned_to
    if req.assigned_to:
        user = db.query(User).filter(User.id == req.assigned_to).first()
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
    else:
        user = None
    db.commit()
    add_audit_log(db, current_user.username, "assign", "vulnerability", vuln.id, detail={"assigned_to": req.assigned_to}, ip_address=request.client.host)
    return _vuln_to_dict(vuln)


def _run_scan_task(task_id: str, scan_types: list = None, cve_ids: list = None):
    db = SessionLocal()
    try:
        task = db.query(ScanTask).filter(ScanTask.id == task_id).first()
        if not task:
            return
        task.status = "running"
        task.progress = 10
        db.commit()

        scan_types = scan_types or ["port", "vuln"]
        findings = []

        if task.scan_type == "database":
            if "db_audit" in scan_types:
                db_username, db_password = _decrypt_credential(db, task.credential_id)
                engine = DbAuditEngine()
                result = engine.scan_database(task.target, task.db_type, db_username, db_password, task.ports)
                findings.extend(result.get("findings", []))
        elif task.scan_type == "web":
            if "vuln" in scan_types:
                engine = NucleiEngine()
                if engine.is_available():
                    cve_id_str = ",".join(cve_ids) if cve_ids else task.cve_id
                    result = engine.scan(task.target, "cves", task.ports, cve_id=cve_id_str, vuln_name=task.vuln_name)
                    findings.extend(result.get("findings", []))
                else:
                    findings.append({"host": task.target, "type": "vulnerability", "severity": "info",
                        "title": "Nuclei 未安装", "description": "Web 漏洞扫描需要 nuclei 引擎", "state": "info"})
        else:
            if "port" in scan_types:
                findings.extend(_host_scan(task.target, task.ports))
            if "vuln" in scan_types:
                nmap_eng = NucleiEngine()
                if nmap_eng.is_available():
                    cve_id_str = ",".join(cve_ids) if cve_ids else task.cve_id
                    if cve_id_str or task.vuln_name:
                        result = nmap_eng.scan(task.target, "cves", task.ports, cve_id=cve_id_str, vuln_name=task.vuln_name)
                        findings.extend(result.get("findings", []))
                    else:
                        result = nmap_eng.scan(task.target, "cves", task.ports)
                        findings.extend(result.get("findings", []))
                else:
                    if cve_ids or task.cve_id:
                        findings.append({"host": task.target, "type": "vulnerability", "severity": "info",
                            "title": "Nuclei 未安装", "description": "CVE 漏洞扫描需要 nuclei 引擎", "state": "info"})

            if "db_audit" in scan_types:
                db_username, db_password = _decrypt_credential(db, task.credential_id)
                db_eng = DbAuditEngine()
                result = db_eng.scan_database(task.target, task.db_type, db_username, db_password, task.ports)
                findings.extend(result.get("findings", []))

        task.progress = 80
        db.commit()

        for f in findings:
            host = f.get("host", task.target)
            # Resolve asset ID from IP address
            asset_obj = db.query(Asset).filter(Asset.ip_address == host).first() if host else None
            vuln_data = {
                "title": f.get("title", "Unknown"),
                "cve_id": f.get("cve_id", ""),
                "cvss_score": float(f.get("cvss_score", 0) or 0),
                "severity": f.get("severity", "info"),
                "description": f.get("description", ""),
                "remediation": f.get("remediation", ""),
                "reference": f.get("evidence", f.get("reference", "")),
                "source": f"scan:{task.engine}",
                "source_task_id": task.id,
                "status": "discovered",
                "affected_asset": asset_obj.id if asset_obj else None,
            }
            dup = _find_duplicate(db, vuln_data)
            if dup:
                _reopen_if_closed(db, dup)
                continue
            vuln = Vulnerability(id=str(uuid.uuid4()), **vuln_data)
            db.add(vuln)

        task.progress = 100
        task.status = "completed"
        task.completed_at = datetime.now(_BJT)
        summary = {"total": len(findings)}
        for sev in ("critical", "high", "medium", "low", "info"):
            summary[sev] = sum(1 for f in findings if f.get("severity") == sev)
        task.result_summary = summary
        db.commit()
    except Exception as e:
        task = db.query(ScanTask).filter(ScanTask.id == task_id).first()
        if task:
            task.status = "failed"
            task.completed_at = datetime.now(_BJT)
            task.result_summary = {"error": str(e)}
            db.commit()
    finally:
        db.close()


def _host_scan(target: str, ports: str) -> list:
    import subprocess
    findings = []
    try:
        result = subprocess.run(["which", "nmap"], capture_output=True, timeout=5)
        has_nmap = result.returncode == 0
    except Exception:
        has_nmap = False

    if has_nmap:
        try:
            cmd = ["nmap", "-sV", "-T4", "--top-ports", "100", "-oX", "-"]
            if ports:
                cmd.extend(["-p", ports])
            cmd.append(target)
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if "open" in r.stdout:
                import re
                ports_found = re.findall(r'<port protocol="(tcp|udp)" portid="(\d+)">.*?<state state="(\w+)".*?(?:<service name="([^"]+)")?', r.stdout, re.DOTALL)
                for proto, port, state, service in ports_found:
                    if state != "open":
                        continue
                    findings.append({"host": target, "type": "port", "severity": "info",
                        "title": f"Open port {port}/{proto}",
                        "description": f"Service: {service or 'unknown'} on {proto}/{port}",
                        "evidence": f"{proto}://{target}:{port}", "state": "open"})
        except Exception:
            pass
    return findings



