"""修复建议路由 — 修复项列表、创建/更新、验证与批量删除"""

import json
import uuid
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import func

from core.database import get_db
from core.rbac import require_role
from core.audit import add_audit_log
from models.models import User, Remediation

router = APIRouter(tags=["remediations"])


class RemediationCreate(BaseModel):
    cve_id: str = ""
    vuln_type: str = ""
    fix_type: str = ""
    title: str = ""
    description: str = ""
    steps: list[str] = []
    severity: str = "all"


class RemediationUpdate(BaseModel):
    cve_id: Optional[str] = None
    vuln_type: Optional[str] = None
    fix_type: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    steps: Optional[list[str]] = None
    severity: Optional[str] = None


def _to_dict(r: Remediation) -> dict:
    return {
        "id": r.id, "cve_id": r.cve_id, "vuln_type": r.vuln_type,
        "fix_type": r.fix_type, "title": r.title, "description": r.description,
        "steps": json.loads(r.steps) if r.steps else [],
        "severity": r.severity, "verified": r.verified,
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


@router.get("")
def list_remediations(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    cve_id: Optional[str] = None, vuln_type: Optional[str] = None,
    fix_type: Optional[str] = None, severity: Optional[str] = None,
    db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    q = db.query(Remediation)
    if cve_id:
        q = q.filter(Remediation.cve_id == cve_id)
    if vuln_type:
        q = q.filter(Remediation.vuln_type == vuln_type)
    if fix_type:
        q = q.filter(Remediation.fix_type == fix_type)
    if severity:
        q = q.filter(Remediation.severity.in_([severity, "all"]))
    total = q.count()
    items = q.order_by(Remediation.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_to_dict(r) for r in items], "total": total, "page": page, "page_size": page_size}


@router.get("/stats")
def remediation_stats(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    total = db.query(func.count(Remediation.id)).scalar() or 0
    verified = db.query(func.count(Remediation.id)).filter(Remediation.verified == True).scalar() or 0
    pending = total - verified
    by_vuln_type = db.query(Remediation.vuln_type, func.count(Remediation.id)).group_by(Remediation.vuln_type).all()
    by_fix_type = db.query(Remediation.fix_type, func.count(Remediation.id)).group_by(Remediation.fix_type).all()
    return {
        "total": total, "verified": verified, "pending": pending, "failed": 0,
        "by_vuln_type": {r[0]: r[1] for r in by_vuln_type},
        "by_fix_type": {r[0]: r[1] for r in by_fix_type},
    }


@router.get("/lookup")
def lookup_remediations(
    cve_id: str = Query(...),
    db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    items = db.query(Remediation).filter(
        (Remediation.cve_id == cve_id) | (Remediation.cve_id == "")
    ).order_by(Remediation.verified.desc(), Remediation.created_at.desc()).all()
    return {"items": [_to_dict(r) for r in items]}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_remediation(
    req: RemediationCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    data = req.model_dump()
    data["steps"] = json.dumps(data.get("steps", []), ensure_ascii=False)
    r = Remediation(id=str(uuid.uuid4()), created_by=current_user.id, **data)
    db.add(r)
    db.commit()
    db.refresh(r)
    add_audit_log(db, current_user.username, "create", "remediation", r.id, ip_address=request.client.host)
    return _to_dict(r)


@router.get("/{remediation_id}")
def get_remediation(remediation_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    r = db.query(Remediation).filter(Remediation.id == remediation_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Remediation not found")
    return _to_dict(r)


@router.put("/{remediation_id}")
def update_remediation(
    remediation_id: str, req: RemediationUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    r = db.query(Remediation).filter(Remediation.id == remediation_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Remediation not found")
    for k, v in req.model_dump(exclude_unset=True).items():
        if k == "steps":
            v = json.dumps(v, ensure_ascii=False)
        setattr(r, k, v)
    db.commit()
    db.refresh(r)
    add_audit_log(db, current_user.username, "update", "remediation", r.id, ip_address=request.client.host)
    return _to_dict(r)


@router.delete("/{remediation_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_remediation(
    remediation_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    r = db.query(Remediation).filter(Remediation.id == remediation_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Remediation not found")
    db.delete(r)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "remediation", remediation_id, ip_address=request.client.host)


@router.post("/batch-delete", status_code=status.HTTP_200_OK)
def batch_delete_remediations(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    deleted = db.query(Remediation).filter(Remediation.id.in_(ids)).delete(synchronize_session=False)
    db.commit()
    add_audit_log(db, current_user.username, "batch_delete", "remediation", f"batch({len(ids)} items)",
                  detail={"deleted": deleted}, ip_address=request.client.host)
    return {"deleted": deleted}

@router.patch("/{remediation_id}/verify")
def toggle_verify(
    remediation_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    r = db.query(Remediation).filter(Remediation.id == remediation_id).first()
    if not r:
        raise HTTPException(status_code=404, detail="Remediation not found")
    r.verified = not r.verified
    db.commit()
    db.refresh(r)
    add_audit_log(db, current_user.username, "verify" if r.verified else "unverify", "remediation", r.id, ip_address=request.client.host)
    return _to_dict(r)
