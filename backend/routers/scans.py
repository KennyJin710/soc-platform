import uuid
import logging
logger = logging.getLogger(__name__)
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
import asyncio
import json
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import text

from core.database import get_db
from core.rbac import require_role, require_analyst, require_admin
from core.audit import add_audit_log
from models.models import User, ScanTask, ScanResult, Vulnerability, ScanTemplate, CronSchedule, DiffReport, ScanStage

router = APIRouter(tags=["scans"])


from pydantic import BaseModel, Field, field_validator
from core.validators import sanitize_string, validate_target


def _get_engine_names():
    try:
        from services.engines import ALL_ENGINES
        return [e.name for e in ALL_ENGINES]
    except Exception:
        return ["nmap", "web"]


VALID_ENGINES = _get_engine_names()
VALID_SCAN_TYPES = {"quick", "full", "custom", "port", "vuln", "cves", "web", "web_full", "database", "single", "auth_scan"}


class ScanCreate(BaseModel):
    name: str = Field(min_length=1)
    target: str = Field(min_length=1)
    scan_type: Optional[str] = "quick"
    ports: str = ""
    exclude_ports: str = ""          # 排除端口，如：22,3306,6379
    strategy: str = ""
    engine: str = "nmap"
    cve_id: str = ""
    vuln_name: str = ""
    db_type: str = ""
    credential_id: str = ""
    mode: Optional[str] = "discovery"  # discovery / assessment / penetration / single
    environment_type: Optional[str] = ""   # store / office / idc / web
    stages: Optional[list] = None            # custom pipeline stages

    @field_validator("name")
    @classmethod
    def sanitize_name(cls, v):
        return sanitize_string(v)

    @field_validator("target")
    @classmethod
    def check_target(cls, v):
        if not validate_target(v):
            raise ValueError("Invalid target format")
        return v.strip()

    @field_validator("engine")
    @classmethod
    def check_engine(cls, v):
        if v not in VALID_ENGINES:
            raise ValueError(f"Invalid engine, must be one of: {VALID_ENGINES}")
        return v

    @field_validator("mode", mode="before")
    @classmethod
    def check_mode(cls, v):
        if v is None or v == '':
            return "discovery"
        if v not in ("discovery", "assessment", "penetration", "single"):
            raise ValueError("mode must be one of: discovery, assessment, penetration, single")
        return v

    @field_validator("scan_type")
    @classmethod
    def check_scan_type(cls, v):
        if v not in VALID_SCAN_TYPES:
            raise ValueError(f"Invalid scan_type. Must be one of: {VALID_SCAN_TYPES}")
        return v


class BatchScanCreate(BaseModel):
    """P1-4: 批量扫描请求 — target 允许多行/逗号分隔，后端自行解析"""
    name: str = Field(min_length=1)
    target: str = Field(min_length=1)
    scan_type: Optional[str] = "quick"
    ports: str = ""
    exclude_ports: str = ""
    engine: str = "nmap"

    @field_validator("name")
    @classmethod
    def sanitize_name(cls, v):
        return sanitize_string(v)

    @field_validator("engine")
    @classmethod
    def check_engine(cls, v):
        if v not in VALID_ENGINES:
            raise ValueError(f"Invalid engine, must be one of: {VALID_ENGINES}")
        return v


class ScanUpdate(BaseModel):
    name: Optional[str] = None
    target: Optional[str] = None
    scan_type: Optional[str] = None
    ports: Optional[str] = None
    strategy: Optional[str] = None


def _task_to_dict(t: ScanTask) -> dict:
    result_summary = t.result_summary or {}
    return {
        "id": t.id, "name": t.name, "target": t.target, "scan_type": t.scan_type,
        "ports": t.ports, "exclude_ports": getattr(t, "exclude_ports", ""),
        "strategy": t.strategy, "status": t.status,
        "progress": t.progress, "engine": t.engine,
        "cve_id": t.cve_id, "vuln_name": t.vuln_name,
        "db_type": t.db_type, "credential_id": t.credential_id,
        "started_at": t.started_at.isoformat() if t.started_at else None,
        "completed_at": t.completed_at.isoformat() if t.completed_at else None,
        "result_summary": result_summary, "created_by": t.created_by, "schedule": t.schedule,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "error": result_summary.get("error", ""),  # P0-3: 失败原因
        "mode": getattr(t, "mode", "discovery"),
        "environment_type": getattr(t, "environment_type", ""),
        "stages": [{
            "id": s.id, "name": s.name, "engine": s.engine, "order": s.order,
            "status": s.status, "progress": s.progress,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            "result_summary": s.result_summary, "error": s.error,
        } for s in getattr(t, "stages", [])] if hasattr(t, "stages") else [],
    }


@router.get("")
def list_scans(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None, db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    q = db.query(ScanTask)
    if status:
        q = q.filter(ScanTask.status == status)
    total = q.count()
    items = q.order_by(ScanTask.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_task_to_dict(t) for t in items], "total": total, "page": page, "page_size": page_size}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_scan(
    req: ScanCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    task_data = req.model_dump(exclude={"stages"})
    # web scan_type 强制走单引擎模式
    if task_data.get("scan_type") == "web":
        task_data["mode"] = "single"
    task = ScanTask(**task_data, id=str(uuid.uuid4()), created_by=current_user.id)
    db.add(task)
    db.flush()

    # Create pipeline stages for all modes (including discovery)
    if req.mode and not req.stages:
        from tasks.scan_tasks import _create_stages_from_mode
        _create_stages_from_mode(db, task)
    elif req.mode and req.stages:
        for idx, stage_def in enumerate(req.stages):
            stage = ScanStage(
                id=str(uuid.uuid4()),
                task_id=task.id,
                order=idx,
                name=stage_def.get("name", f"stage_{idx}"),
                engine=stage_def.get("engine", "nmap"),
                config=stage_def.get("config", {}),
            )
            db.add(stage)

    db.commit()
    db.refresh(task)
    add_audit_log(db, current_user.username, "create", "scan_task", task.id, ip_address=request.client.host)
    # Auto-start scan after creation
    try:
        task.status = "queued"
        db.commit()
        from services.scan_engine import start_scan
        start_scan(task.id)
    except Exception as e:
        logger.warning(f"Auto-start failed for scan {task.id}: {e}")
        task.status = "pending"
        db.commit()
    return _task_to_dict(task)


@router.post("/batch", status_code=status.HTTP_201_CREATED)
def create_batch_scan(
    req: BatchScanCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    """P1-4: 批量扫描 — 支持多目标（逗号/换行/空格分隔），自动拆分为多个任务"""
    import re
    raw_targets = re.split(r'[\s,\n\r]+', req.target.strip())
    targets = [t.strip() for t in raw_targets if t.strip() and validate_target(t)]
    if not targets:
        raise HTTPException(status_code=400, detail="No valid targets found")
    if len(targets) > 100:
        raise HTTPException(status_code=400, detail="Too many targets, max 100 per batch")

    created = []
    for idx, target in enumerate(targets):
        task_data = req.model_dump(exclude={"stages", "target", "name"})
        if not task_data.get("mode"):
            task_data["mode"] = "discovery"
        task = ScanTask(
            **task_data, id=str(uuid.uuid4()), target=target,
            name=f"{req.name} [{idx+1}/{len(targets)}]",
            created_by=current_user.id,
        )
        db.add(task)
        created.append(task)
    db.commit()
    for t in created:
        db.refresh(t)
    add_audit_log(db, current_user.username, "create", "scan_task", f"batch:{len(created)}",
                 ip_address=request.client.host)
    return {"items": [_task_to_dict(t) for t in created], "total": len(created)}


@router.get("/{scan_id}/score")
def get_scan_score(
    scan_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    """P1-5: 扫描结果安全评分 — 综合评分 + 严重程度分级统计"""
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")

    from models.models import Vulnerability

    vulns = db.query(Vulnerability).filter(Vulnerability.source_task_id == scan_id).all()
    stats = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in vulns:
        severity = (v.severity or "info").lower()
        if severity == "critical":
            stats["critical"] += 1
        elif severity == "high":
            stats["high"] += 1
        elif severity == "medium":
            stats["medium"] += 1
        elif severity == "low":
            stats["low"] += 1
        else:
            stats["info"] += 1

    total_vulns = sum(stats.values())
    score = max(0, 100 - (stats["critical"] * 25 + stats["high"] * 10 + stats["medium"] * 3 + stats["low"] * 1))
    risk_level = "low" if score >= 80 else "medium" if score >= 60 else "high"

    return {
        "scan_id": scan_id, "overall_score": score, "risk_level": risk_level,
        "statistics": stats, "total_vulns": total_vulns,
        "fix_required_count": stats["critical"] + stats["high"],
        "fix_suggested_count": stats["medium"] + stats["low"],
    }


# Target type → suitable engine types mapping
_TARGET_TYPE_ENGINES = {
    "ip": ["network", "vulnerability", "authenticated"],
    "cidr": ["network", "vulnerability", "authenticated"],
    "domain": ["network", "web", "vulnerability"],
    "url": ["web", "vulnerability", "injection"],
}


def _detect_target_type(target: str) -> str:
    """Detect if target is IP, CIDR, domain, or URL."""
    import re
    t = target.strip().split(",")[0].strip().split()[0]  # first target only
    if re.match(r"^https?://", t, re.I):
        return "url"
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$", t):
        return "cidr"
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", t):
        return "ip"
    return "domain"  # domain, hostname, or FQDN


@router.get("/engines")
def list_engines(target: Optional[str] = None, _: User = Depends(require_role("viewer"))):
    from services.engines import ALL_ENGINES
    items = []
    for engine_cls in ALL_ENGINES:
        try:
            instance = engine_cls()
            available = instance.is_available()
        except Exception:
            available = False
        items.append({"id": engine_cls.name, "name": engine_cls.name.title(), "description": engine_cls.description, "type": engine_cls.engine_type, "available": available})

    # P0-1: Filter engines by target type when target is provided
    if target:
        target_type = _detect_target_type(target)
        allowed_types = _TARGET_TYPE_ENGINES.get(target_type, [])
        filtered = [e for e in items if e["type"] in allowed_types]
        return {
            "items": filtered,
            "all": items,
            "target_type": target_type,
            "recommended": filtered[0]["id"] if filtered else items[0]["id"],
        }
    return items


STRATEGIES = {
    "nmap": [
        {"id": "quick", "name": "快速扫描 (Top 100)", "description": "常用端口快速扫描"},
        {"id": "full", "name": "全端口扫描", "description": "1-65535 全端口扫描"},
        {"id": "service", "name": "服务识别", "description": "服务版本详细识别"},
        {"id": "custom", "name": "自定义", "description": "用户指定端口范围"},
    ],
    "nuclei": [
        {"id": "cves", "name": "CVE漏洞扫描", "description": "已知CVE漏洞检测"},
        {"id": "exact_cve", "name": "精确CVE扫描", "description": "指定CVE ID精确扫描"},
        {"id": "vuln_name", "name": "漏洞名称扫描", "description": "按漏洞名称关键词扫描"},
        {"id": "misconfig", "name": "配置审计", "description": "配置错误检测"},
        {"id": "exposed", "name": "暴露面检测", "description": "敏感信息暴露检测"},
        {"id": "panels", "name": "管理面板", "description": "登录/管理面板检测"},
        {"id": "tokens", "name": "令牌检测", "description": "API密钥和令牌检测"},
        {"id": "full", "name": "全模板扫描", "description": "所有模板全面扫描"},
    ],
    "database": [
        {"id": "mysql", "name": "MySQL扫描", "description": "MySQL弱口令和配置审计"},
        {"id": "postgresql", "name": "PostgreSQL扫描", "description": "PostgreSQL弱口令和配置审计"},
        {"id": "mssql", "name": "MS SQL扫描", "description": "MS SQL Server弱口令和配置审计"},
        {"id": "redis", "name": "Redis扫描", "description": "Redis安全配置检查"},
        {"id": "mongodb", "name": "MongoDB扫描", "description": "MongoDB访问控制检查"},
    ],
    "zap": [
        {"id": "baseline", "name": "基线扫描", "description": "被动+主动基线扫描"},
        {"id": "full", "name": "完全扫描", "description": "完全主动扫描"},
        {"id": "ajax", "name": "Ajax爬虫", "description": "Ajax爬虫+扫描"},
        {"id": "passive", "name": "被动扫描", "description": "仅被动扫描"},
    ],
    "sqlmap": [
        {"id": "quick", "name": "快速检测", "description": "Level 1, Risk 1"},
        {"id": "full", "name": "全面测试", "description": "Level 5, Risk 3"},
        {"id": "risk1", "name": "风险级别1", "description": "Level 3, Risk 1"},
        {"id": "risk2", "name": "风险级别2", "description": "Level 3, Risk 2"},
        {"id": "risk3", "name": "风险级别3", "description": "Level 3, Risk 3"},
    ],
    "trivy": [
        {"id": "image", "name": "镜像扫描", "description": "扫描容器镜像"},
        {"id": "fs", "name": "文件系统", "description": "扫描本地文件系统"},
    ],
    "web": [
        {"id": "full", "name": "全面检测", "description": "安全头+CORS+Cookie+信息泄露+目录枚举+技术栈"},
        {"id": "headers", "name": "安全响应头", "description": "HTTP安全头检测"},
        {"id": "cors", "name": "CORS检测", "description": "跨域资源共享配置检测"},
        {"id": "cookies", "name": "Cookie安全", "description": "Cookie安全属性检测"},
        {"id": "info", "name": "信息泄露", "description": "敏感路径和文件探测"},
        {"id": "dir", "name": "目录枚举", "description": "常见目录和文件探测"},
        {"id": "tech", "name": "技术栈识别", "description": "识别Web应用使用的技术栈"},
    ],
    "db_audit": [
        {"id": "full", "name": "全面审计", "description": "MySQL/PostgreSQL/MSSQL/Redis/MongoDB安全审计"},
        {"id": "mysql", "name": "MySQL审计", "description": "MySQL安全配置检查"},
        {"id": "postgresql", "name": "PostgreSQL审计", "description": "PostgreSQL安全配置检查"},
        {"id": "redis", "name": "Redis审计", "description": "Redis安全配置检查"},
        {"id": "mssql", "name": "MSSQL审计", "description": "MS SQL Server安全配置检查"},
        {"id": "mongodb", "name": "MongoDB审计", "description": "MongoDB访问控制检查"},
    ],
    "auth_scan": [
        {"id": "ssh", "name": "SSH认证扫描", "description": "SSH凭据验证与系统信息收集"},
        {"id": "winrm", "name": "WinRM认证扫描", "description": "WinRM凭据验证与系统信息收集"},
        {"id": "snmp", "name": "SNMP认证扫描", "description": "SNMP community验证与设备信息收集"},
    ],
}


@router.get("/strategies")
def list_strategies(engine: str = "nmap", _: User = Depends(require_role("viewer"))):
    return STRATEGIES.get(engine, [])


class TemplateCreate(BaseModel):
    name: str = Field(min_length=1)
    description: str = ""

    @field_validator("name", "description")
    @classmethod
    def sanitize_fields(cls, v):
        return sanitize_string(v)
    engine: str = "nmap"
    scan_type: str = "quick"
    ports: str = ""
    strategy: str = ""
    config: str = "{}"


class TemplateUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    engine: Optional[str] = None
    scan_type: Optional[str] = None
    ports: Optional[str] = None
    strategy: Optional[str] = None
    config: Optional[str] = None


def _template_to_dict(t: ScanTemplate) -> dict:
    return {
        "id": t.id, "name": t.name, "description": t.description,
        "engine": t.engine, "scan_type": t.scan_type, "ports": t.ports,
        "strategy": t.strategy, "config": t.config,
        "is_builtin": t.is_builtin, "created_by": t.created_by,
        "created_at": t.created_at.isoformat() if t.created_at else None,
    }


@router.get("/templates")
def list_templates(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    items = db.query(ScanTemplate).order_by(ScanTemplate.created_at.desc()).all()
    return {"items": [_template_to_dict(t) for t in items]}


@router.post("/templates", status_code=status.HTTP_201_CREATED)
def create_template(
    req: TemplateCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    t = ScanTemplate(
        id=str(uuid.uuid4()), name=req.name, description=req.description,
        engine=req.engine, scan_type=req.scan_type, ports=req.ports,
        strategy=req.strategy, config=req.config, created_by=current_user.id,
    )
    db.add(t)
    db.commit()
    db.refresh(t)
    add_audit_log(db, current_user.username, "create", "scan_template", t.id, ip_address=request.client.host)
    return _template_to_dict(t)


@router.put("/templates/{template_id}")
def update_template(
    template_id: str, req: TemplateUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    t = db.query(ScanTemplate).filter(ScanTemplate.id == template_id).first()
    if not t:
        raise HTTPException(status_code=404, detail="Template not found")
    for k, v in req.model_dump(exclude_unset=True).items():
        setattr(t, k, v)
    db.commit()
    db.refresh(t)
    add_audit_log(db, current_user.username, "update", "scan_template", t.id, ip_address=request.client.host)
    return _template_to_dict(t)


@router.delete("/templates/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_template(
    template_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    t = db.query(ScanTemplate).filter(ScanTemplate.id == template_id).first()
    if not t:
        raise HTTPException(status_code=404, detail="Template not found")
    if t.is_builtin:
        raise HTTPException(status_code=400, detail="Cannot delete builtin template")
    db.delete(t)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "scan_template", template_id, ip_address=request.client.host)


@router.post("/start")
@router.post("/{scan_id}/start")
def start_scan_by_id(
    scan_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    if task.status in ("running", "queued"):
        raise HTTPException(status_code=409, detail=f"Scan is {task.status}, cannot start again")
    task.status = "queued"
    task.progress = 0
    db.commit()
    from services.scan_engine import start_scan
    start_scan(task.id)
    add_audit_log(db, current_user.username, "start", "scan_task", task.id, ip_address=request.client.host)
    return _task_to_dict(task)

def start_scan_endpoint(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    scan_id = req.get("scan_id") or req.get("id", "")
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    if task.status in ("running", "queued"):
        raise HTTPException(status_code=409, detail=f"Scan is {task.status}, cannot start again")
    task.status = "queued"
    task.progress = 0
    db.commit()
    from services.scan_engine import start_scan
    start_scan(task.id)
    add_audit_log(db, current_user.username, "start", "scan_task", task.id, ip_address=request.client.host)
    return _task_to_dict(task)


@router.post("/cancel")
@router.post("/{scan_id}/cancel")
def cancel_scan_by_id(
    scan_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    task.status = "cancelled"
    task.completed_at = datetime.now(_BJT)
    db.commit()
    add_audit_log(db, current_user.username, "cancel", "scan_task", task.id, ip_address=request.client.host)
    return _task_to_dict(task)

def cancel_scan(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    scan_id = req.get("scan_id") or req.get("id", "")
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    task.status = "cancelled"
    task.completed_at = datetime.now(_BJT)
    db.commit()
    from services.scan_engine import stop_scan
    stop_scan(task.id)
    add_audit_log(db, current_user.username, "cancel", "scan_task", task.id, ip_address=request.client.host)
    return _task_to_dict(task)


def _schedule_to_dict(s: CronSchedule) -> dict:
    return {
        "id": s.id, "name": s.name, "scan_template_id": s.scan_template_id,
        "target": s.target, "engine": s.engine, "scan_type": s.scan_type,
        "cron_expr": s.cron_expr, "enabled": s.enabled,
        "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
        "next_run_at": s.next_run_at.isoformat() if s.next_run_at else None,
        "created_by": s.created_by,
        "created_at": s.created_at.isoformat() if s.created_at else None,
    }


class ScheduleCreate(BaseModel):
    name: str = Field(min_length=1, description="计划名称")
    scan_template_id: Optional[str] = None
    target: str = Field(min_length=1, description="扫描目标")
    engine: str = Field(default="nmap", description="扫描引擎")
    scan_type: str = Field(default="quick", description="扫描类型")
    cron_expr: str = Field(..., description="Cron 表达式，如 '0 2 * * *' 表示每天凌晨2点", examples=["0 2 * * *", "*/30 * * * *", "0 0 * * 1"])


class ScheduleUpdate(BaseModel):
    name: Optional[str] = None
    scan_template_id: Optional[str] = None
    target: Optional[str] = None
    engine: Optional[str] = None
    scan_type: Optional[str] = None
    cron_expr: Optional[str] = None
    enabled: Optional[bool] = None


@router.get("/schedules/{schedule_id}")
def get_schedule(
    schedule_id: str, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    s = db.query(CronSchedule).filter(CronSchedule.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return _schedule_to_dict(s)


@router.get("/schedules")
def list_schedules(
    enabled: Optional[bool] = None, db: Session = Depends(get_db),
    _: User = Depends(require_role("viewer")),
):
    q = db.query(CronSchedule)
    if enabled is not None:
        q = q.filter(CronSchedule.enabled == enabled)
    items = q.order_by(CronSchedule.created_at.desc()).all()
    return {"items": [_schedule_to_dict(s) for s in items]}


@router.post("/schedules", status_code=status.HTTP_201_CREATED)
def create_schedule(
    req: ScheduleCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    from croniter import croniter
    if not croniter.is_valid(req.cron_expr):
        raise HTTPException(status_code=400, detail="Invalid cron expression")
    s = CronSchedule(
        id=str(uuid.uuid4()), created_by=current_user.id, **req.model_dump(),
    )
    db.add(s)
    db.commit()
    db.refresh(s)
    add_audit_log(db, current_user.username, "create", "cron_schedule", s.id, ip_address=request.client.host)
    from services.scheduler import scheduler
    scheduler.reload()
    return _schedule_to_dict(s)


@router.put("/schedules/{schedule_id}")
def update_schedule(
    schedule_id: str, req: ScheduleUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    s = db.query(CronSchedule).filter(CronSchedule.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    for k, v in req.model_dump(exclude_unset=True).items():
        setattr(s, k, v)
    if req.cron_expr:
        from croniter import croniter
        if not croniter.is_valid(req.cron_expr):
            raise HTTPException(status_code=400, detail="Invalid cron expression")
    db.commit()
    db.refresh(s)
    add_audit_log(db, current_user.username, "update", "cron_schedule", s.id, ip_address=request.client.host)
    from services.scheduler import scheduler
    scheduler.reload()
    return _schedule_to_dict(s)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(
    schedule_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    s = db.query(CronSchedule).filter(CronSchedule.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    db.delete(s)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "cron_schedule", schedule_id, ip_address=request.client.host)
    from services.scheduler import scheduler
    scheduler.reload()


@router.post("/schedules/{schedule_id}/toggle")
def toggle_schedule(
    schedule_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    s = db.query(CronSchedule).filter(CronSchedule.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    s.enabled = not s.enabled
    db.commit()
    db.refresh(s)
    add_audit_log(db, current_user.username, "toggle", "cron_schedule", s.id, ip_address=request.client.host)
    from services.scheduler import scheduler
    scheduler.reload()
    return _schedule_to_dict(s)


@router.post("/schedules/{schedule_id}/run")
def run_schedule_now(
    schedule_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_admin()),
):
    s = db.query(CronSchedule).filter(CronSchedule.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    add_audit_log(db, current_user.username, "run", "cron_schedule", s.id, ip_address=request.client.host)
    from services.scheduler import scheduler
    scheduler.execute_schedule(s.id)
    return _schedule_to_dict(s)


@router.get("/schedules/{schedule_id}/history")
def get_schedule_history(
    schedule_id: str, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    """获取扫描计划的执行历史（从 scan_tasks 关联查询）。"""
    s = db.query(CronSchedule).filter(CronSchedule.id == schedule_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Schedule not found")
    tasks = db.query(ScanTask).filter(ScanTask.schedule == schedule_id).order_by(ScanTask.created_at.desc()).limit(50).all()
    return {"items": [{"id": t.id, "name": t.name, "status": t.status, "created_at": str(t.created_at or ""), "completed_at": str(t.completed_at or "")} for t in tasks]}


class DiffCreate(BaseModel):
    baseline_scan_id: str
    compare_scan_id: str


def _diff_to_dict(d: DiffReport) -> dict:
    return {
        "id": d.id, "baseline_scan_id": d.baseline_scan_id, "compare_scan_id": d.compare_scan_id,
        "new_hosts": json.loads(d.new_hosts) if d.new_hosts else [],
        "gone_hosts": json.loads(d.gone_hosts) if d.gone_hosts else [],
        "new_ports": json.loads(d.new_ports) if d.new_ports else [],
        "closed_ports": json.loads(d.closed_ports) if d.closed_ports else [],
        "new_vulns": json.loads(d.new_vulns) if d.new_vulns else [],
        "fixed_vulns": json.loads(d.fixed_vulns) if d.fixed_vulns else [],
        "severity_changes": json.loads(d.severity_changes) if d.severity_changes else [],
        "created_by": d.created_by,
        "created_at": d.created_at.isoformat() if d.created_at else None,
    }


@router.get("/diff")
def list_diff_reports(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    q = db.query(DiffReport)
    total = q.count()
    items = q.order_by(DiffReport.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_diff_to_dict(d) for d in items], "total": total, "page": page, "page_size": page_size}


@router.post("/diff", status_code=status.HTTP_201_CREATED)
def create_diff(
    req: DiffCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    for sid in (req.baseline_scan_id, req.compare_scan_id):
        t = db.query(ScanTask).filter(ScanTask.id == sid).first()
        if not t:
            raise HTTPException(status_code=404, detail=f"Scan {sid} not found")
    from services.diff_engine import compare_scans
    result = compare_scans(db, req.baseline_scan_id, req.compare_scan_id)
    dr = DiffReport(
        id=str(uuid.uuid4()),
        baseline_scan_id=req.baseline_scan_id,
        compare_scan_id=req.compare_scan_id,
        new_hosts=json.dumps(result["new_hosts"]),
        gone_hosts=json.dumps(result["gone_hosts"]),
        new_ports=json.dumps(result["new_ports"]),
        closed_ports=json.dumps(result["closed_ports"]),
        new_vulns=json.dumps(result["new_vulns"]),
        fixed_vulns=json.dumps(result["fixed_vulns"]),
        severity_changes=json.dumps(result["severity_changes"]),
        created_by=current_user.id,
    )
    db.add(dr)
    db.commit()
    db.refresh(dr)
    add_audit_log(db, current_user.username, "create", "diff_report", dr.id, ip_address=request.client.host)
    return _diff_to_dict(dr)


@router.get("/diff/{diff_id}")
def get_diff(diff_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    dr = db.query(DiffReport).filter(DiffReport.id == diff_id).first()
    if not dr:
        raise HTTPException(status_code=404, detail="Diff report not found")
    return _diff_to_dict(dr)


@router.get("/{scan_id}/stream")
async def scan_stream(
    scan_id: str, request: Request,
    _: User = Depends(require_role("viewer")),
    last_event_id: str | None = None,
):
    from services.progress import get_progress, subscribe_progress, unsubscribe_progress
    last_event_id = request.headers.get("Last-Event-ID") or last_event_id
    last_seq = int(last_event_id) if last_event_id else 0

    async def event_generator():
        seq = last_seq
        keepalive_counter = 0
        pubsub = None
        try:
            progress = get_progress(scan_id)
            if progress and progress.get("status") in ("completed", "failed", "cancelled"):
                seq += 1
                yield f"id: {seq}\nevent: {progress['status']}\ndata: {json.dumps(progress, ensure_ascii=False)}\n\n"
                return

            pubsub = subscribe_progress(scan_id)
            while True:
                if await request.is_disconnected():
                    break

                if pubsub:
                    msg = pubsub.get_message(timeout=2.0)
                    if msg and msg["type"] == "message":
                        progress = json.loads(msg["data"])
                        task_status = progress.get("status", "")
                        data = json.dumps(progress, ensure_ascii=False)
                        seq += 1
                        if task_status in ("failed", "completed", "cancelled"):
                            yield f"id: {seq}\nevent: {task_status}\ndata: {data}\n\n"
                            break
                        else:
                            yield f"id: {seq}\nevent: progress\ndata: {data}\n\n"
                else:
                    fallback = get_progress(scan_id)
                    if fallback:
                        task_status = fallback.get("status", "")
                        data = json.dumps(fallback, ensure_ascii=False)
                        seq += 1
                        if task_status in ("failed", "completed", "cancelled"):
                            yield f"id: {seq}\nevent: {task_status}\ndata: {data}\n\n"
                            break
                        else:
                            yield f"id: {seq}\nevent: progress\ndata: {data}\n\n"

                keepalive_counter += 1
                if keepalive_counter >= 15:
                    yield ": keepalive\n\n"
                    keepalive_counter = 0

                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            pass
        finally:
            unsubscribe_progress(pubsub)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/{scan_id}/results")
def scan_results(
    scan_id: str, page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    q = db.query(ScanResult).filter(ScanResult.task_id == scan_id)
    total = q.count()
    items = q.offset((page - 1) * page_size).limit(page_size).all()
    return {
        "items": [
            {"id": r.id, "ip": r.ip, "port": r.port, "protocol": r.protocol,
             "service": r.service, "version": r.version, "state": r.state, "script_output": r.script_output,
             "created_at": r.created_at.isoformat() if r.created_at else None}
            for r in items
        ],
        "total": total, "page": page, "page_size": page_size,
    }


@router.get("/{scan_id}")
def get_scan(scan_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    return _task_to_dict(task)


@router.post("/{scan_id}/rerun")
def rerun_scan(
    scan_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    """重新执行已完成的/失败的扫描任务（克隆原参数创建新任务并启动）"""
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    new_task = ScanTask(
        id=str(uuid.uuid4()),
        name=f"{task.name} (重新执行)",
        target=task.target,
        scan_type=task.scan_type,
        engine=task.engine,
        ports=task.ports,
        strategy=task.strategy or "",
        cve_id=task.cve_id or "",
        credential_id=task.credential_id or "",
        status="pending",
        progress=0,
        created_by=current_user.id,
        mode=task.mode or "discovery",
        environment_type=getattr(task, "environment_type", ""),
    )
    db.add(new_task)
    db.commit()
    db.refresh(new_task)
    add_audit_log(db, current_user.username, "rerun", "scan_task", new_task.id, detail={"source_id": scan_id}, ip_address=request.client.host)
    # 自动启动
    from services.scan_engine import start_scan
    start_scan(new_task.id)
    return _task_to_dict(new_task)


@router.get("/{scan_id}/logs")
def get_scan_logs(
    scan_id: str, limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User = Depends(require_role("viewer")),
):
    """获取扫描任务执行日志"""
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    from services.progress import get_logs
    logs = get_logs(scan_id, limit)
    return {"items": logs, "total": len(logs)}


@router.put("/{scan_id}")
def update_scan(
    scan_id: str, req: ScanUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    if task.status not in ("pending", "failed", "cancelled"):
        raise HTTPException(status_code=400, detail="Cannot modify running scan")
    for k, v in req.model_dump(exclude_unset=True).items():
        setattr(task, k, v)
    db.commit()
    db.refresh(task)
    add_audit_log(db, current_user.username, "update", "scan_task", task.id, ip_address=request.client.host)
    return _task_to_dict(task)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    scan_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")
    if task.status == "running":
        task.status = "cancelled"
        db.commit()
    # Delete associated stages first (FK constraint)
    db.execute(text("DELETE FROM scan_stages WHERE task_id = :tid"), {"tid": scan_id})
    db.execute(text("DELETE FROM scan_results WHERE task_id = :tid"), {"tid": scan_id})
    db.delete(task)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "scan_task", scan_id, ip_address=request.client.host)


@router.post("/batch-delete", status_code=status.HTTP_200_OK)
def batch_delete_scans(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    """批量删除扫描任务"""
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    tasks = db.query(ScanTask).filter(ScanTask.id.in_(ids)).all()
    deleted, skipped_running = 0, 0
    for t in tasks:
        if t.status == "running":
            t.status = "cancelled"
            skipped_running += 1
        # Delete FK-protected children first (must flush before deleting parent)
        db.execute(text("DELETE FROM scan_stages WHERE task_id = :tid"), {"tid": t.id})
        db.execute(text("DELETE FROM scan_results WHERE task_id = :tid"), {"tid": t.id})
        db.delete(t)
        db.flush()  # flush immediately to guarantee FK child delete before parent delete
        deleted += 1
    db.commit()
    add_audit_log(db, current_user.username, "batch_delete", "scan_task", f"batch({len(ids)} items)",
                  detail={"deleted": deleted, "cancelled_running": skipped_running}, ip_address=request.client.host)
    return {"deleted": deleted, "cancelled_running": skipped_running}

