"""Scan task service — CRUD + template management + engine listing."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from models.scan import ScanTask, ScanResult, PipelineStage, StageResult


# ── CRUD ──────────────────────────────────────────────────────────────────────


def create_scan_task(db: Session, task_data: dict, user_id: int) -> ScanTask:
    """Create a new scan task (single_scan or pipeline)."""
    targets = task_data.get("targets", [])
    if isinstance(targets[0], dict) if targets else False:
        pass  # already list of dicts
    else:
        targets = [{"ip": t} for t in targets]

    task = ScanTask(
        name=task_data["name"],
        description=task_data.get("description", ""),
        task_type=task_data.get("task_type", "single_scan"),
        targets=targets,
        scan_types=task_data.get("scan_types", []),
        status="pending",
        created_by=user_id,
        assigned_to=task_data.get("assigned_to"),
        authorization_doc_id=task_data.get("authorization_doc_id"),
    )

    if task.task_type == "pipeline" and "mode" in task_data:
        task.result_summary = {"mode": task_data["mode"]}

    db.add(task)
    db.flush()  # get task.id

    # Create pipeline stages if pipeline mode
    if task.task_type == "pipeline" and "mode" in task_data:
        _create_pipeline_stages(db, task, task_data["mode"])

    db.commit()
    db.refresh(task)
    return task


def get_scan_task(db: Session, task_id: int) -> Optional[ScanTask]:
    return db.query(ScanTask).filter(ScanTask.id == task_id).first()


def get_scan_task_with_stages(db: Session, task_id: int) -> Optional[dict]:
    task = get_scan_task(db, task_id)
    if not task:
        return None
    stages = (
        db.query(PipelineStage)
        .filter(PipelineStage.task_id == task_id)
        .order_by(PipelineStage.order)
        .all()
    )
    return {"task": task, "stages": stages}


def list_scan_tasks(
    db: Session,
    page: int = 1,
    page_size: int = 20,
    status: Optional[str] = None,
    task_type: Optional[str] = None,
    search: Optional[str] = None,
) -> tuple[list[ScanTask], int]:
    q = db.query(ScanTask)
    if status:
        q = q.filter(ScanTask.status == status)
    if task_type:
        q = q.filter(ScanTask.task_type == task_type)
    if search:
        q = q.filter(ScanTask.name.ilike(f"%{search}%"))

    total = q.count()
    items = q.order_by(ScanTask.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return items, total


def start_scan_task(db: Session, task_id: int) -> ScanTask:
    task = get_scan_task(db, task_id)
    if not task:
        raise ValueError(f"Scan task {task_id} not found")
    if task.status not in ("pending", "queued"):
        raise ValueError(f"Cannot start task in status '{task.status}'")

    task.status = "queued"
    db.commit()
    db.refresh(task)

    # Dispatch to Celery
    try:
        from tasks.scan_tasks import run_scan
        run_scan.delay(str(task.id))
    except Exception:
        task.status = "pending"
        db.commit()
        raise

    return task


def cancel_scan_task(db: Session, task_id: int) -> ScanTask:
    task = get_scan_task(db, task_id)
    if not task:
        raise ValueError(f"Scan task {task_id} not found")
    if task.status not in ("pending", "queued", "running"):
        raise ValueError(f"Cannot cancel task in status '{task.status}'")

    task.status = "cancelled"
    db.commit()
    db.refresh(task)
    return task


def delete_scan_task(db: Session, task_id: int) -> None:
    task = get_scan_task(db, task_id)
    if task:
        db.delete(task)
        db.commit()


# ── Pipeline stages ──────────────────────────────────────────────────────────

PIPELINE_DEFINITIONS = {
    "discovery": [
        {"name": "host_discovery", "engine": "masscan", "required": True, "description": "高速主机发现"},
        {"name": "service_scan", "engine": "nmap", "required": True, "description": "服务识别",
         "config": {"scan_type": "service"}},
    ],
    "assessment": [
        {"name": "host_discovery", "engine": "masscan", "required": True, "description": "高速主机发现"},
        {"name": "service_scan", "engine": "nmap", "required": True, "description": "服务识别",
         "config": {"scan_type": "service"}},
        {"name": "vuln_scan", "engine": "nuclei", "required": True, "description": "漏洞扫描"},
    ],
    "penetration": [
        {"name": "host_discovery", "engine": "masscan", "required": True, "description": "高速主机发现"},
        {"name": "service_scan", "engine": "nmap", "required": True, "description": "服务识别",
         "config": {"scan_type": "service"}},
        {"name": "vuln_scan", "engine": "nuclei", "required": True, "description": "漏洞扫描"},
        {"name": "weak_password", "engine": "hydra", "required": False, "description": "弱口令检测"},
    ],
}


def _create_pipeline_stages(db: Session, task: ScanTask, mode: str) -> list[PipelineStage]:
    definitions = PIPELINE_DEFINITIONS.get(mode, [])
    stages = []
    for idx, defn in enumerate(definitions):
        stage = PipelineStage(
            task_id=task.id,
            order=idx,
            name=defn["name"],
            engine=defn["engine"],
            config=defn.get("config", {}),
            status="pending",
        )
        db.add(stage)
        stages.append(stage)
    return stages


def get_pipeline_stages(db: Session, task_id: int) -> list[PipelineStage]:
    return (
        db.query(PipelineStage)
        .filter(PipelineStage.task_id == task_id)
        .order_by(PipelineStage.order)
        .all()
    )


def get_stage_results(db: Session, stage_id: int) -> list[StageResult]:
    return db.query(StageResult).filter(StageResult.stage_id == stage_id).all()


# ── Engines ───────────────────────────────────────────────────────────────────


def list_engines() -> list[dict]:
    """List available scan engines from adapter registry."""
    try:
        from adapters import list_adapters
        adapters = list_adapters()
        result = []
        for name, cls in adapters.items():
            result.append({
                "name": name,
                "tool_name": getattr(cls, "tool_name", name),
                "available": cls().check_available() if cls else False,
                "description": getattr(cls, "description", ""),
            })
        return result
    except Exception:
        # Fallback: return known engines
        return [
            {"name": "masscan", "tool_name": "masscan", "available": False, "description": "高速主机发现"},
            {"name": "nmap", "tool_name": "nmap", "available": False, "description": "端口/服务扫描"},
            {"name": "nuclei", "tool_name": "nuclei", "available": False, "description": "漏洞扫描"},
            {"name": "hydra", "tool_name": "hydra", "available": False, "description": "弱口令检测"},
        ]


# ── Templates (in-memory, no DB model in v5 yet) ────────────────────────────

_templates: dict[int, dict] = {}
_template_id_counter = 0


def create_scan_template(db: Session, data: dict, user_id: int) -> dict:
    global _template_id_counter
    _template_id_counter += 1
    tpl = {
        "id": _template_id_counter,
        "name": data["name"],
        "description": data.get("description", ""),
        "mode": data.get("mode", "discovery"),
        "targets": data.get("targets", []),
        "scan_types": data.get("scan_types", []),
        "config": data.get("config", {}),
        "created_by": user_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _templates[_template_id_counter] = tpl
    return tpl


def list_scan_templates(db: Session) -> list[dict]:
    return list(_templates.values())


def get_scan_template(db: Session, template_id: int) -> Optional[dict]:
    return _templates.get(template_id)


def update_scan_template(db: Session, template_id: int, data: dict) -> Optional[dict]:
    tpl = _templates.get(template_id)
    if not tpl:
        return None
    for k, v in data.items():
        if k not in ("id", "created_by", "created_at"):
            tpl[k] = v
    return tpl


def delete_scan_template(db: Session, template_id: int) -> bool:
    if template_id in _templates:
        del _templates[template_id]
        return True
    return False
