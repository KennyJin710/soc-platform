"""Scan task routes — CRUD, start/cancel, engines, templates."""

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_role
from models.user import User
from models.scan import ScanTask
from schemas.common import PaginatedResponse, PaginationParams
from schemas.scan import (
    ScanTaskCreate,
    ScanTaskResponse,
    ScanTaskListResponse,
    EngineInfo,
    ScanTemplateCreate,
    ScanTemplateUpdate,
    ScanTemplateResponse,
)

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))

router = APIRouter()

# In-memory scan template store (Phase 3 will move to DB with ScanTemplate model)
_template_store: list[dict] = []
_template_id_counter = 0


# ---------------------------------------------------------------------------
# Scan Task CRUD
# ---------------------------------------------------------------------------

@router.get("", response_model=PaginatedResponse[ScanTaskListResponse])
def list_scans(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    task_type: Optional[str] = None,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    """List scan tasks with pagination."""
    query = db.query(ScanTask)

    if status:
        query = query.filter(ScanTask.status == status)
    if task_type:
        query = query.filter(ScanTask.task_type == task_type)

    total = query.count()
    offset = (page - 1) * page_size
    tasks = query.order_by(ScanTask.id.desc()).offset(offset).limit(page_size).all()

    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[ScanTaskListResponse.model_validate(t) for t in tasks],
        total=total,
        params=params,
    )


@router.post("", response_model=ScanTaskResponse, status_code=status.HTTP_201_CREATED)
def create_scan(
    body: ScanTaskCreate,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Create a new scan task."""
    task = ScanTask(
        name=body.name,
        description=body.description,
        task_type=body.task_type,
        targets=body.targets,
        scan_types=body.scan_types,
        schedule_type=body.schedule_type,
        cron_expression=body.cron_expression,
        authorization_doc_id=body.authorization_doc_id,
        created_by=_current_user.id,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    return ScanTaskResponse.model_validate(task)


@router.get("/{scan_id}", response_model=ScanTaskResponse)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    """Get scan task details."""
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan task not found")
    return ScanTaskResponse.model_validate(task)


@router.post("/{scan_id}/start")
def start_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Start a scan task (calls Celery task — Phase 3)."""
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan task not found")

    if task.status not in ("pending", "failed", "cancelled"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Cannot start scan in '{task.status}' state")

    task.status = "queued"
    task.started_at = datetime.now(_BJT)
    db.commit()

    # Phase 3: dispatch to Celery
    # from tasks.scan_tasks import run_scan_pipeline
    # run_scan_pipeline.delay(task.id)

    return {"message": "Scan queued", "scan_id": task.id}


@router.post("/{scan_id}/cancel")
def cancel_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Cancel a running/queued scan task."""
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan task not found")

    if task.status not in ("queued", "running"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Cannot cancel scan in '{task.status}' state")

    task.status = "cancelled"
    task.completed_at = datetime.now(_BJT)
    db.commit()

    # Phase 3: revoke Celery task

    return {"message": "Scan cancelled", "scan_id": task.id}


# ---------------------------------------------------------------------------
# Engines
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

@router.get("/pipeline-definitions")
def get_pipeline_definitions(_current_user: User = Depends(get_current_user)):
    """Get available pipeline mode definitions."""
    from services.pipeline import PIPELINE_DEFINITIONS
    result = {}
    for mode, stages in PIPELINE_DEFINITIONS.items():
        result[mode] = [
            {"name": s["name"], "engine": s["engine"], "required": s["required"], "description": s["description"]}
            for s in stages
        ]
    return result


@router.post("/{scan_id}/run-pipeline")
def run_pipeline(
    scan_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Start a pipeline-mode scan via Celery."""
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan task not found")

    if task.task_type != "pipeline":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only pipeline tasks can use run-pipeline")

    if task.status not in ("pending", "failed", "cancelled"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Cannot start scan in '{task.status}' state")

    task.status = "queued"
    task.started_at = datetime.now(_BJT)
    db.commit()

    from tasks.pipeline_tasks import run_pipeline as run_pipeline_task
    run_pipeline_task.delay(task.id)

    return {"message": "Pipeline queued", "scan_id": task.id}


@router.get("/{scan_id}/stages")
def get_pipeline_stages(
    scan_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    """Get pipeline stages for a scan task."""
    task = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan task not found")

    from models.scan import PipelineStage
    stages = (
        db.query(PipelineStage)
        .filter(PipelineStage.task_id == scan_id)
        .order_by(PipelineStage.order)
        .all()
    )
    return [
        {
            "id": s.id,
            "order": s.order,
            "name": s.name,
            "engine": s.engine,
            "config": s.config,
            "status": s.status,
            "progress": s.progress,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            "result_summary": s.result_summary,
            "error": s.error,
        }
        for s in stages
    ]


@router.get("/{scan_id}/stages/{stage_id}")
def get_pipeline_stage(
    scan_id: int,
    stage_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
):
    """Get a single pipeline stage detail with results."""
    from models.scan import PipelineStage, StageResult

    stage = (
        db.query(PipelineStage)
        .filter(PipelineStage.id == stage_id, PipelineStage.task_id == scan_id)
        .first()
    )
    if not stage:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Stage not found")

    results = db.query(StageResult).filter(StageResult.stage_id == stage_id).all()
    return {
        "id": stage.id,
        "order": stage.order,
        "name": stage.name,
        "engine": stage.engine,
        "config": stage.config,
        "status": stage.status,
        "progress": stage.progress,
        "started_at": stage.started_at.isoformat() if stage.started_at else None,
        "completed_at": stage.completed_at.isoformat() if stage.completed_at else None,
        "result_summary": stage.result_summary,
        "error": stage.error,
        "results": [
            {
                "id": r.id,
                "target_ip": r.target_ip,
                "target_port": r.target_port,
                "severity": r.severity,
                "parsed_data": r.parsed_data,
                "discovered_at": r.discovered_at.isoformat() if r.discovered_at else None,
            }
            for r in results
        ],
    }


# ---------------------------------------------------------------------------
# Engines
# ---------------------------------------------------------------------------

@router.get("/engines", response_model=list[EngineInfo])
def list_engines(_current_user: User = Depends(get_current_user)):
    """List available scan engines from adapter registry."""
    from adapters import list_adapters

    engines = []
    for name, adapter in list_adapters().items():
        engines.append(EngineInfo(
            name=name,
            available=adapter.check_available(),
            version=adapter.version,
        ))
    return engines


# ---------------------------------------------------------------------------
# Scan Templates
# ---------------------------------------------------------------------------

@router.get("/templates", response_model=list[dict])
def list_templates(_current_user: User = Depends(get_current_user)):
    """List scan templates."""
    return _template_store


@router.post("/templates", response_model=dict, status_code=status.HTTP_201_CREATED)
def create_template(
    body: ScanTemplateCreate,
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Create a scan template."""
    global _template_id_counter
    _template_id_counter += 1
    template = {
        "id": _template_id_counter,
        "name": body.name,
        "description": body.description,
        "scan_types": body.scan_types,
        "engine": body.engine,
        "config": body.config,
        "created_by": _current_user.id,
        "created_at": datetime.now(_BJT).isoformat(),
    }
    _template_store.append(template)
    return template


@router.put("/templates/{template_id}", response_model=dict)
def update_template(
    template_id: int,
    body: ScanTemplateUpdate,
    _current_user: User = Depends(require_role("security_engineer")),
):
    """Update a scan template."""
    for t in _template_store:
        if t["id"] == template_id:
            update_data = body.model_dump(exclude_unset=True)
            t.update(update_data)
            return t
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")


@router.delete("/templates/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_template(
    template_id: int,
    _current_user: User = Depends(require_role("admin")),
):
    """Delete a scan template."""
    global _template_store
    original_len = len(_template_store)
    _template_store = [t for t in _template_store if t["id"] != template_id]
    if len(_template_store) == original_len:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Template not found")
