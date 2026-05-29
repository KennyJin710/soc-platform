"""System routes — health, metrics, config, audit-logs, info."""

import logging
import time
import platform
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse, StreamingResponse
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_role
from models.user import User
from services import system as system_svc
from core.metrics import render_metrics

logger = logging.getLogger(__name__)

router = APIRouter()

# Track start time for uptime
_START_TIME = time.time()


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@router.get("/health")
async def health():
    """Basic health check."""
    return {"status": "ok", "timestamp": time.time()}


@router.get("/health-detailed")
async def health_detailed(db: Session = Depends(get_db)):
    """Detailed health check — component status."""
    components = {}

    # Database check
    try:
        db.execute("SELECT 1")
        components["database"] = {"status": "ok"}
    except Exception as e:
        components["database"] = {"status": "error", "detail": str(e)}

    # Redis check
    try:
        from core.database import get_redis_client
        redis_client = get_redis_client()
        redis_client.ping()
        components["redis"] = {"status": "ok"}
    except Exception as e:
        components["redis"] = {"status": "error", "detail": str(e)}

    overall = all(c["status"] == "ok" for c in components.values())
    return {
        "status": "ok" if overall else "degraded",
        "uptime_seconds": int(time.time() - _START_TIME),
        "components": components,
    }


# ---------------------------------------------------------------------------
# Metrics (Prometheus format)
# ---------------------------------------------------------------------------

@router.get("/metrics")
async def metrics():
    """Prometheus-format metrics endpoint."""
    return PlainTextResponse(content=render_metrics(), media_type="text/plain; version=0.0.4; charset=utf-8")


# ---------------------------------------------------------------------------
# System Info
# ---------------------------------------------------------------------------

@router.get("/info")
async def system_info():
    """System information — version, runtime, platform."""
    return {
        "version": "5.0.0",
        "uptime_seconds": int(time.time() - _START_TIME),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "hostname": platform.node(),
    }


# ---------------------------------------------------------------------------
# System Config (super_admin only)
# ---------------------------------------------------------------------------

@router.get("/config")
def list_configs(
    category: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("super_admin")),
):
    """List all system configurations."""
    return system_svc.list_configs(db, category)


class _ConfigUpdateBody:
    """Inline schema for config update."""
    def __init__(self, value: str, description: Optional[str] = None):
        self.value = value
        self.description = description


from pydantic import BaseModel, Field


class ConfigUpdateRequest(BaseModel):
    value: str = Field(..., min_length=0)
    description: Optional[str] = None


@router.put("/config/{key}")
def update_config(
    key: str,
    body: ConfigUpdateRequest,
    category: str = Query("general"),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("super_admin")),
):
    """Update a system config entry."""
    row = system_svc.set_config(db, key, body.value, category=category, description=body.description, updated_by=_user.id)
    return {
        "id": row.id,
        "category": row.category,
        "key": row.config_key,
        "value": row.config_value,
        "message": "Config updated",
    }


# ---------------------------------------------------------------------------
# Audit Logs (super_admin / auditor)
# ---------------------------------------------------------------------------

@router.get("/audit-logs")
def get_audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    user_id: Optional[int] = Query(None),
    action: Optional[str] = Query(None),
    start_date: Optional[str] = Query(None, description="ISO 8601 datetime"),
    end_date: Optional[str] = Query(None, description="ISO 8601 datetime"),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("auditor")),
):
    """List audit logs with pagination and filters."""
    items, total = system_svc.list_audit_logs(
        db, page=page, page_size=page_size,
        user_id=user_id, action=action,
        start_date=start_date, end_date=end_date,
    )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/audit-logs/export")
def export_audit_logs(
    user_id: Optional[int] = Query(None),
    action: Optional[str] = Query(None),
    start_date: Optional[str] = Query(None),
    end_date: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("auditor")),
):
    """Export audit logs as CSV."""
    csv_data = system_svc.export_audit_logs_csv(
        db, user_id=user_id, action=action,
        start_date=start_date, end_date=end_date,
    )
    return StreamingResponse(
        iter([csv_data]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit_logs.csv"},
    )
