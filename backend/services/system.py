"""System config & audit-log service layer."""

import csv
import io
import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import func, desc
from sqlalchemy.orm import Session

from models.system import AuditLog, SystemConfig

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))


# ── System Config ──────────────────────────────────────────────────────────

def get_config(db: Session, key: str, category: str = "general") -> Optional[str]:
    """Get a config value by key."""
    row = (
        db.query(SystemConfig)
        .filter(SystemConfig.config_key == key, SystemConfig.category == category)
        .first()
    )
    return row.config_value if row else None


def set_config(
    db: Session,
    key: str,
    value: str,
    category: str = "general",
    description: Optional[str] = None,
    updated_by: Optional[int] = None,
) -> SystemConfig:
    """Set (create or update) a config entry."""
    row = (
        db.query(SystemConfig)
        .filter(SystemConfig.config_key == key, SystemConfig.category == category)
        .first()
    )
    if row is None:
        row = SystemConfig(
            category=category,
            config_key=key,
            config_value=value,
            description=description,
            updated_by=updated_by,
        )
        db.add(row)
    else:
        row.config_value = value
        row.updated_by = updated_by
        if description is not None:
            row.description = description
    db.commit()
    db.refresh(row)
    return row


def list_configs(db: Session, category: Optional[str] = None) -> list[dict]:
    """Return all system configs."""
    q = db.query(SystemConfig)
    if category:
        q = q.filter(SystemConfig.category == category)
    rows = q.order_by(SystemConfig.category, SystemConfig.config_key).all()
    return [
        {
            "id": r.id,
            "category": r.category,
            "key": r.config_key,
            "value": r.config_value,
            "type": r.value_type,
            "description": r.description,
            "updated_by": r.updated_by,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in rows
    ]


# ── Audit Log ──────────────────────────────────────────────────────────────

def create_audit_log(
    db: Session,
    action: str,
    resource_type: str,
    resource_id: Optional[int] = None,
    user_id: Optional[int] = None,
    username: Optional[str] = None,
    detail: Optional[dict] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> AuditLog:
    """Create an audit log entry (append-only)."""
    entry = AuditLog(
        user_id=user_id,
        username=username,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        detail=detail,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def list_audit_logs(
    db: Session,
    page: int = 1,
    page_size: int = 20,
    user_id: Optional[int] = None,
    action: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
) -> tuple[list[dict], int]:
    """Return paginated audit logs with optional filters."""
    q = db.query(AuditLog)

    if user_id is not None:
        q = q.filter(AuditLog.user_id == user_id)
    if action:
        q = q.filter(AuditLog.action == action)
    if start_date:
        try:
            sd = datetime.fromisoformat(start_date)
            q = q.filter(AuditLog.created_at >= sd)
        except ValueError:
            pass
    if end_date:
        try:
            ed = datetime.fromisoformat(end_date)
            q = q.filter(AuditLog.created_at <= ed)
        except ValueError:
            pass

    total = q.count()
    rows = q.order_by(desc(AuditLog.created_at)).offset((page - 1) * page_size).limit(page_size).all()
    items = [
        {
            "id": r.id,
            "user_id": r.user_id,
            "username": r.username,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "detail": r.detail,
            "ip_address": r.ip_address,
            "user_agent": r.user_agent,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]
    return items, total


def export_audit_logs_csv(
    db: Session,
    user_id: Optional[int] = None,
    action: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
) -> str:
    """Export audit logs as CSV string."""
    items, _ = list_audit_logs(
        db, page=1, page_size=10000,
        user_id=user_id, action=action,
        start_date=start_date, end_date=end_date,
    )
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=["id", "user_id", "username", "action", "resource_type",
                     "resource_id", "ip_address", "created_at"],
    )
    writer.writeheader()
    writer.writerows(items)
    return output.getvalue()
