"""Alert rule & alert management service — CRUD, acknowledge, resolve, stats.

This is the NEW v5 alert service using the v2 AlertRule/Notification models.
The legacy alert_engine.py operates on the old models.
"""

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from core.cache import cached, invalidate_cache
from models.alert import AlertRule, Notification

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))


def _now() -> datetime:
    return datetime.now(_BJT)


# ---------------------------------------------------------------------------
# Alert Rules CRUD
# ---------------------------------------------------------------------------

@cached("alerts:rules", ttl=300)
def list_alert_rules(
    db: Session,
    page: int = 1,
    page_size: int = 20,
    rule_type: Optional[str] = None,
    is_active: Optional[bool] = None,
) -> tuple[list[AlertRule], int]:
    """Return (items, total) for paginated alert rule list."""
    query = db.query(AlertRule)

    if rule_type:
        query = query.filter(AlertRule.rule_type == rule_type)
    if is_active is not None:
        query = query.filter(AlertRule.is_active == is_active)

    total = query.count()
    offset = (page - 1) * page_size
    items = query.order_by(AlertRule.created_at.desc()).offset(offset).limit(page_size).all()
    return items, total


def create_alert_rule(db: Session, data: dict, user_id: str) -> AlertRule:
    """Create a new alert rule."""
    rule = AlertRule(
        name=data["name"],
        description=data.get("description"),
        rule_type=data["rule_type"],
        conditions=data["conditions"],
        actions=data["actions"],
        is_active=data.get("is_active", True),
        created_by=user_id,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    invalidate_cache("alerts")
    return rule


def update_alert_rule(db: Session, rule_id: str, data: dict, user_id: str) -> Optional[AlertRule]:
    """Update an alert rule."""
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        return None

    updatable = {"name", "description", "rule_type", "conditions", "actions", "is_active"}
    for key, val in data.items():
        if key in updatable and val is not None:
            setattr(rule, key, val)

    db.commit()
    db.refresh(rule)
    invalidate_cache("alerts")
    return rule


def delete_alert_rule(db: Session, rule_id: str) -> bool:
    """Delete a single alert rule."""
    count = db.query(AlertRule).filter(AlertRule.id == rule_id).delete(synchronize_session="fetch")
    if count:
        db.commit()
    invalidate_cache("alerts")
    return count > 0


def batch_delete_rules(db: Session, ids: list[str]) -> int:
    """Delete multiple alert rules."""
    count = db.query(AlertRule).filter(AlertRule.id.in_(ids)).delete(synchronize_session="fetch")
    db.commit()
    invalidate_cache("alerts")
    return count


# ---------------------------------------------------------------------------
# Alerts (using Notification model — alerts are a type of notification)
# ---------------------------------------------------------------------------

def list_alerts(
    db: Session,
    page: int = 1,
    page_size: int = 20,
    severity: Optional[str] = None,
    is_read: Optional[bool] = None,
) -> tuple[list[Notification], int]:
    """List alert notifications (type in warning/error)."""
    query = db.query(Notification).filter(
        Notification.type.in_(["warning", "error"])
    )

    if is_read is not None:
        query = query.filter(Notification.is_read == is_read)

    total = query.count()
    offset = (page - 1) * page_size
    items = query.order_by(Notification.created_at.desc()).offset(offset).limit(page_size).all()
    return items, total


def acknowledge_alert(db: Session, alert_id: str, user_id: str) -> bool:
    """Acknowledge an alert (mark as read)."""
    notif = db.query(Notification).filter(Notification.id == alert_id).first()
    if not notif:
        return False
    if not notif.is_read:
        notif.is_read = True
        notif.read_at = _now()
        db.commit()
    return True


def resolve_alert(db: Session, alert_id: str, user_id: str, solution: Optional[str] = None) -> bool:
    """Resolve an alert — mark as read and log resolution.

    Since Notification model has no 'resolved' status, we mark as read
    and store resolution info in a separate mechanism if needed.
    """
    notif = db.query(Notification).filter(Notification.id == alert_id).first()
    if not notif:
        return False
    notif.is_read = True
    notif.read_at = _now()
    # Resolution details could be stored via AuditLog or a separate table
    # For now, update the notification content with resolution info
    if solution:
        notif.content = f"{notif.content or ''}\n[已解决] {solution}" if notif.content else f"[已解决] {solution}"
    db.commit()
    return True


def get_alert_stats(db: Session) -> dict:
    """Alert statistics."""
    total_rules = db.query(func.count(AlertRule.id)).scalar() or 0
    active_rules = db.query(func.count(AlertRule.id)).filter(AlertRule.is_active == True).scalar() or 0

    total_alerts = db.query(func.count(Notification.id)).filter(
        Notification.type.in_(["warning", "error"])
    ).scalar() or 0

    active_alerts = db.query(func.count(Notification.id)).filter(
        Notification.type.in_(["warning", "error"]),
        Notification.is_read == False,
    ).scalar() or 0

    acknowledged = db.query(func.count(Notification.id)).filter(
        Notification.type.in_(["warning", "error"]),
        Notification.is_read == True,
    ).scalar() or 0

    return {
        "total_rules": total_rules,
        "active_rules": active_rules,
        "total_alerts": total_alerts,
        "active_alerts": active_alerts,
        "acknowledged_alerts": acknowledged,
        "resolved_alerts": 0,  # Placeholder — no resolved status in Notification model
    }
