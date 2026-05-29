"""告警管理路由 — 告警列表、告警规则 CRUD、告警确认与解决"""

import uuid
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session

from core.database import get_db
from core.rbac import require_role
from core.audit import add_audit_log
from models.models import User, Alert, AlertRule

router = APIRouter(tags=["alerts"])


class AlertRuleCreate(BaseModel):
    name: str
    condition: dict = {}
    severity: str = "medium"
    channel: str = "webhook"
    channel_config: dict = {}
    enabled: bool = True
    cooldown_minutes: int = 30


class AlertRuleUpdate(BaseModel):
    name: Optional[str] = None
    condition: Optional[dict] = None
    severity: Optional[str] = None
    channel: Optional[str] = None
    channel_config: Optional[dict] = None
    enabled: Optional[bool] = None
    cooldown_minutes: Optional[int] = None


def _alert_to_dict(a: Alert) -> dict:
    return {
        "id": a.id, "rule_id": a.rule_id, "title": a.title, "content": a.content,
        "severity": a.severity, "status": a.status, "source": getattr(a, 'source', None),
        "triggered_at": (a.triggered_at.isoformat() if a.triggered_at else None),
        "created_at": (a.triggered_at.isoformat() if a.triggered_at else None),
        "acknowledged_at": (a.acknowledged_at.isoformat() if a.acknowledged_at else None),
        "resolved_at": (a.resolved_at.isoformat() if a.resolved_at else None),
        "acknowledged_by": a.acknowledged_by,
    }


def _rule_to_dict(r: AlertRule) -> dict:
    return {
        "id": r.id, "name": r.name, "condition": r.condition, "severity": r.severity,
        "channel": r.channel, "channel_config": r.channel_config, "enabled": r.enabled,
        "cooldown_minutes": r.cooldown_minutes, "created_at": r.created_at.isoformat() if r.created_at else None,
    }


@router.get("")
def list_alerts(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None, severity: Optional[str] = None,
    db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    q = db.query(Alert)
    if status:
        q = q.filter(Alert.status == status)
    if severity:
        q = q.filter(Alert.severity == severity)
    total = q.count()
    items = q.order_by(Alert.triggered_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_alert_to_dict(a) for a in items], "total": total, "page": page, "page_size": page_size}


@router.get("/rules")
def list_rules(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    rules = db.query(AlertRule).all()
    return {"items": [_rule_to_dict(r) for r in rules], "total": len(rules)}


@router.get("/stats")
def alert_stats(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    from sqlalchemy import func
    total = db.query(func.count(Alert.id)).scalar() or 0
    active = db.query(func.count(Alert.id)).filter(Alert.status == "active").scalar() or 0
    return {"total": total, "active": active, "resolved": total - active}


@router.post("/rules", status_code=status.HTTP_201_CREATED)
def create_rule(
    req: AlertRuleCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    rule = AlertRule(**req.model_dump(), id=str(uuid.uuid4()))
    db.add(rule)
    db.commit()
    db.refresh(rule)
    add_audit_log(db, current_user.username, "create", "alert_rule", rule.id, ip_address=request.client.host)
    return _rule_to_dict(rule)


@router.put("/rules/{rule_id}")
def update_rule(
    rule_id: str, req: AlertRuleUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    for k, v in req.model_dump(exclude_unset=True).items():
        setattr(rule, k, v)
    db.commit()
    db.refresh(rule)
    add_audit_log(db, current_user.username, "update", "alert_rule", rule.id, ip_address=request.client.host)
    return _rule_to_dict(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    db.delete(rule)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "alert_rule", rule_id, ip_address=request.client.host)


@router.post("/rules/batch-delete", status_code=status.HTTP_200_OK)
def batch_delete_rules(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    deleted = db.query(AlertRule).filter(AlertRule.id.in_(ids)).delete(synchronize_session=False)
    db.commit()
    add_audit_log(db, current_user.username, "batch_delete", "alert_rule", f"batch({len(ids)} items)",
                  detail={"deleted": deleted}, ip_address=request.client.host)
    return {"deleted": deleted}

@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if alert.status != "active":
        raise HTTPException(status_code=400, detail="Alert is not active")
    alert.status = "acknowledged"
    alert.acknowledged_at = datetime.now(_BJT)
    alert.acknowledged_by = current_user.id
    db.commit()
    add_audit_log(db, current_user.username, "acknowledge", "alert", alert_id, ip_address=request.client.host)
    return _alert_to_dict(alert)


@router.patch("/{alert_id}/resolve")
def resolve_alert(
    alert_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "resolved"
    alert.resolved_at = datetime.now(_BJT)
    db.commit()
    add_audit_log(db, current_user.username, "resolve", "alert", alert_id, ip_address=request.client.host)
    return _alert_to_dict(alert)
