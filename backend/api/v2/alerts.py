"""Alert management routes — rules CRUD, alerts list, acknowledge, resolve, stats."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_write, require_delete
from models.user import User
from schemas.common import PaginatedResponse, PaginationParams
from schemas.alert import (
    AlertRuleCreate,
    AlertRuleUpdate,
    AlertRuleResponse,
    AlertStatsResponse,
    AlertResolveRequest,
    BatchDeleteRequest,
    NotificationResponse,
)
import services.alert as alert_svc

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Alert Rules
# ---------------------------------------------------------------------------

@router.post("/rules", response_model=AlertRuleResponse, status_code=status.HTTP_201_CREATED)
def create_alert_rule(
    body: AlertRuleCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Create a new alert rule."""
    data = body.model_dump()
    rule = alert_svc.create_alert_rule(db, data, user.id)
    return AlertRuleResponse.model_validate(rule)


@router.get("/rules", response_model=PaginatedResponse[AlertRuleResponse])
def list_alert_rules(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    rule_type: Optional[str] = None,
    is_active: Optional[bool] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """List alert rules with pagination and filtering."""
    items, total = alert_svc.list_alert_rules(db, page, page_size, rule_type, is_active)
    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[AlertRuleResponse.model_validate(r) for r in items],
        total=total,
        params=params,
    )


@router.put("/rules/{rule_id}", response_model=AlertRuleResponse)
def update_alert_rule(
    rule_id: str,
    body: AlertRuleUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Update an alert rule."""
    data = body.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(status_code=400, detail="No fields to update")
    rule = alert_svc.update_alert_rule(db, rule_id, data, user.id)
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    return AlertRuleResponse.model_validate(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_alert_rule(
    rule_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(require_delete),
):
    """Delete an alert rule."""
    if not alert_svc.delete_alert_rule(db, rule_id):
        raise HTTPException(status_code=404, detail="Alert rule not found")


@router.post("/rules/batch-delete", status_code=status.HTTP_204_NO_CONTENT)
def batch_delete_rules(
    body: BatchDeleteRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_delete),
):
    """Batch delete alert rules."""
    alert_svc.batch_delete_rules(db, body.ids)


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

@router.get("", response_model=PaginatedResponse[NotificationResponse])
def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None,
    is_read: Optional[bool] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """List alert notifications."""
    items, total = alert_svc.list_alerts(db, page, page_size, severity, is_read)
    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[NotificationResponse.model_validate(a) for a in items],
        total=total,
        params=params,
    )


@router.get("/stats", response_model=AlertStatsResponse)
def alert_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    """Get alert statistics."""
    return AlertStatsResponse(**alert_svc.get_alert_stats(db))


@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Acknowledge an alert (mark as read)."""
    if not alert_svc.acknowledge_alert(db, alert_id, user.id):
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"success": True}


@router.patch("/{alert_id}/resolve")
def resolve_alert(
    alert_id: str,
    body: AlertResolveRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    """Resolve an alert with optional solution note."""
    if not alert_svc.resolve_alert(db, alert_id, user.id, body.solution):
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"success": True}
