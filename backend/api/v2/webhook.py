"""Webhook management API — v2 routes."""

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user, require_write, require_delete
from schemas.webhook import (
    WebhookCreate,
    WebhookUpdate,
    WebhookResponse,
    WebhookDeliveryResponse,
)
from services import webhook as webhook_svc

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("", response_model=dict)
def list_webhooks(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """List webhooks."""
    result = webhook_svc.list_webhooks(db, user.id, page, page_size)
    items = [WebhookResponse.model_validate(w) for w in result["items"]]
    return {
        "total": result["total"],
        "page": result["page"],
        "page_size": result["page_size"],
        "items": [i.model_dump() for i in items],
    }


@router.post("", status_code=status.HTTP_201_CREATED, response_model=WebhookResponse)
def create_webhook(
    data: WebhookCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Create a webhook."""
    wh = webhook_svc.create_webhook(db, data.model_dump(), user.id)
    db.commit()
    return WebhookResponse.model_validate(wh)


@router.get("/{webhook_id}", response_model=WebhookResponse)
def get_webhook(
    webhook_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """Get webhook detail."""
    wh = webhook_svc.get_webhook(db, webhook_id, user.id)
    if not wh:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")
    return WebhookResponse.model_validate(wh)


@router.put("/{webhook_id}", response_model=WebhookResponse)
def update_webhook(
    webhook_id: int,
    data: WebhookUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Update webhook config."""
    wh = webhook_svc.update_webhook(db, webhook_id, data.model_dump(exclude_unset=True), user.id)
    if not wh:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")
    db.commit()
    return WebhookResponse.model_validate(wh)


@router.delete("/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_webhook(
    webhook_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_delete),
):
    """Delete webhook."""
    if not webhook_svc.delete_webhook(db, webhook_id, user.id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")
    db.commit()


@router.patch("/{webhook_id}/toggle", response_model=WebhookResponse)
def toggle_webhook(
    webhook_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Enable/disable webhook."""
    wh = webhook_svc.toggle_webhook(db, webhook_id, user.id)
    if not wh:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found")
    db.commit()
    return WebhookResponse.model_validate(wh)


@router.get("/{webhook_id}/deliveries", response_model=dict)
def list_deliveries(
    webhook_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    """List delivery logs for a webhook."""
    result = webhook_svc.list_delivery_logs(db, webhook_id, page, page_size)
    items = [WebhookDeliveryResponse.model_validate(l) for l in result["items"]]
    return {
        "total": result["total"],
        "page": result["page"],
        "page_size": result["page_size"],
        "items": [i.model_dump() for i in items],
    }


@router.post("/test")
def test_webhook(
    db: Session = Depends(get_db),
    user=Depends(require_write),
):
    """Test webhook delivery with a ping event.

    Creates a temporary test delivery to the first active webhook (or uses
    a built-in test URL). Returns delivery result.
    """
    payload = {"test": True, "message": "Ping from SecOps Platform", "timestamp": __import__("datetime").datetime.now().isoformat()}
    delivery_ids = webhook_svc.trigger_webhook(db, "ping", payload)
    db.commit()
    return {"success": True, "delivery_ids": delivery_ids, "message": "Test event dispatched"}
