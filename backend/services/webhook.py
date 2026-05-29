"""Webhook service — CRUD, delivery, HMAC signing."""

import hashlib
import hmac
import json
import logging
import time
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional

import httpx
from sqlalchemy.orm import Session

from models.webhook import WebhookConfig, WebhookDeliveryLog

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))

DELIVERY_HEADERS_PREFIX = "X-SecOps-"


def compute_hmac_signature(secret: str, payload_json: str) -> str:
    """Compute HMAC-SHA256 signature for webhook payload."""
    return hmac.new(secret.encode("utf-8"), payload_json.encode("utf-8"), hashlib.sha256).hexdigest()


def create_webhook(db: Session, data: dict, user_id: int) -> WebhookConfig:
    """Create a new webhook config."""
    webhook = WebhookConfig(
        name=data["name"],
        url=data["url"],
        secret=data.get("secret"),
        events=data["events"],
        headers=data.get("headers"),
        retry_count=data.get("retry_count", 3),
        timeout_ms=data.get("timeout_ms", 10000),
        created_by=user_id,
    )
    db.add(webhook)
    db.flush()
    return webhook


def list_webhooks(db: Session, user_id: int, page: int = 1, page_size: int = 20) -> dict:
    """List webhooks for user."""
    q = db.query(WebhookConfig).filter(WebhookConfig.created_by == user_id)
    total = q.count()
    items = q.order_by(WebhookConfig.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "items": items, "page": page, "page_size": page_size}


def get_webhook(db: Session, webhook_id: int, user_id: int) -> Optional[WebhookConfig]:
    """Get webhook detail."""
    return (
        db.query(WebhookConfig)
        .filter(WebhookConfig.id == webhook_id, WebhookConfig.created_by == user_id)
        .first()
    )


def update_webhook(db: Session, webhook_id: int, data: dict, user_id: int) -> Optional[WebhookConfig]:
    """Update webhook config."""
    webhook = get_webhook(db, webhook_id, user_id)
    if not webhook:
        return None
    for k, v in data.items():
        if v is not None and hasattr(webhook, k):
            setattr(webhook, k, v)
    db.flush()
    return webhook


def delete_webhook(db: Session, webhook_id: int, user_id: int) -> bool:
    """Delete webhook."""
    webhook = get_webhook(db, webhook_id, user_id)
    if not webhook:
        return False
    db.delete(webhook)
    db.flush()
    return True


def toggle_webhook(db: Session, webhook_id: int, user_id: int) -> Optional[WebhookConfig]:
    """Toggle webhook active state."""
    webhook = get_webhook(db, webhook_id, user_id)
    if not webhook:
        return None
    webhook.is_active = not webhook.is_active
    db.flush()
    return webhook


def deliver_webhook(
    webhook: WebhookConfig,
    event_type: str,
    payload: dict,
    retry_attempt: int = 0,
) -> WebhookDeliveryLog:
    """Actually deliver a webhook via HTTP POST. Returns delivery log."""
    payload_json = json.dumps(payload, ensure_ascii=False, default=str)
    delivery_id = str(uuid.uuid4())

    headers = {
        "Content-Type": "application/json",
        f"{DELIVERY_HEADERS_PREFIX}Event": event_type,
        f"{DELIVERY_HEADERS_PREFIX}Delivery": delivery_id,
    }
    # HMAC signature if secret is set
    if webhook.secret:
        sig = compute_hmac_signature(webhook.secret, payload_json)
        headers[f"{DELIVERY_HEADERS_PREFIX}Signature"] = f"sha256={sig}"
    # Custom headers
    if webhook.headers:
        headers.update(webhook.headers)

    start = time.monotonic()
    success = False
    response_status = None
    response_body = None

    try:
        with httpx.Client(timeout=webhook.timeout_ms / 1000.0) as client:
            resp = client.post(webhook.url, content=payload_json, headers=headers)
            response_status = resp.status_code
            response_body = resp.text[:4096]
            success = 200 <= resp.status_code < 300
    except Exception as e:
        response_body = str(e)[:4096]
        logger.warning("Webhook delivery failed: id=%s url=%s err=%s", delivery_id, webhook.url, e)

    duration_ms = int((time.monotonic() - start) * 1000)

    log = WebhookDeliveryLog(
        webhook_id=webhook.id,
        event_type=event_type,
        payload=payload,
        request_headers=headers,
        response_status=response_status,
        response_body=response_body,
        duration_ms=duration_ms,
        success=success,
        retry_attempt=retry_attempt,
    )
    return log


def trigger_webhook(db: Session, event_type: str, payload: dict) -> list[str]:
    """Find active webhooks subscribed to event_type and deliver.

    In production, this should dispatch to Celery. For now, synchronous with retry.
    Returns list of delivery IDs.
    """
    webhooks = (
        db.query(WebhookConfig)
        .filter(WebhookConfig.is_active == True)  # noqa: E712
        .all()
    )
    delivery_ids = []
    for wh in webhooks:
        events = wh.events if isinstance(wh.events, list) else []
        if event_type not in events and "*" not in events:
            continue
        # Retry with exponential backoff
        for attempt in range(wh.retry_count + 1):
            log = deliver_webhook(wh, event_type, payload, retry_attempt=attempt)
            db.add(log)
            db.flush()
            delivery_ids.append(str(log.id))
            if log.success:
                break
            if attempt < wh.retry_count:
                time.sleep(2 ** attempt)  # exponential backoff
    return delivery_ids


def list_delivery_logs(db: Session, webhook_id: int, page: int = 1, page_size: int = 20) -> dict:
    """List delivery logs for a webhook."""
    q = db.query(WebhookDeliveryLog).filter(WebhookDeliveryLog.webhook_id == webhook_id)
    total = q.count()
    items = q.order_by(WebhookDeliveryLog.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "items": items, "page": page, "page_size": page_size}
