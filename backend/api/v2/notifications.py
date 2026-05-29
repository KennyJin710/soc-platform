"""Notification routes — list, unread count, mark read, delete."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from api.deps import get_db, get_current_user
from models.user import User
from schemas.common import PaginatedResponse, PaginationParams
from schemas.alert import NotificationResponse, UnreadCountResponse
import services.notification as notif_svc

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Unread count
# ---------------------------------------------------------------------------

@router.get("/unread-count", response_model=UnreadCountResponse)
def unread_count(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Get unread notification count."""
    return UnreadCountResponse(count=notif_svc.get_unread_count(db, user.id))


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------

@router.get("", response_model=PaginatedResponse[NotificationResponse])
def list_notifications(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    is_read: Optional[bool] = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """List notifications for current user with pagination."""
    items, total = notif_svc.list_notifications(db, user.id, page, page_size, is_read)
    params = PaginationParams(page=page, page_size=page_size)
    return PaginatedResponse.create(
        items=[NotificationResponse.model_validate(n) for n in items],
        total=total,
        params=params,
    )


# ---------------------------------------------------------------------------
# Mark read
# ---------------------------------------------------------------------------

@router.post("/{notification_id}/read")
def mark_as_read(
    notification_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Mark a single notification as read."""
    if not notif_svc.mark_as_read(db, notification_id, user.id):
        raise HTTPException(status_code=404, detail="Notification not found")
    return {"success": True}


@router.post("/read-all")
def mark_all_as_read(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Mark all notifications as read."""
    count = notif_svc.mark_all_as_read(db, user.id)
    return {"success": True, "updated": count}


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------

@router.delete("/{notification_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_notification(
    notification_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Delete a notification."""
    if not notif_svc.delete_notification(db, notification_id, user.id):
        raise HTTPException(status_code=404, detail="Notification not found")
