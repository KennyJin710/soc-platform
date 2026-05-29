"""Notification service — CRUD, unread count, trigger helpers, channel dispatch."""

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import func, and_
from sqlalchemy.orm import Session

from models.alert import Notification

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))


def _now() -> datetime:
    return datetime.now(_BJT)


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------

def create_notification(
    db: Session,
    user_id: int,
    title: str,
    content: str | None = None,
    type: str = "info",
    source_type: str | None = None,
    source_id: int | None = None,
) -> Notification:
    """Create a notification for a user."""
    notif = Notification(
        user_id=user_id,
        title=title,
        content=content,
        type=type,
        source_type=source_type,
        source_id=source_id,
    )
    db.add(notif)
    db.commit()
    db.refresh(notif)
    return notif


def list_notifications(
    db: Session,
    user_id: int,
    page: int = 1,
    page_size: int = 20,
    is_read: Optional[bool] = None,
) -> tuple[list[Notification], int]:
    """Return (items, total) for paginated notification list."""
    query = db.query(Notification).filter(Notification.user_id == user_id)

    if is_read is not None:
        query = query.filter(Notification.is_read == is_read)

    total = query.count()
    offset = (page - 1) * page_size
    items = query.order_by(Notification.created_at.desc()).offset(offset).limit(page_size).all()
    return items, total


def mark_as_read(db: Session, notification_id: int, user_id: int) -> bool:
    """Mark a single notification as read. Returns True if updated."""
    notif = (
        db.query(Notification)
        .filter(Notification.id == notification_id, Notification.user_id == user_id)
        .first()
    )
    if not notif:
        return False
    if not notif.is_read:
        notif.is_read = True
        notif.read_at = _now()
        db.commit()
    return True


def mark_all_as_read(db: Session, user_id: str) -> int:
    """Mark all unread notifications as read. Returns count updated."""
    count = (
        db.query(Notification)
        .filter(Notification.user_id == user_id, Notification.is_read == False)
        .update({"is_read": True, "read_at": _now()}, synchronize_session="fetch")
    )
    db.commit()
    return count


def get_unread_count(db: Session, user_id: str) -> int:
    """Get unread notification count for a user."""
    return (
        db.query(func.count(Notification.id))
        .filter(Notification.user_id == user_id, Notification.is_read == False)
        .scalar() or 0
    )


def delete_notification(db: Session, notification_id: int, user_id: int) -> bool:
    """Delete a notification. Returns True if deleted."""
    count = (
        db.query(Notification)
        .filter(Notification.id == notification_id, Notification.user_id == user_id)
        .delete(synchronize_session="fetch")
    )
    if count:
        db.commit()
    return count > 0


def cleanup_old_notifications(db: Session, days: int = 90) -> int:
    """Delete notifications older than N days. Returns count deleted."""
    cutoff = _now() - timedelta(days=days)
    count = (
        db.query(Notification)
        .filter(Notification.created_at < cutoff)
        .delete(synchronize_session="fetch")
    )
    db.commit()
    return count


# ---------------------------------------------------------------------------
# Channel dispatch — used by alert_engine
# ---------------------------------------------------------------------------

import json
import urllib.request
import urllib.error


def send_notification(channel: str, channel_config: dict, title: str, content: str) -> bool:
    """Dispatch a notification to the configured channel (webhook, etc.).

    This is a fire-and-forget helper used by alert_engine.
    Returns True on success, False on failure (errors are logged, never raised).
    """
    try:
        if channel == "webhook":
            url = (channel_config or {}).get("url", "")
            if not url:
                logger.warning("send_notification: webhook URL is empty")
                return False
            payload = json.dumps({"title": title, "content": content}).encode()
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                return 200 <= resp.status < 300
        elif channel == "log":
            logger.info("[notification] %s: %s — %s", channel, title, content)
            return True
        else:
            logger.warning("send_notification: unsupported channel '%s'", channel)
            return False
    except Exception as e:
        logger.error("send_notification failed: %s", e)
        return False


# ---------------------------------------------------------------------------
# Trigger helpers — call from other services
# ---------------------------------------------------------------------------

def notify_new_vuln(db: Session, vuln, user_ids: list[int]):
    """Create notifications for a newly discovered vulnerability."""
    severity_label = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
    title = f"发现{severity_label.get(vuln.severity, '')}漏洞: {vuln.title}"
    content = f"CVE: {vuln.cve_id or 'N/A'} | 严重级别: {vuln.severity}"
    if vuln.affected_component:
        content += f" | 影响组件: {vuln.affected_component}"

    for uid in user_ids:
        try:
            create_notification(
                db,
                user_id=uid,
                title=title,
                content=content,
                type="warning" if vuln.severity in ("critical", "high") else "info",
                source_type="vulnerability",
                source_id=vuln.id,
            )
        except Exception as e:
            logger.error("Failed to notify user %d: %s", uid, e)


def notify_sla_breach(db: Session, vuln, user_ids: list[int]):
    """Create notifications for SLA breach."""
    title = f"SLA 超期告警: {vuln.title}"
    content = f"漏洞 {vuln.title} (ID:{vuln.id}) SLA 截止时间已过，请立即处理。"

    for uid in user_ids:
        try:
            create_notification(
                db,
                user_id=uid,
                title=title,
                content=content,
                type="error",
                source_type="vulnerability",
                source_id=vuln.id,
            )
        except Exception as e:
            logger.error("Failed to notify user %d: %s", uid, e)


def notify_scan_completed(db: Session, task, user_ids: list[int]):
    """Create notifications for scan completion."""
    title = f"扫描完成: {task.name}"
    summary = task.result_summary or {}
    vuln_count = summary.get("vulnerabilities", summary.get("total_vulns", 0))
    content = f"扫描任务 '{task.name}' 已完成，发现 {vuln_count} 个漏洞。"

    for uid in user_ids:
        try:
            create_notification(
                db,
                user_id=uid,
                title=title,
                content=content,
                type="success",
                source_type="scan_task",
                source_id=task.id,
            )
        except Exception as e:
            logger.error("Failed to notify user %d: %s", uid, e)


def notify_scan_failed(db: Session, task, user_ids: list[int]):
    """Create notifications for scan failure."""
    title = f"扫描失败: {task.name}"
    error = task.error_message or "未知错误"
    content = f"扫描任务 '{task.name}' 执行失败: {error}"

    for uid in user_ids:
        try:
            create_notification(
                db,
                user_id=uid,
                title=title,
                content=content,
                type="error",
                source_type="scan_task",
                source_id=task.id,
            )
        except Exception as e:
            logger.error("Failed to notify user %d: %s", uid, e)
