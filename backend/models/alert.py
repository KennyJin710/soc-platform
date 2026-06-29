import uuid
"""AlertRule, Notification models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Boolean, Enum, JSON, ForeignKey, Index, Text, Integer
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base


class AlertRule(Base):  # NOTE: alert_rules table has NO updated_at column, do NOT use TimestampMixin
    __tablename__ = "alert_rules"
    __table_args__ = (
        Index("idx_alert_rules_v2_enabled", "enabled"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    condition: Mapped[dict] = mapped_column(JSON, nullable=False)
    severity: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    channel: Mapped[str] = mapped_column(String(32), nullable=False)
    channel_config: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    cooldown_minutes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, default=0)
    created_at: Mapped[datetime] = mapped_column(
        default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))),
    )

    # TODO(v2): Removed fields not in DB — add via Alembic migration when needed:
    # description, rule_type, conditions (replaced by condition), actions,
    # is_active (replaced by enabled), created_by, updated_at


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (
        Index("idx_notifications_user_read", "user_id", "is_read"),
        Index("idx_notifications_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    content: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    type: Mapped[str] = mapped_column(
        Enum("info", "warning", "error", "success", name="notification_type_v2"),
        default="info",
    )
    source_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    source_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False)
    read_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))
