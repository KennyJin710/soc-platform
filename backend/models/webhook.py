import uuid
"""WebhookConfig, WebhookDeliveryLog models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Boolean, JSON, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base, TimestampMixin


class WebhookConfig(Base, TimestampMixin):
    __tablename__ = "webhook_config"
    __table_args__ = (
        Index("idx_webhook_config_active", "is_active"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    secret: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)  # HMAC signing key
    events: Mapped[dict] = mapped_column(JSON, nullable=False)  # subscribed events
    headers: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)  # custom headers
    retry_count: Mapped[int] = mapped_column(Integer, default=3)
    timeout_ms: Mapped[int] = mapped_column(Integer, default=10000)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)


class WebhookDeliveryLog(Base):
    __tablename__ = "webhook_delivery_log"
    __table_args__ = (
        Index("idx_webhook_delivery_log_webhook", "webhook_id"),
        Index("idx_webhook_delivery_log_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    webhook_id: Mapped[str] = mapped_column(ForeignKey("webhook_config.id", ondelete="CASCADE"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    request_headers: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    response_status: Mapped[Optional[int]] = mapped_column(nullable=True)
    response_body: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[Optional[int]] = mapped_column(nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    retry_attempt: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))
