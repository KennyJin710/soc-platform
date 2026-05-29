"""AuditLog, SystemConfig models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Enum, JSON, Index, Text
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base


class AuditLog(Base):
    """Append-only audit log — no updates or deletes allowed at the application level."""
    __tablename__ = "audit_logs_v2"
    __table_args__ = (
        Index("idx_audit_logs_v2_user", "user_id"),
        Index("idx_audit_logs_v2_action", "action"),
        Index("idx_audit_logs_v2_resource", "resource_type", "resource_id"),
        Index("idx_audit_logs_v2_created", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[Optional[int]] = mapped_column(nullable=True)  # NULL = system
    username: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(50), nullable=False)
    resource_id: Mapped[Optional[int]] = mapped_column(nullable=True)
    detail: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))


class SystemConfig(Base):
    __tablename__ = "system_configs"
    __table_args__ = (
        Index("idx_system_configs_v2_key", "category", "config_key", unique=True),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    config_key: Mapped[str] = mapped_column(String(100), nullable=False)
    config_value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    value_type: Mapped[str] = mapped_column(
        Enum("string", "int", "bool", "json", name="config_value_type_v2"),
        default="string",
    )
    description: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    updated_by: Mapped[Optional[int]] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))
    updated_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))), onupdate=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))
