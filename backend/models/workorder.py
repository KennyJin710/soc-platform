import uuid
"""WorkOrder, WorkOrderLog models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Enum, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base, TimestampMixin


class WorkOrder(Base, TimestampMixin):
    __tablename__ = "work_orders"
    __table_args__ = (
        Index("idx_work_orders_v2_status", "status"),
        Index("idx_work_orders_v2_assigned", "assigned_to"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    order_no: Mapped[str] = mapped_column(String(20), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    vuln_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    affected_asset: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    severity: Mapped[str] = mapped_column(
        Enum("critical", "high", "medium", "low", "info", name="wo_severity_v2"),
        default="info",
    )
    priority: Mapped[str] = mapped_column(
        Enum("urgent", "high", "medium", "low", name="wo_priority_v2"),
        default="medium",
    )
    status: Mapped[str] = mapped_column(
        Enum("pending", "in_progress", "pending_verify", "completed", "closed", "cancelled", name="wo_status_v2"),
        default="pending",
    )
    assigned_to: Mapped[Optional[int]] = mapped_column(nullable=True)
    deadline: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    internal_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    closed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)

    logs: Mapped[list["WorkOrderLog"]] = relationship(back_populates="order", cascade="all, delete-orphan")


class WorkOrderLog(Base):
    __tablename__ = "workorder_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    order_id: Mapped[str] = mapped_column(ForeignKey("work_orders.id", ondelete="CASCADE"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    operator: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))

    order: Mapped["WorkOrder"] = relationship(back_populates="logs")
