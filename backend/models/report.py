import uuid
"""Report model."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Enum, JSON, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base, TimestampMixin


class Report(Base, TimestampMixin):
    __tablename__ = "reports_v2"
    __table_args__ = (
        Index("idx_reports_v2_type_status", "report_type", "status"),
        Index("idx_reports_v2_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    report_type: Mapped[str] = mapped_column(
        Enum("scan", "compliance", "periodic", name="report_type_v2"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        Enum("draft", "pending_review", "approved", "published", "archived", name="report_status_v2"),
        default="draft",
    )
    format: Mapped[str] = mapped_column(
        Enum("pdf", "html", "markdown", name="report_format_v2"),
        default="pdf",
    )
    template_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    content: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    file_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    file_size: Mapped[Optional[int]] = mapped_column(nullable=True)
    scope: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    reviewed_by: Mapped[Optional[int]] = mapped_column(nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    published_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
