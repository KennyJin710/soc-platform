import uuid
"""CustomPoc model."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Enum, JSON, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base, TimestampMixin


class CustomPoc(Base, TimestampMixin):
    __tablename__ = "custom_poc"
    __table_args__ = (
        Index("idx_custom_poc_type_status", "poc_type", "status"),
        Index("idx_custom_poc_severity", "severity"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    poc_type: Mapped[str] = mapped_column(
        Enum("nuclei", "python", name="poc_type_v2"),
        nullable=False,
    )
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)  # SHA256
    target_component: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    severity: Mapped[str] = mapped_column(
        Enum("critical", "high", "medium", "low", "info", name="poc_severity_v2"),
        default="medium",
    )
    tags: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    author_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("draft", "verified", "deprecated", name="poc_status_v2"),
        default="draft",
    )
    execution_count: Mapped[int] = mapped_column(Integer, default=0)
    last_executed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
