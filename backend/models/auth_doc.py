import uuid
"""AuthorizationDoc model."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Boolean, Enum, JSON, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base, TimestampMixin


class AuthorizationDoc(Base, TimestampMixin):
    __tablename__ = "authorization_docs"
    __table_args__ = (
        Index("idx_auth_docs_status", "status"),
        Index("idx_auth_docs_valid", "valid_from", "valid_until"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    doc_type: Mapped[str] = mapped_column(
        Enum("penetration_test", "vulnerability_scan", "social_engineering", "other", name="auth_doc_type_v2"),
        nullable=False,
    )
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    scope: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    valid_from: Mapped[datetime] = mapped_column(nullable=False)
    valid_until: Mapped[datetime] = mapped_column(nullable=False)
    approved_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(
        Enum("active", "expired", "revoked", name="auth_doc_status_v2"),
        default="active",
    )
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
