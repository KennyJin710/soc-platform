import uuid
"""CredentialVault, CredentialUsageLog models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Boolean, Enum, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column

from models.base import Base, TimestampMixin


class CredentialVault(Base, TimestampMixin):
    __tablename__ = "credential_vault"
    __table_args__ = (
        Index("idx_credential_vault_owner", "owner_id"),
        Index("idx_credential_vault_group", "credential_group"),
        Index("idx_credential_vault_active", "is_active"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[str] = mapped_column(
        Enum("ssh_key", "password", "ntlm_hash", "kerberos", "api_key", "other", name="credential_type_v2"),
        nullable=False,
    )
    encrypted_data: Mapped[str] = mapped_column(Text, nullable=False)  # AES-256-GCM
    nonce: Mapped[str] = mapped_column(String(64), nullable=False)  # GCM nonce
    associated_target: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    credential_group: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    valid_until: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)


class CredentialUsageLog(Base):
    __tablename__ = "credential_usage_log"
    __table_args__ = (
        Index("idx_credential_usage_log_credential", "credential_id"),
        Index("idx_credential_usage_log_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    credential_id: Mapped[str] = mapped_column(ForeignKey("credential_vault.id", ondelete="CASCADE"), nullable=False)
    used_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    task_id: Mapped[Optional[int]] = mapped_column(nullable=True)
    purpose: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))
