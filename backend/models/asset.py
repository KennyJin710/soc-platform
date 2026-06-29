import uuid
"""Asset, AssetTag, AssetGroup, AssetGroupMember models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Boolean, Enum, JSON, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base, TimestampMixin


class Asset(Base, TimestampMixin):
    __tablename__ = "assets"
    __table_args__ = (
        Index("idx_assets_v2_ip", "ip", unique=True),
        Index("idx_assets_v2_hostname", "hostname"),
        Index("idx_assets_v2_business", "business_unit"),
        Index("idx_assets_v2_status", "status"),
        Index("idx_assets_v2_type_status", "asset_type", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    ip: Mapped[str] = mapped_column(String(45), nullable=False)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mac_address: Mapped[Optional[str]] = mapped_column(String(17), nullable=True)
    os_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    os_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    asset_type: Mapped[str] = mapped_column(
        Enum("server", "network_device", "endpoint", "database", "web_app", "other", name="asset_type_v2"),
        default="server",
    )
    business_unit: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    environment: Mapped[str] = mapped_column(
        Enum("production", "staging", "development", "testing", name="environment_v2"),
        default="production",
    )
    owner: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    location: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(
        Enum("pending", "active", "offline", "archived", name="asset_status_v2"),
        default="pending",
    )
    criticality: Mapped[str] = mapped_column(
        Enum("critical", "high", "medium", "low", name="criticality_v2"),
        default="medium",
    )
    first_seen_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    source: Mapped[str] = mapped_column(
        Enum("manual", "scan", "import", "api", name="asset_source_v2"),
        default="manual",
    )


    # v1 compatibility fields (columns exist in DB)
    ip_address: Mapped[str] = mapped_column("ip_address", String(45), nullable=False, index=True)
    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    os: Mapped[Optional[str]] = mapped_column("os", String(128), nullable=True)
    os_info: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    device_type: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    vendor: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    fingerprint: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    # relationships
    tags: Mapped[list["AssetTag"]] = relationship(back_populates="asset", cascade="all, delete-orphan")


class AssetTag(Base):
    __tablename__ = "asset_tags"
    __table_args__ = (
        Index("idx_asset_tags_unique", "asset_id", "tag", unique=True),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    tag: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))

    asset: Mapped["Asset"] = relationship(back_populates="tags")


class AssetGroup(Base, TimestampMixin):
    __tablename__ = "asset_groups"
    __table_args__ = (
        Index("idx_asset_groups_name", "name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    criteria: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(nullable=True)

    members: Mapped[list["AssetGroupMember"]] = relationship(back_populates="group", cascade="all, delete-orphan")


class AssetGroupMember(Base):
    __tablename__ = "asset_group_members"

    group_id: Mapped[str] = mapped_column(String(36), ForeignKey("asset_groups.id", ondelete="CASCADE"), primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)

    group: Mapped["AssetGroup"] = relationship(back_populates="members")
