import uuid
"""ThreatSource, ThreatFeed, IOC, AlertThreatIntel models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Float, Boolean, Enum, JSON, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base, TimestampMixin


class ThreatSource(Base, TimestampMixin):
    __tablename__ = "threat_sources"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    source_type: Mapped[str] = mapped_column(String(32), default="api")
    base_url: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    api_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_sync_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    sync_interval: Mapped[int] = mapped_column(Integer, default=3600)
    created_by: Mapped[Optional[int]] = mapped_column(nullable=True)

    feeds: Mapped[list["ThreatFeed"]] = relationship(back_populates="source", cascade="all, delete-orphan")
    iocs: Mapped[list["IOC"]] = relationship(back_populates="source")


class ThreatFeed(Base, TimestampMixin):
    __tablename__ = "threat_feeds"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    source_id: Mapped[str] = mapped_column(ForeignKey("threat_sources.id", ondelete="CASCADE"), nullable=False)
    feed_type: Mapped[str] = mapped_column(String(32), default="api")
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    update_schedule: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_update_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    next_update_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    total_iocs: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[Optional[int]] = mapped_column(nullable=True)

    source: Mapped["ThreatSource"] = relationship(back_populates="feeds")
    iocs: Mapped[list["IOC"]] = relationship(back_populates="feed")


class IOC(Base, TimestampMixin):
    __tablename__ = "iocs"
    __table_args__ = (
        Index("idx_iocs_value", "value"),
        Index("idx_iocs_type", "ioc_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    ioc_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[Optional[int]] = mapped_column(ForeignKey("threat_sources.id"), nullable=True)
    feed_id: Mapped[Optional[int]] = mapped_column(ForeignKey("threat_feeds.id"), nullable=True)
    threat_type: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    threat_actor: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    malware_family: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    confidence_score: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    status: Mapped[str] = mapped_column(String(16), default="active")
    first_seen: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    expiration_date: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    tags: Mapped[dict] = mapped_column(JSON, default=list)
    raw_data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[Optional[int]] = mapped_column(nullable=True)

    source: Mapped["ThreatSource"] = relationship(back_populates="iocs")
    feed: Mapped["ThreatFeed"] = relationship(back_populates="iocs")


class AlertThreatIntel(Base, TimestampMixin):
    __tablename__ = "alert_threat_intel"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    threat_intel_id: Mapped[str] = mapped_column(ForeignKey("threat_intel.id", ondelete="CASCADE"), nullable=False)
    ioc_id: Mapped[Optional[int]] = mapped_column(nullable=True)
    match_type: Mapped[str] = mapped_column(String(32), default="exact")
    match_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    correlation_score: Mapped[int] = mapped_column(Integer, default=0)
    is_processed: Mapped[bool] = mapped_column(Boolean, default=False)
    processed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    processed_by: Mapped[Optional[int]] = mapped_column(nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
