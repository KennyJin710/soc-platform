import uuid
"""CorrelationRule, CorrelationResult, EventAggregation, AggregationRule, AggregationResult models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Float, Boolean, Integer, JSON, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base, TimestampMixin


class CorrelationRule(Base, TimestampMixin):
    __tablename__ = "correlation_rules"
    __table_args__ = (
        Index("idx_corr_rules_v2_active", "is_active"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    rule_type: Mapped[str] = mapped_column(String(32), default="asset_vuln")
    conditions: Mapped[dict] = mapped_column(JSON, default=list)
    weight: Mapped[float] = mapped_column(Float, default=1.0)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[Optional[int]] = mapped_column(nullable=True)


class CorrelationResult(Base):
    __tablename__ = "correlation_results"
    __table_args__ = (
        Index("idx_corr_results_v2_source", "source_type", "source_id"),
        Index("idx_corr_results_v2_target", "target_type", "target_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[str] = mapped_column(nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str] = mapped_column(nullable=False)
    correlation_score: Mapped[float] = mapped_column(Float, default=0.0)
    correlation_type: Mapped[str] = mapped_column(String(32), default="rule")
    rule_id: Mapped[Optional[int]] = mapped_column(ForeignKey("aggregation_rules.id", ondelete="SET NULL"), nullable=True)
    shared_attributes: Mapped[dict] = mapped_column(JSON, default=list)
    temporal_score: Mapped[float] = mapped_column(Float, default=0.0)
    extra_data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))


class EventAggregation(Base, TimestampMixin):
    """事件聚合 — 将多个相关告警聚合为一个安全事件。"""
    __tablename__ = "event_aggregations"
    __table_args__ = (
        Index("idx_event_agg_v2_type", "aggregation_type"),
        Index("idx_event_agg_v2_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    aggregation_type: Mapped[str] = mapped_column(
        String(32), nullable=False,
    )  # temporal, asset, rule_based, threat_actor, campaign
    start_time: Mapped[datetime] = mapped_column(nullable=False)
    end_time: Mapped[datetime] = mapped_column(nullable=False)
    affected_assets: Mapped[dict] = mapped_column(JSON, default=list)
    affected_rules: Mapped[dict] = mapped_column(JSON, default=list)
    total_alerts: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, default=0)
    low_count: Mapped[int] = mapped_column(Integer, default=0)
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    confidence_score: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(16), default="active")
    related_threat_intel: Mapped[dict] = mapped_column(JSON, default=list)
    extra_data: Mapped[dict] = mapped_column(JSON, default=dict)
    rule_id: Mapped[Optional[int]] = mapped_column(ForeignKey("aggregation_rules.id", ondelete="SET NULL"), nullable=True)
    created_by: Mapped[Optional[int]] = mapped_column(nullable=True)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    acknowledged_by: Mapped[Optional[int]] = mapped_column(nullable=True)

    # relationships
    rule: Mapped[Optional["AggregationRule"]] = relationship(back_populates="aggregations")
    results: Mapped[list["AggregationResult"]] = relationship(back_populates="aggregation", cascade="all, delete-orphan")


class AggregationRule(Base, TimestampMixin):
    """聚合规则 — 定义告警聚合条件和策略。"""
    __tablename__ = "aggregation_rules"
    __table_args__ = (
        Index("idx_agg_rules_v2_active", "is_active"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    aggregation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    conditions: Mapped[dict] = mapped_column(JSON, default=list)
    time_window: Mapped[int] = mapped_column(Integer, default=3600)  # seconds
    max_alerts: Mapped[int] = mapped_column(Integer, default=100)
    strategy: Mapped[str] = mapped_column(String(32), default="merge")  # merge, keep_separate, group_by
    merge_logic: Mapped[dict] = mapped_column(JSON, default=dict)
    severity_logic: Mapped[dict] = mapped_column(JSON, default=dict)
    noise_reduction: Mapped[dict] = mapped_column(JSON, default=dict)
    auto_process: Mapped[bool] = mapped_column(Boolean, default=False)
    auto_escalate: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[Optional[int]] = mapped_column(nullable=True)

    # relationships
    aggregations: Mapped[list["EventAggregation"]] = relationship(back_populates="rule")


class AggregationResult(Base):
    """聚合结果 — 记录每次聚合执行的结果。"""
    __tablename__ = "aggregation_results"
    __table_args__ = (
        Index("idx_agg_results_v2_agg", "aggregation_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    aggregation_id: Mapped[str] = mapped_column(
        ForeignKey("event_aggregations.id", ondelete="CASCADE"), nullable=False,
    )
    rule_id: Mapped[Optional[int]] = mapped_column(ForeignKey("aggregation_rules.id", ondelete="SET NULL"), nullable=True)
    result_data: Mapped[dict] = mapped_column(JSON, default=dict)
    processed_alerts: Mapped[dict] = mapped_column(JSON, default=list)
    merged_alerts: Mapped[dict] = mapped_column(JSON, default=list)
    reduction_count: Mapped[int] = mapped_column(Integer, default=0)
    false_positive_count: Mapped[int] = mapped_column(Integer, default=0)
    execution_time: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))

    aggregation: Mapped["EventAggregation"] = relationship(back_populates="results")
