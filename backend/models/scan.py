"""ScanTask, ScanResult, PipelineStage, StageResult, ScanSchedule models."""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Boolean, Enum, JSON, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base, TimestampMixin


class ScanTask(Base, TimestampMixin):
    __tablename__ = "scan_tasks_v2"
    __table_args__ = (
        Index("idx_scan_tasks_v2_status", "status"),
        Index("idx_scan_tasks_v2_created", "created_by"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    task_type: Mapped[str] = mapped_column(
        Enum("single_scan", "pipeline", name="task_type_v2"),
        nullable=False, default="single_scan",
    )
    targets: Mapped[dict] = mapped_column(JSON, nullable=False)  # [{ip, port, protocol}]
    scan_types: Mapped[dict] = mapped_column(JSON, nullable=False)  # ["port_scan","vuln_scan",...]
    schedule_type: Mapped[str] = mapped_column(
        Enum("immediate", "scheduled", "recurring", name="schedule_type_v2"),
        default="immediate",
    )
    cron_expression: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    status: Mapped[str] = mapped_column(
        Enum("pending", "queued", "running", "completed", "failed", "cancelled", "timeout", name="scan_status_v2"),
        default="pending",
    )
    progress: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    assigned_to: Mapped[Optional[int]] = mapped_column(nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    duration_seconds: Mapped[Optional[int]] = mapped_column(nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    result_summary: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    authorization_doc_id: Mapped[Optional[int]] = mapped_column(nullable=True)

    # relationships
    results: Mapped[list["ScanResult"]] = relationship(back_populates="task", cascade="all, delete-orphan")
    stages: Mapped[list["PipelineStage"]] = relationship(back_populates="task", cascade="all, delete-orphan")


class ScanResult(Base):
    __tablename__ = "scan_results_v2"
    __table_args__ = (
        Index("idx_scan_results_v2_task", "task_id"),
        Index("idx_scan_results_v2_ip_port", "target_ip", "target_port"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    task_id: Mapped[int] = mapped_column(ForeignKey("scan_tasks_v2.id", ondelete="CASCADE"), nullable=False)
    stage_id: Mapped[Optional[int]] = mapped_column(ForeignKey("pipeline_stages_v2.id", ondelete="SET NULL"), nullable=True)
    asset_id: Mapped[Optional[int]] = mapped_column(nullable=True)
    target_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    target_port: Mapped[Optional[int]] = mapped_column(nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    service: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    service_version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    state: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)  # open/closed/filtered
    raw_output: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tool_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))

    task: Mapped["ScanTask"] = relationship(back_populates="results")


class PipelineStage(Base):
    __tablename__ = "pipeline_stages_v2"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    task_id: Mapped[int] = mapped_column(ForeignKey("scan_tasks_v2.id", ondelete="CASCADE"), nullable=False, index=True)
    order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    name: Mapped[str] = mapped_column(String(64), nullable=False)  # discovery, service_scan, vuln_scan, exploit, post_exploit
    engine: Mapped[str] = mapped_column(String(32), nullable=False)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(
        Enum("pending", "running", "completed", "failed", "skipped", "paused", name="stage_status_v2"),
        default="pending",
    )
    progress: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    result_summary: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))

    task: Mapped["ScanTask"] = relationship(back_populates="stages")
    stage_results: Mapped[list["StageResult"]] = relationship(back_populates="stage", cascade="all, delete-orphan")


class StageResult(Base):
    __tablename__ = "stage_results"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    stage_id: Mapped[int] = mapped_column(ForeignKey("pipeline_stages_v2.id", ondelete="CASCADE"), nullable=False, index=True)
    target_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    target_port: Mapped[Optional[int]] = mapped_column(nullable=True)
    raw_output: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    parsed_data: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))

    stage: Mapped["PipelineStage"] = relationship(back_populates="stage_results")


class ScanSchedule(Base, TimestampMixin):
    __tablename__ = "scan_schedules"
    __table_args__ = (
        Index("idx_scan_schedules_active", "is_active"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    task_config: Mapped[dict] = mapped_column(JSON, nullable=False)
    cron_expression: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
