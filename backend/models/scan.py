"""ScanTask, ScanResult, PipelineStage, StageResult, ScanSchedule models.

Fields match the actual database columns (DESCRIBE scan_tasks).
v2-only fields not yet in DB are commented out with TODO markers.
"""

from datetime import datetime
from typing import Optional

from sqlalchemy import String, Integer, Boolean, Enum, JSON, ForeignKey, Index, Text, Float, DateTime
from sqlalchemy.orm import Mapped, mapped_column, relationship

from models.base import Base, TimestampMixin


class ScanTask(Base):  # NOTE: scan_tasks table has NO updated_at column, do NOT use TimestampMixin
    __tablename__ = "scan_tasks"
    __table_args__ = (
        Index("idx_scan_tasks_v2_status", "status"),
        Index("idx_scan_tasks_v2_created", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4())
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    scan_type: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    ports: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    exclude_ports: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    strategy: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[Optional[str]] = mapped_column(String(16), nullable=True, default="pending")
    progress: Mapped[Optional[int]] = mapped_column(Integer, default=0)
    engine: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    cve_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    vuln_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    db_type: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    result_summary: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    credential_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    schedule: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="discovery")
    environment_type: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    created_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    # NOTE: no updated_at column in scan_tasks table

    # relationships
    results: Mapped[list["ScanResult"]] = relationship(back_populates="task", cascade="all, delete-orphan")
    stages: Mapped[list["PipelineStage"]] = relationship(back_populates="task", cascade="all, delete-orphan")

    # TODO(v2): Add these columns via Alembic migration when ready:
    # description, task_type, targets(JSON), scan_types(JSON), schedule_type,
    # cron_expression, next_run_at, assigned_to, duration_seconds,
    # error_message, authorization_doc_id


class ScanStage(Base):
    """ScanStage (v2-style mapped_column for FK resolution compatibility).

    Replaces legacy ScanStage from legacy.py to fix FK resolution between
    Column-style FK strings and mapped_column-style tables.
    """
    __tablename__ = "scan_stages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4())
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_tasks.id"), nullable=False, index=True)
    order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    engine: Mapped[str] = mapped_column(String(32), nullable=False)
    config: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    status: Mapped[Optional[str]] = mapped_column(String(16), nullable=True, default="pending")
    progress: Mapped[Optional[int]] = mapped_column(Integer, default=0)
    started_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    result_summary: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))


class ScanResult(Base):
    __tablename__ = "scan_results"
    __table_args__ = (
        Index("idx_scan_results_v2_task", "task_id"),
        Index("idx_scan_results_v2_ip_port", "ip", "port"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4())
    task_id: Mapped[str] = mapped_column(ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=False)
    ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    service: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    state: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)  # open/closed/filtered
    script_output: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    task: Mapped["ScanTask"] = relationship(back_populates="results")

    # TODO(v2): Removed fields not in DB — add via Alembic migration when needed:
    # stage_id, asset_id, target_ip, target_port, service_version, raw_output, tool_name, discovered_at


class PipelineStage(Base):
    __tablename__ = "pipeline_stages_v2"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4())
    task_id: Mapped[str] = mapped_column(ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    name: Mapped[str] = mapped_column(String(64), nullable=True)  # discovery, service_scan, vuln_scan, exploit, post_exploit
    engine: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    config: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    progress: Mapped[Optional[int]] = mapped_column(Integer, default=0)
    started_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    result_summary: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: __import__("datetime").datetime.now(__import__("datetime").timezone(__import__("datetime").timedelta(hours=8))))

    task: Mapped["ScanTask"] = relationship(back_populates="stages")
    stage_results: Mapped[list["StageResult"]] = relationship(back_populates="stage", cascade="all, delete-orphan")


class StageResult(Base):
    __tablename__ = "stage_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4())
    stage_id: Mapped[str] = mapped_column(ForeignKey("pipeline_stages_v2.id", ondelete="CASCADE"), nullable=False, index=True)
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

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: __import__("uuid").uuid4())
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    task_config: Mapped[dict] = mapped_column(JSON, nullable=False)
    cron_expression: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
