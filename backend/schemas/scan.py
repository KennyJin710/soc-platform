"""Scan schemas — request/response models for scan tasks and templates."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Scan Task
# ---------------------------------------------------------------------------

class ScanTaskCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    task_type: str = "single_scan"
    targets: list[dict] = Field(..., min_length=1)  # [{ip, port, protocol}]
    scan_types: list[str] = Field(..., min_length=1)  # ["port_scan", "vuln_scan"]
    schedule_type: str = "immediate"
    cron_expression: Optional[str] = None
    authorization_doc_id: Optional[int] = None


class ScanTaskResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    task_type: str
    targets: dict
    scan_types: dict
    schedule_type: str
    status: str
    progress: int
    created_by: str
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[int] = None
    error_message: Optional[str] = None
    result_summary: Optional[dict] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ScanTaskListResponse(BaseModel):
    id: str
    name: str
    task_type: str
    status: str
    progress: int
    created_by: str
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# Engine info
# ---------------------------------------------------------------------------

class EngineInfo(BaseModel):
    name: str
    available: bool
    version: Optional[str] = None
    description: Optional[str] = None


# ---------------------------------------------------------------------------
# Scan Template
# ---------------------------------------------------------------------------

class ScanTemplateCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    scan_types: list[str] = Field(..., min_length=1)
    engine: str
    config: Optional[dict] = None


class ScanTemplateUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    scan_types: Optional[list[str]] = None
    engine: Optional[str] = None
    config: Optional[dict] = None


class ScanTemplateResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    scan_types: list[str] = []
    engine: str
    config: Optional[dict] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}
