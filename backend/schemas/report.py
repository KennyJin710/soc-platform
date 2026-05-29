"""Report schemas — templates, generation, status transitions."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Report Template
# ---------------------------------------------------------------------------

class ReportTemplate(BaseModel):
    id: str
    name: str
    description: str
    icon: str


# ---------------------------------------------------------------------------
# Generate / Create
# ---------------------------------------------------------------------------

class ReportGenerateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    template: str = Field(..., description="Template key, e.g. security_assessment")
    scan_task_id: Optional[int] = Field(None, description="关联的扫描任务 ID")
    format: str = Field("pdf", pattern="^(pdf|html|markdown)$")
    date_range: Optional[dict] = Field(None, description="日期范围筛选")


# ---------------------------------------------------------------------------
# Response
# ---------------------------------------------------------------------------

class ReportResponse(BaseModel):
    id: str
    title: str
    report_type: str
    status: str
    format: str
    template_name: Optional[str] = None
    content: Optional[str] = None
    file_path: Optional[str] = None
    file_size: Optional[int] = None
    scope: Optional[dict] = None
    reviewed_by: Optional[int] = None
    reviewed_at: Optional[datetime] = None
    published_at: Optional[datetime] = None
    created_by: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ReportStatusUpdate(BaseModel):
    status: str = Field(..., description="目标状态: pending_review, approved, published, archived")


class BatchDeleteRequest(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=100)


class ReportStatsResponse(BaseModel):
    total: int = 0
    draft: int = 0
    pending_review: int = 0
    approved: int = 0
    published: int = 0
    archived: int = 0
