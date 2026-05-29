"""POC schemas."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class PocCreate(BaseModel):
    name: str = Field(..., max_length=255)
    description: Optional[str] = None
    poc_type: str = Field(..., pattern=r"^(nuclei|python)$")
    target_component: Optional[str] = Field(None, max_length=255)
    cve_id: Optional[str] = Field(None, max_length=50)
    severity: Optional[str] = Field("medium", pattern=r"^(critical|high|medium|low|info)$")
    tags: Optional[list[str]] = None


class PocUpdate(BaseModel):
    name: Optional[str] = Field(None, max_length=255)
    description: Optional[str] = None
    target_component: Optional[str] = Field(None, max_length=255)
    cve_id: Optional[str] = Field(None, max_length=50)
    severity: Optional[str] = Field(None, pattern=r"^(critical|high|medium|low|info)$")
    tags: Optional[list[str]] = None
    status: Optional[str] = Field(None, pattern=r"^(draft|verified|deprecated)$")


class PocStatusUpdate(BaseModel):
    status: str = Field(..., pattern=r"^(draft|verified|deprecated)$")
    comment: Optional[str] = None


class PocResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    poc_type: str
    file_path: str
    file_hash: Optional[str]
    target_component: Optional[str]
    cve_id: Optional[str]
    severity: str
    tags: Optional[list[str]]
    status: str
    execution_count: int
    author_id: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class BatchDeleteRequest(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=100)
