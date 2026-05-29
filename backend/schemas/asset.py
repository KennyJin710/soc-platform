"""Asset schemas — request/response models."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class AssetCreate(BaseModel):
    ip: str = Field(..., min_length=1, max_length=45)
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    asset_type: str = "server"
    business_unit: Optional[str] = None
    environment: str = "production"
    owner: Optional[str] = None
    location: Optional[str] = None
    criticality: str = "medium"
    tags: list[str] = []


class AssetUpdate(BaseModel):
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    asset_type: Optional[str] = None
    business_unit: Optional[str] = None
    environment: Optional[str] = None
    owner: Optional[str] = None
    location: Optional[str] = None
    status: Optional[str] = None
    criticality: Optional[str] = None


class AssetResponse(BaseModel):
    id: str
    ip: str
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    asset_type: str
    business_unit: Optional[str] = None
    environment: str
    owner: Optional[str] = None
    location: Optional[str] = None
    status: str
    criticality: str
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    source: str
    tags: list[str] = []
    vuln_count: int = 0
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AssetBatchCreateRequest(BaseModel):
    items: list[AssetCreate] = Field(..., min_length=1, max_length=500)


class AssetBatchDeleteRequest(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=500)


class AssetTagRequest(BaseModel):
    tags: list[str] = Field(..., min_length=1, max_length=20)


class AssetStatsResponse(BaseModel):
    total: int
    by_type: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_criticality: dict[str, int] = {}


class AssetGroupCreate(BaseModel):
    name: str
    description: Optional[str] = None
    criteria: Optional[dict] = None


class AssetGroupResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    member_count: int = 0
    created_at: datetime

    model_config = {"from_attributes": True}
