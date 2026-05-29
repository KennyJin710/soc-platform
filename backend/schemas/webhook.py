"""Webhook schemas."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, HttpUrl


class WebhookCreate(BaseModel):
    name: str = Field(..., max_length=255)
    url: str = Field(..., max_length=2048)
    secret: Optional[str] = Field(None, max_length=255)
    events: list[str] = Field(..., min_length=1)
    headers: Optional[dict[str, str]] = None
    retry_count: Optional[int] = Field(None, ge=0, le=10)
    timeout_ms: Optional[int] = Field(None, ge=1000, le=30000)


class WebhookUpdate(BaseModel):
    name: Optional[str] = Field(None, max_length=255)
    url: Optional[str] = Field(None, max_length=2048)
    secret: Optional[str] = Field(None, max_length=255)
    events: Optional[list[str]] = None
    headers: Optional[dict[str, str]] = None
    retry_count: Optional[int] = Field(None, ge=0, le=10)
    timeout_ms: Optional[int] = Field(None, ge=1000, le=30000)
    is_active: Optional[bool] = None


class WebhookResponse(BaseModel):
    id: str
    name: str
    url: str
    events: list[str]
    headers: Optional[dict[str, str]]
    retry_count: int
    timeout_ms: int
    is_active: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class WebhookDeliveryResponse(BaseModel):
    id: str
    webhook_id: str
    event_type: str
    response_status: Optional[int]
    duration_ms: Optional[int]
    success: bool
    retry_attempt: int
    created_at: datetime

    model_config = {"from_attributes": True}


class WebhookTestRequest(BaseModel):
    url: Optional[str] = None
    secret: Optional[str] = None
