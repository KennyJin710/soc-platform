"""Alert rule & notification schemas."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Alert Rule
# ---------------------------------------------------------------------------

class AlertRuleCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    rule_type: str = Field(..., pattern="^(vuln_severity|sla_breach|scan_failure|asset_change|custom)$")
    conditions: dict = Field(..., description="触发条件 JSON")
    actions: dict = Field(..., description="告警动作 JSON")
    is_active: bool = True


class AlertRuleUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    rule_type: Optional[str] = Field(None, pattern="^(vuln_severity|sla_breach|scan_failure|asset_change|custom)$")
    conditions: Optional[dict] = None
    actions: Optional[dict] = None
    is_active: Optional[bool] = None


class AlertRuleResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    rule_type: str
    conditions: dict
    actions: dict
    is_active: bool
    created_by: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class BatchDeleteRequest(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=100)


class AlertStatsResponse(BaseModel):
    total_rules: int = 0
    active_rules: int = 0
    total_alerts: int = 0
    active_alerts: int = 0
    acknowledged_alerts: int = 0
    resolved_alerts: int = 0


# ---------------------------------------------------------------------------
# Notification
# ---------------------------------------------------------------------------

class NotificationResponse(BaseModel):
    id: str
    user_id: str
    title: str
    content: Optional[str] = None
    type: str
    source_type: Optional[str] = None
    source_id: Optional[int] = None
    is_read: bool = False
    read_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class UnreadCountResponse(BaseModel):
    count: int = 0


class AlertResolveRequest(BaseModel):
    solution: Optional[str] = Field(None, max_length=2000)
