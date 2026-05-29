"""Credential schemas."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class CredentialCreate(BaseModel):
    name: str = Field(..., max_length=255)
    type: str = Field(..., pattern=r"^(ssh_key|password|ntlm_hash|kerberos|api_key|other)$")
    value: str = Field(..., min_length=1)
    associated_target: Optional[str] = Field(None, max_length=255)
    credential_group: Optional[str] = Field(None, max_length=100)
    valid_until: Optional[datetime] = None


class CredentialUpdate(BaseModel):
    name: Optional[str] = Field(None, max_length=255)
    type: Optional[str] = Field(None, pattern=r"^(ssh_key|password|ntlm_hash|kerberos|api_key|other)$")
    value: Optional[str] = None
    associated_target: Optional[str] = Field(None, max_length=255)
    credential_group: Optional[str] = Field(None, max_length=100)
    valid_until: Optional[datetime] = None
    is_active: Optional[bool] = None


class CredentialResponse(BaseModel):
    id: str
    name: str
    type: str
    associated_target: Optional[str]
    credential_group: Optional[str]
    owner_id: str
    valid_until: Optional[datetime]
    is_active: bool
    last_used_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class CredentialPlaintextResponse(BaseModel):
    id: str
    name: str
    type: str
    value: str


class CredentialGroupResponse(BaseModel):
    group: str
    count: int


class BatchDeleteRequest(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=100)
