from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class HttpLogRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_id: UUID
    auth_profile_id: UUID | None
    request_method: str
    request_url: str
    request_headers: dict[str, Any]
    request_body: str | None
    response_status: int | None
    response_headers: dict[str, Any]
    response_body: str | None
    response_time_ms: int | None
    error: str | None
    created_at: datetime


class ReplayRequest(BaseModel):
    method: str | None = Field(default=None, max_length=16)
    url: str | None = None
    headers: dict[str, str] | None = None
    body: str | None = None
    auth_profile_id: UUID | None = None


class RepeaterRequest(BaseModel):
    target_id: UUID | None = None
    scan_id: UUID | None = None
    method: str = Field(default="GET", min_length=1, max_length=16)
    url: str = Field(min_length=1)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    auth_profile_id: UUID | None = None


class HttpResponseSummary(BaseModel):
    log_id: UUID | None = None
    request_method: str
    request_url: str
    request_headers: dict[str, Any]
    request_body: str | None
    response_status: int | None
    response_headers: dict[str, Any]
    response_body: str | None
    response_time_ms: int | None
    error: str | None = None
