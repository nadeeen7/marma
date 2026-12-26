from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import AuthType, RoleHint


class AuthProfileCreate(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    type: AuthType = AuthType.NONE
    header_name: str | None = Field(default=None, max_length=120)
    secret: str | None = None
    refresh_token: str | None = None
    role_hint: RoleHint = RoleHint.NONE
    extra: dict[str, Any] = Field(default_factory=dict)


class AuthProfileUpdate(BaseModel):
    label: str | None = Field(default=None, min_length=1, max_length=120)
    type: AuthType | None = None
    header_name: str | None = Field(default=None, max_length=120)
    secret: str | None = None
    refresh_token: str | None = None
    role_hint: RoleHint | None = None
    extra: dict[str, Any] | None = None


class AuthProfileRead(BaseModel):
    """Public representation of an auth profile — never exposes raw or encrypted secrets."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_id: UUID
    label: str
    type: AuthType
    header_name: str | None
    role_hint: RoleHint
    extra: dict[str, Any]
    has_secret: bool
    secret_hint: str | None
    created_at: datetime
    updated_at: datetime


class AuthProfileTestRequest(BaseModel):
    url: str | None = None


class AuthProfileTestResponse(BaseModel):
    profile_id: UUID
    url: str
    status_code: int | None
    response_time_ms: int | None
    authenticated_likely: bool
    error: str | None = None
