from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import EndpointSource


class EndpointRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target_id: UUID
    method: str
    path: str
    summary: str | None
    params: dict[str, Any] | list[Any]
    request_schema: dict[str, Any] | None
    requires_auth: bool
    source: EndpointSource
    is_shadow: bool
    safe_to_mutate: bool
    protocol: str = "rest"
    created_at: datetime
    updated_at: datetime


class EndpointUpdate(BaseModel):
    summary: str | None = None
    params: dict[str, Any] | list[Any] | None = None
    request_schema: dict[str, Any] | None = None
    requires_auth: bool | None = None
    is_shadow: bool | None = None
    safe_to_mutate: bool | None = None


class EndpointSafeToMutateRequest(BaseModel):
    safe_to_mutate: bool = Field(...)
