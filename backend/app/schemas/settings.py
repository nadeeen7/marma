from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class AppSettingsRead(BaseModel):
    default_rate_limit_rps: float = Field(default=5.0, gt=0, le=100.0)
    theme: Literal["dark", "light"] = "dark"


class AppSettingsUpdate(BaseModel):
    default_rate_limit_rps: float | None = Field(default=None, gt=0, le=100.0)
    theme: Literal["dark", "light"] | None = None


class PurgeTargetScansRequest(BaseModel):
    target_id: UUID
    confirm_target_name: str = Field(min_length=1)


class PurgeTargetScansResponse(BaseModel):
    target_id: UUID
    target_name: str
    scans_deleted: int
