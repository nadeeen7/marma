from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.db.models import ReportFormat


class ReportGenerateRequest(BaseModel):
    scan_id: UUID
    format: ReportFormat
    redact: bool = True
    include_compliance: bool = False


class ReportRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_id: UUID
    format: ReportFormat
    file_path: str
    created_at: datetime
