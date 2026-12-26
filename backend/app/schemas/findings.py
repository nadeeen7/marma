from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, computed_field

from app.db.models import Confidence, FindingStatus, Severity
from engine.compliance import get_compliance_notes


class EvidenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    finding_id: UUID
    request_method: str
    request_url: str
    request_headers: dict[str, Any]
    request_body: str | None
    response_status: int | None
    response_headers: dict[str, Any]
    response_body: str | None
    response_time_ms: int | None
    note: str | None
    created_at: datetime


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_id: UUID
    check_result_id: UUID | None
    check_id: str
    title: str
    severity: Severity
    confidence: Confidence
    owasp_category: str | None
    cwe: str | None
    description: str
    impact: str | None
    remediation: str | None
    status: FindingStatus
    fingerprint: str
    created_at: datetime
    updated_at: datetime

    @computed_field
    @property
    def compliance_notes(self) -> list[str]:
        return get_compliance_notes(self.check_id)


class FindingDetailRead(FindingRead):
    evidence: list[EvidenceRead] = []
    ai_explanation: dict[str, Any] | None = None
    ai_explanation_helpful: bool | None = None
    ai_fix_patch: dict[str, Any] | None = None


class FindingStatusUpdate(BaseModel):
    status: FindingStatus


class EvidenceCreate(BaseModel):
    request_method: str
    request_url: str
    request_headers: dict[str, Any] = {}
    request_body: str | None = None
    response_status: int | None = None
    response_headers: dict[str, Any] = {}
    response_body: str | None = None
    response_time_ms: int | None = None
    note: str | None = None


class AIExplanationSchema(BaseModel):
    in_one_sentence: str = ""
    why_it_matters: str = ""
    how_it_works: str = ""
    fix_steps: list[str] = []
    after_fixing_check: str = ""
    code_fix: str | None = None
    references: list[str] = []
    # Backward-compatible fields for previously cached explanations:
    summary: str = ""
    attacker_motivation: str = ""
    impact: str = ""
    remediation_steps: list[str] = []
    verification_note: str = ""


class AIExplanationResponse(BaseModel):
    status: str
    cached: bool = False
    provider: str | None = None
    model: str | None = None
    explanation: AIExplanationSchema | None = None
    message: str | None = None
    helpful: bool | None = None


class AIExplanationFeedbackRequest(BaseModel):
    helpful: bool


class AIExplanationFeedbackResponse(BaseModel):
    finding_id: UUID
    helpful: bool


class VerificationResultSchema(BaseModel):
    status: str
    check_id: str
    detail: str


class AIFixPatchSchema(BaseModel):
    diff: str
    framework_guess: str
    explanation_note: str
    fix_category: str | None = None
    patch_label: str | None = None
    verification: VerificationResultSchema | None = None


class AIFixPatchResponse(BaseModel):
    status: str
    cached: bool = False
    provider: str | None = None
    model: str | None = None
    diff: str | None = None
    framework_guess: str | None = None
    explanation_note: str | None = None
    fix_category: str | None = None
    patch_label: str | None = None
    verification: VerificationResultSchema | None = None
    message: str | None = None


class AIJobRead(BaseModel):
    job_id: str
    finding_id: UUID
    kind: Literal["explain", "fix"]
    status: Literal["queued", "running", "completed", "failed"]
    stage: str
    result: AIExplanationResponse | AIFixPatchResponse | None = None
    error: str | None = None
