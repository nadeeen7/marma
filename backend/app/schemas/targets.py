from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.db.models import ScanStatus, SpecSource


class TargetCreate(BaseModel):
    project_id: UUID
    name: str = Field(min_length=1, max_length=200)
    base_url: str = Field(min_length=1, max_length=500)
    allowed_hosts: list[str] = Field(default_factory=list)
    spec_source: SpecSource = SpecSource.NONE

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        return stripped


class TargetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    base_url: str | None = Field(default=None, min_length=1, max_length=500)
    allowed_hosts: list[str] | None = None
    spec_source: SpecSource | None = None
    tech_stack: str | None = Field(default=None, max_length=200)

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        return stripped


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    name: str
    base_url: str
    spec_source: SpecSource
    authorized_confirmed: bool
    authorized_at: datetime | None
    allowed_hosts: list[str]
    tech_stack: str | None = None
    created_at: datetime
    updated_at: datetime


class TargetAuthorizeRequest(BaseModel):
    # Intentionally required with no default so authorization must be explicit.
    confirm: bool


class TargetImportRequest(BaseModel):
    content: str = Field(min_length=1)
    filename_hint: str | None = Field(default=None, max_length=255)


class TargetGraphQLImportRequest(BaseModel):
    url: str = Field(min_length=1, max_length=500)
    auth_profile_id: UUID | None = None
    headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("url")
    @classmethod
    def validate_graphql_url(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped.startswith(("http://", "https://")):
            raise ValueError("url must start with http:// or https://")
        return stripped


class TargetDiscoverRequest(BaseModel):
    active: bool = False
    confirm_active: bool = False
    max_depth: int = Field(default=2, ge=1, le=4)
    max_pages: int = Field(default=25, ge=1, le=100)


class TargetDiscoverResponse(BaseModel):
    target_id: UUID
    active: bool
    endpoints_discovered: int
    endpoints_created: int
    sources: dict[str, int]
    skipped_modules: list[str]
    warnings: list[str]


class TargetImportResponse(BaseModel):
    target_id: UUID
    format: str
    servers: list[str]
    endpoints_parsed: int
    endpoints_created: int
    warnings: list[str]


class TargetTrendPoint(BaseModel):
    scan_id: UUID
    status: ScanStatus
    created_at: datetime
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total: int = 0
    fixed: int = 0
    accepted: int = 0
    false_positive: int = 0
    check_coverage: dict[str, int] = Field(default_factory=dict)
    score: int | None = None
    grade: str | None = None


class ScorecardSeverityBreakdown(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class ScorecardDeductions(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    total: int = 0


class ScorecardGradeCap(BaseModel):
    applied: bool = False
    reason: str | None = None
    maximum_grade: str | None = None


class TargetScorecardResponse(BaseModel):
    target_id: UUID
    scan_id: UUID
    score: int
    grade: str
    open_findings: int
    severity_breakdown: ScorecardSeverityBreakdown
    deductions: ScorecardDeductions
    grade_cap: ScorecardGradeCap
    status_breakdown: dict[str, int] = Field(default_factory=dict)
    check_coverage: dict[str, int] = Field(default_factory=dict)
    calculated_at: datetime


class ApkCandidateEndpointSchema(BaseModel):
    method: str = "GET"
    path: str
    source: str = "apk_static_analysis"
    summary: str | None = None


class ApkSecretFindingSchema(BaseModel):
    kind: str
    masked_preview: str
    location: str = "classes.dex"
    severity: str = "info"


class TargetApkDiscoverResponse(BaseModel):
    target_id: UUID
    package_name: str | None = None
    permissions: list[str] = Field(default_factory=list)
    exported_components: list[str] = Field(default_factory=list)
    cleartext_traffic_permitted: bool | None = None
    candidate_base_urls: list[str] = Field(default_factory=list)
    candidate_endpoints: list[ApkCandidateEndpointSchema] = Field(default_factory=list)
    secret_findings: list[ApkSecretFindingSchema] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class TargetApkConfirmRequest(BaseModel):
    endpoints: list[ApkCandidateEndpointSchema] = Field(default_factory=list)
