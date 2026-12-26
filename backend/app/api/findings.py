from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from app.db.models import Evidence, Finding, FindingStatus, Scan, Severity, Target
from app.db.session import get_db
from app.schemas.findings import (
    AIExplanationFeedbackRequest,
    AIExplanationFeedbackResponse,
    AIExplanationResponse,
    AIFixPatchResponse,
    AIJobRead,
    EvidenceCreate,
    EvidenceRead,
    FindingDetailRead,
    FindingRead,
    FindingStatusUpdate,
)
from app.services.ai_jobs import ai_job_manager
from app.services.ai_service import (
    AIInvalidOutputError,
    AIProviderConfigError,
    AIProviderUnavailableError,
    explain_finding,
    generate_fix_patch,
)
from app.services.report_service import render_finding_markdown
from engine.http_client import redact_headers, redact_url, truncate_body

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=list[FindingRead])
def list_findings(
    scan_id: UUID | None = Query(default=None),
    severity: Severity | None = Query(default=None),
    finding_status: FindingStatus | None = Query(default=None, alias="status"),
    check_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[Finding]:
    stmt = select(Finding).order_by(Finding.created_at.desc()).limit(limit).offset(offset)
    if scan_id is not None:
        stmt = stmt.where(Finding.scan_id == scan_id)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if finding_status is not None:
        stmt = stmt.where(Finding.status == finding_status)
    if check_id is not None:
        stmt = stmt.where(Finding.check_id == check_id)
    return list(db.scalars(stmt).all())


@router.get("/{finding_id}", response_model=FindingDetailRead)
def get_finding(finding_id: UUID, db: Session = Depends(get_db)) -> Finding:
    finding = db.scalar(
        select(Finding).options(selectinload(Finding.evidence)).where(Finding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return finding


@router.patch("/{finding_id}", response_model=FindingRead)
def update_finding_status(
    finding_id: UUID,
    payload: FindingStatusUpdate,
    db: Session = Depends(get_db),
) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    finding.status = payload.status
    db.commit()
    db.refresh(finding)
    return finding


@router.post(
    "/{finding_id}/evidence",
    response_model=EvidenceRead,
    status_code=status.HTTP_201_CREATED,
)
def add_finding_evidence(
    finding_id: UUID,
    payload: EvidenceCreate,
    db: Session = Depends(get_db),
) -> Evidence:
    """Attach a custom redacted evidence exchange (e.g. from the Repeater) to a finding."""
    if db.get(Finding, finding_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    ev = Evidence(
        finding_id=finding_id,
        request_method=payload.request_method.upper(),
        request_url=redact_url(payload.request_url),
        request_headers=redact_headers(payload.request_headers or {}),
        request_body=truncate_body(payload.request_body),
        response_status=payload.response_status,
        response_headers=redact_headers(payload.response_headers or {}),
        response_body=truncate_body(payload.response_body),
        response_time_ms=payload.response_time_ms,
        note=payload.note,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


@router.get("/{finding_id}/markdown")
def export_finding_markdown(
    finding_id: UUID,
    redact: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> Response:
    """Export a single finding as a Markdown bug-report template."""
    finding = db.scalar(
        select(Finding).options(selectinload(Finding.evidence)).where(Finding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    markdown = render_finding_markdown(finding, aggressive_redaction=redact)
    return Response(
        content=markdown,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="finding-{finding.id}.md"',
        },
    )


@router.post("/{finding_id}/explain", response_model=AIExplanationResponse)
def explain_finding_endpoint(
    finding_id: UUID,
    db: Session = Depends(get_db),
) -> AIExplanationResponse:
    """Generate or return a cached structured AI explanation for a finding."""
    finding = db.scalar(
        select(Finding).options(selectinload(Finding.evidence)).where(Finding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    try:
        result = explain_finding(db, finding)
    except AIProviderUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    except AIInvalidOutputError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    except AIProviderConfigError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return AIExplanationResponse.model_validate(result)


@router.post(
    "/{finding_id}/explain/jobs",
    response_model=AIJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
def start_explain_job(
    finding_id: UUID,
    db: Session = Depends(get_db),
) -> AIJobRead:
    """Start (or reuse) an asynchronous AI explanation job for a finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    bind = db.get_bind()
    factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    job = ai_job_manager.start_job(finding_id, "explain", session_factory=factory)
    return AIJobRead.model_validate(job.to_dict())


@router.get("/{finding_id}/explain/jobs/{job_id}", response_model=AIJobRead)
def get_explain_job(
    finding_id: UUID,
    job_id: str,
) -> AIJobRead:
    """Poll status/result of an asynchronous AI explanation job."""
    job = ai_job_manager.get_job(job_id)
    if job is None or job.finding_id != finding_id or job.kind != "explain":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI job not found")
    return AIJobRead.model_validate(job.to_dict())


@router.post("/{finding_id}/explain/feedback", response_model=AIExplanationFeedbackResponse)
def explain_finding_feedback(
    finding_id: UUID,
    payload: AIExplanationFeedbackRequest,
    db: Session = Depends(get_db),
) -> AIExplanationFeedbackResponse:
    """Store developer helpfulness feedback (thumbs up/down) for an AI explanation."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    finding.ai_explanation_helpful = payload.helpful
    db.commit()
    return AIExplanationFeedbackResponse(finding_id=finding.id, helpful=payload.helpful)


@router.post("/{finding_id}/generate-fix", response_model=AIFixPatchResponse)
def generate_finding_fix_patch(
    finding_id: UUID,
    db: Session = Depends(get_db),
) -> AIFixPatchResponse:
    """Generate (or return cached) AI fix patch and verify it against an isolated mock server."""
    finding = db.scalar(
        select(Finding)
        .options(
            selectinload(Finding.evidence), selectinload(Finding.scan).selectinload(Scan.target)
        )
        .where(Finding.id == finding_id)
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    target: Target | None = finding.scan.target if finding.scan else None
    try:
        result = generate_fix_patch(db, finding, target=target)
    except AIProviderUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    except AIInvalidOutputError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    except AIProviderConfigError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return AIFixPatchResponse.model_validate(result)


@router.post(
    "/{finding_id}/generate-fix/jobs",
    response_model=AIJobRead,
    status_code=status.HTTP_202_ACCEPTED,
)
def start_fix_patch_job(
    finding_id: UUID,
    db: Session = Depends(get_db),
) -> AIJobRead:
    """Start (or reuse) an asynchronous AI fix-patch generation + verification job."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")

    bind = db.get_bind()
    factory = sessionmaker(autocommit=False, autoflush=False, bind=bind)
    job = ai_job_manager.start_job(finding_id, "fix", session_factory=factory)
    return AIJobRead.model_validate(job.to_dict())


@router.get("/{finding_id}/generate-fix/jobs/{job_id}", response_model=AIJobRead)
def get_fix_patch_job(
    finding_id: UUID,
    job_id: str,
) -> AIJobRead:
    """Poll status/result of an asynchronous AI fix-patch job."""
    job = ai_job_manager.get_job(job_id)
    if job is None or job.finding_id != finding_id or job.kind != "fix":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI job not found")
    return AIJobRead.model_validate(job.to_dict())


@router.get("/{finding_id}/generate-fix", response_model=AIFixPatchResponse)
def get_finding_fix_patch(
    finding_id: UUID,
    db: Session = Depends(get_db),
) -> AIFixPatchResponse:
    """Return the cached AI fix patch and verification status for a finding."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    if not isinstance(finding.ai_fix_patch, dict) or "diff" not in finding.ai_fix_patch:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No AI fix patch has been generated for this finding yet.",
        )
    cached = dict(finding.ai_fix_patch)
    cached["cached"] = True
    return AIFixPatchResponse.model_validate(cached)


@router.get("/{finding_id}/fix.patch")
def download_finding_fix_patch(
    finding_id: UUID,
    db: Session = Depends(get_db),
) -> Response:
    """Download the cached AI fix patch as a .patch file."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    if not isinstance(finding.ai_fix_patch, dict) or not finding.ai_fix_patch.get("diff"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No AI fix patch has been generated for this finding yet.",
        )
    diff_text = str(finding.ai_fix_patch["diff"])
    if not diff_text.endswith("\n"):
        diff_text += "\n"
    return Response(
        content=diff_text,
        media_type="text/x-diff; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="finding-{finding.id}.patch"',
        },
    )
