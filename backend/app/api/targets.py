from datetime import UTC, datetime
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.security import decrypt_secret
from app.db.models import (
    AuthProfile,
    AuthType,
    EndpointSource,
    Project,
    Scan,
    ScanStatus,
    SpecSource,
    Target,
)
from app.db.session import get_db
from app.schemas.targets import (
    ApkCandidateEndpointSchema,
    ApkSecretFindingSchema,
    ScorecardDeductions,
    ScorecardGradeCap,
    ScorecardSeverityBreakdown,
    TargetApkConfirmRequest,
    TargetApkDiscoverResponse,
    TargetAuthorizeRequest,
    TargetCreate,
    TargetDiscoverRequest,
    TargetDiscoverResponse,
    TargetGraphQLImportRequest,
    TargetImportRequest,
    TargetImportResponse,
    TargetRead,
    TargetScorecardResponse,
    TargetTrendPoint,
    TargetUpdate,
)
from engine.discovery import DiscoveryAuthorizationError, run_discovery
from engine.discovery.apk import (
    MAX_APK_BYTES,
    ApkAnalysisError,
    analyze_apk_bytes,
    store_apk_static_findings,
)
from engine.parsers import (
    MAX_PARSE_BYTES,
    ParserError,
    detect_and_parse,
    save_parsed_endpoints,
)
from engine.parsers.common import ParsedEndpoint, ParseResult, load_json_or_yaml
from engine.parsers.graphql_introspection import introspect_graphql
from engine.scorecard import compute_grade, render_scorecard_badge_svg

router = APIRouter(prefix="/targets", tags=["targets"])


@router.get("", response_model=list[TargetRead])
def list_targets(
    project_id: UUID | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[Target]:
    stmt = select(Target).order_by(Target.created_at.desc())
    if project_id is not None:
        stmt = stmt.where(Target.project_id == project_id)
    return list(db.scalars(stmt).all())


@router.post("", response_model=TargetRead, status_code=status.HTTP_201_CREATED)
def create_target(payload: TargetCreate, db: Session = Depends(get_db)) -> Target:
    if db.get(Project, payload.project_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")

    allowed_hosts = [h.strip() for h in payload.allowed_hosts if h.strip()]
    if not allowed_hosts:
        parsed_host = urlsplit(payload.base_url).hostname
        if parsed_host:
            allowed_hosts = [parsed_host]

    target = Target(
        project_id=payload.project_id,
        name=payload.name,
        base_url=payload.base_url,
        spec_source=payload.spec_source,
        authorized_confirmed=False,
        authorized_at=None,
        allowed_hosts=allowed_hosts,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return target


@router.get("/{target_id}", response_model=TargetRead)
def get_target(target_id: UUID, db: Session = Depends(get_db)) -> Target:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    return target


@router.patch("/{target_id}", response_model=TargetRead)
def update_target(
    target_id: UUID,
    payload: TargetUpdate,
    db: Session = Depends(get_db),
) -> Target:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    for field_name, value in payload.model_dump(exclude_unset=True).items():
        setattr(target, field_name, value)
    db.commit()
    db.refresh(target)
    return target


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: UUID, db: Session = Depends(get_db)) -> Response:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    db.delete(target)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{target_id}/authorize", response_model=TargetRead)
def authorize_target(
    target_id: UUID,
    payload: TargetAuthorizeRequest,
    db: Session = Depends(get_db),
) -> Target:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    if payload.confirm is not True:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirm=true is required to authorize scanning for this target.",
        )

    target.authorized_confirmed = True
    target.authorized_at = datetime.now(UTC)
    db.commit()
    db.refresh(target)
    return target


@router.post("/{target_id}/import", response_model=TargetImportResponse)
async def import_target_spec(
    target_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
) -> TargetImportResponse:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    content_type = (request.headers.get("content-type") or "").lower()
    raw_content: str | bytes
    filename_hint: str | None = None

    if "multipart/form-data" in content_type:
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Multipart upload must include a 'file' field.",
            )
        filename_hint = getattr(upload, "filename", None)
        data = await upload.read(MAX_PARSE_BYTES + 1)
        if len(data) > MAX_PARSE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Uploaded file exceeds maximum allowed size ({MAX_PARSE_BYTES} bytes).",
            )
        raw_content = data
    elif "application/json" in content_type:
        body_bytes = await request.body()
        if len(body_bytes) > MAX_PARSE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Request body exceeds maximum allowed size ({MAX_PARSE_BYTES} bytes).",
            )
        try:
            body_json = await request.json()
            parsed_req = TargetImportRequest.model_validate(body_json)
        except (ValueError, ValidationError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid import payload: {exc}",
            ) from exc
        raw_content = parsed_req.content
        filename_hint = parsed_req.filename_hint
    else:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Expected multipart/form-data file upload or application/json body.",
        )

    try:
        parse_result = detect_and_parse(raw_content, filename_hint=filename_hint)
    except ParserError as exc:
        msg = str(exc)
        code = (
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if "exceeds maximum" in msg.lower()
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(status_code=code, detail=msg) from exc

    created_endpoints = save_parsed_endpoints(db, target.id, parse_result)
    target.spec_source = SpecSource.FILE
    # Only persist spec_raw for OpenAPI/Swagger documents (never raw Postman/HAR with secrets).
    if parse_result.format.startswith(("openapi", "swagger")):
        try:
            raw_doc = load_json_or_yaml(raw_content)
            if isinstance(raw_doc, dict):
                target.spec_raw = raw_doc
        except ParserError:
            pass
    db.commit()

    return TargetImportResponse(
        target_id=target.id,
        format=parse_result.format,
        servers=parse_result.servers,
        endpoints_parsed=len(parse_result.endpoints),
        endpoints_created=len(created_endpoints),
        warnings=parse_result.warnings,
    )


@router.post("/{target_id}/import-graphql", response_model=TargetImportResponse)
def import_target_graphql(
    target_id: UUID,
    payload: TargetGraphQLImportRequest,
    db: Session = Depends(get_db),
) -> TargetImportResponse:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    merged_headers: dict[str, str] = dict(payload.headers or {})
    if payload.auth_profile_id is not None:
        profile = db.get(AuthProfile, payload.auth_profile_id)
        if profile is None or profile.target_id != target.id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Auth profile not found for this target",
            )
        secret = decrypt_secret(profile.secret_encrypted) if profile.secret_encrypted else None
        if secret:
            if profile.type in {AuthType.BEARER, AuthType.JWT}:
                merged_headers.setdefault("Authorization", f"Bearer {secret}")
            elif profile.type == AuthType.API_KEY:
                merged_headers.setdefault(profile.header_name or "X-API-Key", secret)
            elif profile.type == AuthType.CUSTOM_HEADER and profile.header_name:
                merged_headers.setdefault(profile.header_name, secret)

    try:
        parse_result = introspect_graphql(
            payload.url,
            headers=merged_headers,
            allowed_hosts=target.allowed_hosts,
        )
    except ParserError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    created_endpoints = save_parsed_endpoints(db, target.id, parse_result)
    target.spec_source = SpecSource.FILE
    db.commit()

    return TargetImportResponse(
        target_id=target.id,
        format=parse_result.format,
        servers=parse_result.servers,
        endpoints_parsed=len(parse_result.endpoints),
        endpoints_created=len(created_endpoints),
        warnings=parse_result.warnings,
    )


@router.post("/{target_id}/discover", response_model=TargetDiscoverResponse)
def discover_target_endpoints(
    target_id: UUID,
    payload: TargetDiscoverRequest,
    db: Session = Depends(get_db),
) -> TargetDiscoverResponse:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    if not target.authorized_confirmed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target is not authorized for discovery. Authorize the target first.",
        )

    if payload.active and not payload.confirm_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Explicit confirm_active=true is required to run active discovery "
                "(crawling and wordlist probing)."
            ),
        )

    try:
        summary = run_discovery(
            db,
            target,
            active=payload.active,
            max_depth=payload.max_depth,
            max_pages=payload.max_pages,
        )
    except DiscoveryAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    return TargetDiscoverResponse(
        target_id=target.id,
        active=summary.active,
        endpoints_discovered=summary.endpoints_discovered,
        endpoints_created=summary.endpoints_created,
        sources=summary.sources,
        skipped_modules=summary.skipped_modules,
        warnings=summary.warnings,
    )


@router.get("/{target_id}/trend", response_model=list[TargetTrendPoint])
def get_target_trend(target_id: UUID, db: Session = Depends(get_db)) -> list[TargetTrendPoint]:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    scans = list(
        db.scalars(
            select(Scan)
            .where(Scan.target_id == target_id)
            .options(selectinload(Scan.findings), selectinload(Scan.check_results))
            .order_by(Scan.created_at.asc())
        ).all()
    )
    if not scans:
        return []

    from engine.scorecard import compute_check_coverage, deduplicate_findings

    points: list[TargetTrendPoint] = []
    for scan in scans:
        unique_findings = deduplicate_findings(scan.findings or [])
        open_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        status_counts = {"fixed": 0, "accepted": 0, "false_positive": 0}
        for f in unique_findings:
            st = f.status.value if hasattr(f.status, "value") else str(f.status).lower()
            sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity).lower()
            if st == "open" and sev in open_sev:
                open_sev[sev] += 1
            elif st in status_counts:
                status_counts[st] += 1

        score: int | None = None
        grade: str | None = None
        if scan.status == ScanStatus.COMPLETED:
            sc = compute_grade(scan)
            score = sc.score
            grade = sc.grade
        points.append(
            TargetTrendPoint(
                scan_id=scan.id,
                status=scan.status,
                created_at=scan.created_at,
                critical=open_sev["critical"],
                high=open_sev["high"],
                medium=open_sev["medium"],
                low=open_sev["low"],
                info=open_sev["info"],
                total=sum(open_sev.values()),
                fixed=status_counts["fixed"],
                accepted=status_counts["accepted"],
                false_positive=status_counts["false_positive"],
                check_coverage=compute_check_coverage(scan.check_results),
                score=score,
                grade=grade,
            )
        )
    return points


def _compute_target_scorecard(db: Session, target_id: UUID) -> TargetScorecardResponse:
    if db.get(Target, target_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    latest_completed = db.scalars(
        select(Scan)
        .where(Scan.target_id == target_id, Scan.status == ScanStatus.COMPLETED)
        .options(selectinload(Scan.findings), selectinload(Scan.check_results))
        .order_by(func.coalesce(Scan.finished_at, Scan.created_at).desc(), Scan.created_at.desc())
        .limit(1)
    ).first()
    if latest_completed is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No completed scan found for this target",
        )

    result = compute_grade(latest_completed)
    return TargetScorecardResponse(
        target_id=target_id,
        scan_id=latest_completed.id,
        score=result.score,
        grade=result.grade,
        open_findings=result.open_findings,
        severity_breakdown=ScorecardSeverityBreakdown(**result.severity_breakdown),
        deductions=ScorecardDeductions(**result.deductions),
        grade_cap=ScorecardGradeCap(
            applied=result.grade_cap.applied,
            reason=result.grade_cap.reason,
            maximum_grade=result.grade_cap.maximum_grade,
        ),
        status_breakdown=result.status_breakdown or {},
        check_coverage=result.check_coverage or {},
        calculated_at=datetime.now(UTC),
    )


@router.get("/{target_id}/scorecard", response_model=TargetScorecardResponse)
def get_target_scorecard(
    target_id: UUID,
    db: Session = Depends(get_db),
) -> TargetScorecardResponse:
    """Calculate and return the Security Scorecard from the target's latest completed scan."""
    return _compute_target_scorecard(db, target_id)


@router.get("/{target_id}/scorecard/badge.svg")
def get_target_scorecard_badge(
    target_id: UUID,
    db: Session = Depends(get_db),
) -> Response:
    """Return a self-contained SVG badge for the target's current security grade."""
    scorecard = _compute_target_scorecard(db, target_id)
    svg = render_scorecard_badge_svg(scorecard.grade)
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache"},
    )


@router.post("/{target_id}/discover/apk", response_model=TargetApkDiscoverResponse)
async def discover_target_apk(
    target_id: UUID,
    file: UploadFile,
    db: Session = Depends(get_db),
) -> TargetApkDiscoverResponse:
    """Statically analyze an uploaded APK for candidate endpoints and hardcoded secrets.

    Pure static analysis: does not make outbound network requests and therefore
    does not require the live-target authorization gate.
    """
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    data = await file.read(MAX_APK_BYTES + 1)
    if len(data) > MAX_APK_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"APK file exceeds maximum allowed size ({MAX_APK_BYTES} bytes).",
        )

    try:
        analysis = analyze_apk_bytes(data)
    except ApkAnalysisError as exc:
        msg = str(exc)
        code = (
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
            if "exceeds maximum" in msg.lower()
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(status_code=code, detail=msg) from exc

    store_apk_static_findings(db, target, analysis)

    return TargetApkDiscoverResponse(
        target_id=target.id,
        package_name=analysis.package_name,
        permissions=analysis.permissions,
        exported_components=analysis.exported_components,
        cleartext_traffic_permitted=analysis.cleartext_traffic_permitted,
        candidate_base_urls=analysis.candidate_base_urls,
        candidate_endpoints=[
            ApkCandidateEndpointSchema(
                method=ep.method,
                path=ep.path,
                source=ep.source,
                summary=ep.summary,
            )
            for ep in analysis.candidate_endpoints
        ],
        secret_findings=[
            ApkSecretFindingSchema(
                kind=sec.kind,
                masked_preview=sec.masked_preview,
                location=sec.location,
                severity=sec.severity,
            )
            for sec in analysis.secret_findings
        ],
        warnings=analysis.warnings,
    )


@router.post("/{target_id}/discover/apk/confirm", response_model=TargetImportResponse)
def confirm_target_apk_endpoints(
    target_id: UUID,
    payload: TargetApkConfirmRequest,
    db: Session = Depends(get_db),
) -> TargetImportResponse:
    """Persist user-selected candidate endpoints from APK static analysis."""
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    parsed_eps = [
        ParsedEndpoint(
            method=ep.method.upper(),
            path=ep.path,
            summary=ep.summary or "Confirmed from APK static analysis",
            source=EndpointSource.DISCOVERED,
            tags=["apk_static_analysis"],
        )
        for ep in payload.endpoints
        if ep.path.strip()
    ]
    parse_result = ParseResult(endpoints=parsed_eps, format="apk_static_analysis")
    created = save_parsed_endpoints(db, target.id, parse_result)
    return TargetImportResponse(
        target_id=target.id,
        format="apk_static_analysis",
        servers=[],
        endpoints_parsed=len(parsed_eps),
        endpoints_created=len(created),
        warnings=[],
    )
