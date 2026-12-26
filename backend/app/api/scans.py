from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import CheckResult, Finding, HttpLog, Scan, ScanStatus, Target
from app.db.session import SessionLocal, get_db
from app.schemas.replay import HttpLogRead
from app.schemas.scans import (
    AttackChainEdgeRead,
    AttackChainNodeRead,
    AttackChainResponse,
    CheckResultRead,
    CompareFindingItem,
    ScanCompareResponse,
    ScanCreate,
    ScanRead,
)
from app.services.scan_service import scan_manager
from engine.chaining import build_attack_chains

router = APIRouter(prefix="/scans", tags=["scans"])


def get_session_factory() -> Callable[[], Session]:
    """Dependency returning the sessionmaker used by background scan threads."""
    return SessionLocal


@router.get("/compare", response_model=ScanCompareResponse)
def compare_scans(
    a: UUID = Query(..., description="Baseline scan ID"),
    b: UUID = Query(..., description="Comparison scan ID"),
    db: Session = Depends(get_db),
) -> ScanCompareResponse:
    """Compare two scans of the same target by finding fingerprint."""
    scan_a = db.get(Scan, a)
    if scan_a is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan 'a' not found")
    scan_b = db.get(Scan, b)
    if scan_b is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan 'b' not found")
    if scan_a.target_id != scan_b.target_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot compare scans from different targets.",
        )

    findings_a = list(db.scalars(select(Finding).where(Finding.scan_id == scan_a.id)).all())
    findings_b = list(db.scalars(select(Finding).where(Finding.scan_id == scan_b.id)).all())

    by_fp_a = {f.fingerprint: f for f in findings_a}
    by_fp_b = {f.fingerprint: f for f in findings_b}

    fps_a = set(by_fp_a.keys())
    fps_b = set(by_fp_b.keys())

    new_items = [
        CompareFindingItem.model_validate(by_fp_b[fp], from_attributes=True)
        for fp in sorted(fps_b - fps_a)
    ]
    fixed_items = [
        CompareFindingItem.model_validate(by_fp_a[fp], from_attributes=True)
        for fp in sorted(fps_a - fps_b)
    ]
    still_open_items = [
        CompareFindingItem.model_validate(by_fp_b[fp], from_attributes=True)
        for fp in sorted(fps_a & fps_b)
    ]

    return ScanCompareResponse(
        scan_a_id=scan_a.id,
        scan_b_id=scan_b.id,
        target_id=scan_a.target_id,
        new=new_items,
        fixed=fixed_items,
        still_open=still_open_items,
        counts={
            "new": len(new_items),
            "fixed": len(fixed_items),
            "still_open": len(still_open_items),
        },
    )


@router.get("", response_model=list[ScanRead])
def list_scans(
    target_id: UUID | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[Scan]:
    stmt = select(Scan).order_by(Scan.created_at.desc())
    if target_id is not None:
        stmt = stmt.where(Scan.target_id == target_id)
    return list(db.scalars(stmt).all())


@router.post("", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreate,
    db: Session = Depends(get_db),
    session_factory: Callable[[], Session] = Depends(get_session_factory),
) -> Scan:
    target = db.get(Target, payload.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    if not target.authorized_confirmed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Target is not authorized for scanning. Call POST /api/v1/targets/"
                f"{target.id}/authorize with confirm=true first."
            ),
        )

    config: dict[str, object] = {
        "include_intrusive": payload.include_intrusive,
        "rate_limit_rps": payload.rate_limit_rps,
        "delay_ms": payload.delay_ms,
        "timeout_s": payload.timeout_s,
    }
    if payload.checks is not None:
        config["checks"] = list(payload.checks)
    if payload.auth_profile_ids is not None:
        config["auth_profile_ids"] = [str(pid) for pid in payload.auth_profile_ids]
    if payload.max_requests is not None:
        config["max_requests"] = payload.max_requests
    if payload.rate_limit_burst is not None:
        config["rate_limit_burst"] = payload.rate_limit_burst
    if payload.bola_sample_ids is not None:
        config["bola_sample_ids"] = payload.bola_sample_ids

    scan = Scan(
        target_id=target.id,
        status=ScanStatus.QUEUED,
        config=config,
        totals={"passed": 0, "finding": 0, "skipped": 0, "failed": 0},
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    scan_manager.start_scan(scan.id, session_factory=session_factory)
    return scan


@router.get("/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: UUID, db: Session = Depends(get_db)) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


@router.post("/{scan_id}/cancel", response_model=ScanRead)
def cancel_scan(scan_id: UUID, db: Session = Depends(get_db)) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    scan_manager.request_cancel(scan.id)
    if scan.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}:
        scan.status = ScanStatus.CANCELLED
        scan.finished_at = datetime.now(UTC)
        db.commit()
        db.refresh(scan)
    return scan


@router.get("/{scan_id}/events")
def stream_scan_events(scan_id: UUID, db: Session = Depends(get_db)) -> StreamingResponse:
    """Stream scan progress events using Server-Sent Events (SSE)."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    return StreamingResponse(
        scan_manager.iter_sse(scan),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/{scan_id}/http-log", response_model=list[HttpLogRead])
def list_scan_http_log(
    scan_id: UUID,
    limit: int = Query(default=500, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[HttpLog]:
    """Return recorded HTTP exchanges for a scan (Traffic tab)."""
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return list(
        db.scalars(
            select(HttpLog)
            .where(HttpLog.scan_id == scan_id)
            .order_by(HttpLog.created_at.asc())
            .limit(limit)
            .offset(offset)
        ).all()
    )


@router.get("/{scan_id}/check-results", response_model=list[CheckResultRead])
def list_scan_check_results(
    scan_id: UUID,
    db: Session = Depends(get_db),
) -> list[CheckResult]:
    """Return per-check execution outcomes for a scan."""
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return list(
        db.scalars(
            select(CheckResult)
            .where(CheckResult.scan_id == scan_id)
            .order_by(CheckResult.created_at.asc())
        ).all()
    )


@router.get("/{scan_id}/attack-chains", response_model=AttackChainResponse)
def get_scan_attack_chains(
    scan_id: UUID,
    db: Session = Depends(get_db),
) -> AttackChainResponse:
    """Return correlated attack-chain nodes and edges for a scan (read-only)."""
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    graph = build_attack_chains(db, scan_id)
    return AttackChainResponse(
        scan_id=scan_id,
        nodes=[
            AttackChainNodeRead(
                id=n.id,
                finding_id=n.finding_id,
                check_id=n.check_id,
                title=n.title,
                severity=n.severity,
                status=n.status,
                method=n.method,
                path=n.path,
                owasp_category=n.owasp_category,
            )
            for n in graph.nodes
        ],
        edges=[
            AttackChainEdgeRead(
                id=e.id,
                source=e.source,
                target=e.target,
                rule_id=e.rule_id,
                reason=e.reason,
            )
            for e in graph.edges
        ],
    )
