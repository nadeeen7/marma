"""Read-only Security Intelligence & Posture API endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.db.models import Endpoint, Finding, Project, Scan, ScanStatus, Target
from app.db.session import get_db
from app.schemas.intelligence import IntelligenceOverviewResponse
from engine.intelligence import compute_workspace_intelligence

router = APIRouter(tags=["intelligence"])


def _load_endpoint_templates(
    db: Session,
    scans: list[Scan],
) -> dict[str, list[tuple[str, str]]]:
    target_ids = list({s.target_id for s in scans})
    if not target_ids:
        return {}
    rows = db.execute(
        select(Endpoint.target_id, Endpoint.method, Endpoint.path).where(
            Endpoint.target_id.in_(target_ids)
        )
    ).all()
    by_target: dict[str, list[tuple[str, str]]] = {}
    for tid, method, path in rows:
        by_target.setdefault(str(tid), []).append((str(method), str(path)))
    return by_target


def _load_scans_for_scope(
    db: Session,
    *,
    project_id: UUID | None = None,
    target_id: UUID | None = None,
) -> list[Scan]:
    stmt = (
        select(Scan)
        .options(
            selectinload(Scan.target),
            selectinload(Scan.findings).selectinload(Finding.evidence),
            selectinload(Scan.check_results),
        )
        .order_by(Scan.created_at.desc())
    )
    if target_id is not None:
        stmt = stmt.where(Scan.target_id == target_id)
    elif project_id is not None:
        stmt = stmt.join(Target, Scan.target_id == Target.id).where(Target.project_id == project_id)
    return list(db.scalars(stmt).all())


@router.get("/intelligence/overview", response_model=IntelligenceOverviewResponse)
def get_intelligence_overview(
    project_id: UUID | None = Query(default=None),
    db: Session = Depends(get_db),
) -> IntelligenceOverviewResponse:
    """Return workspace-wide or project-scoped security intelligence."""
    scope = "workspace"
    if project_id is not None:
        if db.get(Project, project_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Project not found",
            )
        scope = "project"

    scans = _load_scans_for_scope(db, project_id=project_id)
    templates_by_target = _load_endpoint_templates(db, scans)
    data = compute_workspace_intelligence(
        scans,
        scope=scope,
        project_id=project_id,
        endpoint_templates_by_target=templates_by_target,
    )

    completed_ts = [
        s.finished_at or s.created_at
        for s in scans
        if s.status == ScanStatus.COMPLETED and (s.finished_at or s.created_at) is not None
    ]
    last_assessed = max(completed_ts) if completed_ts else None

    return IntelligenceOverviewResponse(
        **data,
        project_id=project_id,
        last_assessed_at=last_assessed,
        calculated_at=datetime.now(UTC),
    )


@router.get("/targets/{target_id}/intelligence", response_model=IntelligenceOverviewResponse)
def get_target_intelligence(
    target_id: UUID,
    db: Session = Depends(get_db),
) -> IntelligenceOverviewResponse:
    """Return target-specific security intelligence from its latest completed scan."""
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    scans = _load_scans_for_scope(db, target_id=target_id)
    templates_by_target = _load_endpoint_templates(db, scans)
    data = compute_workspace_intelligence(
        scans,
        scope="target",
        target_id=target_id,
        endpoint_templates_by_target=templates_by_target,
    )

    completed = [s for s in scans if s.status == ScanStatus.COMPLETED]
    latest = max(completed, key=lambda s: s.finished_at or s.created_at) if completed else None

    return IntelligenceOverviewResponse(
        **data,
        project_id=target.project_id,
        target_id=target_id,
        latest_scan_id=latest.id if latest is not None else None,
        last_assessed_at=(latest.finished_at or latest.created_at) if latest is not None else None,
        calculated_at=datetime.now(UTC),
    )
