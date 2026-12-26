from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Report, ReportFormat, Scan
from app.db.session import get_db
from app.schemas.reports import ReportGenerateRequest, ReportRead
from app.services.report_service import (
    _build_report_context,
    generate_and_store_report,
    render_csv_report,
)

router = APIRouter(prefix="/reports", tags=["reports"])

_MEDIA_TYPES = {
    ReportFormat.HTML: "text/html; charset=utf-8",
    ReportFormat.PDF: "application/pdf",
    ReportFormat.JSON: "application/json",
    ReportFormat.SARIF: "application/sarif+json",
}


@router.get("", response_model=list[ReportRead])
def list_reports(
    scan_id: UUID | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[Report]:
    stmt = select(Report).order_by(Report.created_at.desc())
    if scan_id is not None:
        stmt = stmt.where(Report.scan_id == scan_id)
    return list(db.scalars(stmt).all())


@router.post("/generate", response_model=ReportRead, status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportGenerateRequest,
    db: Session = Depends(get_db),
) -> Report:
    if db.get(Scan, payload.scan_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    try:
        return generate_and_store_report(
            db,
            payload.scan_id,
            payload.format,
            aggressive_redaction=payload.redact,
            include_compliance=payload.include_compliance,
        )
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


@router.get("/scan/{scan_id}")
def generate_and_download_for_scan(
    scan_id: UUID,
    fmt: ReportFormat = Query(default=ReportFormat.HTML, alias="format"),
    redact: bool = Query(default=True),
    inline: bool = Query(default=False),
    include_compliance: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Generate a report for ``scan_id`` and return it directly."""
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    try:
        report = generate_and_store_report(
            db,
            scan_id,
            fmt,
            aggressive_redaction=redact,
            include_compliance=include_compliance,
        )
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    path = Path(report.file_path)
    disposition = "inline" if inline else "attachment"
    return FileResponse(
        path=str(path),
        media_type=_MEDIA_TYPES[report.format],
        filename=path.name,
        headers={"Content-Disposition": f'{disposition}; filename="{path.name}"'},
    )


@router.get("/{report_id}/download")
def download_report(
    report_id: UUID,
    inline: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Download a previously generated report file by report ID."""
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    path = Path(report.file_path)
    if not path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report file not found on disk",
        )
    disposition = "inline" if inline else "attachment"
    return FileResponse(
        path=str(path),
        media_type=_MEDIA_TYPES[report.format],
        filename=path.name,
        headers={"Content-Disposition": f'{disposition}; filename="{path.name}"'},
    )


@router.get("/scan/{scan_id}/csv")
def export_scan_csv(
    scan_id: UUID,
    redact: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> Response:
    """Export findings for a scan as a sanitized CSV file."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    context = _build_report_context(db, scan_id, aggressive_redaction=redact)
    csv_body = render_csv_report(context)
    filename = f"marma-findings-{str(scan_id)[:8]}.csv"
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
