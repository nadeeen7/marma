from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Scan, Target
from app.db.session import get_db
from app.schemas.settings import (
    AppSettingsRead,
    AppSettingsUpdate,
    PurgeTargetScansRequest,
    PurgeTargetScansResponse,
)

router = APIRouter(prefix="/settings", tags=["settings"])

BACKEND_DIR = Path(__file__).resolve().parents[2]
PREFS_PATH = BACKEND_DIR / ".marma-prefs.json"


def _load_prefs() -> AppSettingsRead:
    if not PREFS_PATH.is_file():
        return AppSettingsRead()
    try:
        raw = json.loads(PREFS_PATH.read_text(encoding="utf-8"))
        return AppSettingsRead.model_validate(raw)
    except (ValueError, OSError):
        return AppSettingsRead()


def _save_prefs(prefs: AppSettingsRead) -> None:
    PREFS_PATH.write_text(prefs.model_dump_json(indent=2), encoding="utf-8")


@router.get("", response_model=AppSettingsRead)
def get_app_settings() -> AppSettingsRead:
    return _load_prefs()


@router.patch("", response_model=AppSettingsRead)
def update_app_settings(payload: AppSettingsUpdate) -> AppSettingsRead:
    current = _load_prefs()
    updated = AppSettingsRead(
        default_rate_limit_rps=(
            payload.default_rate_limit_rps
            if payload.default_rate_limit_rps is not None
            else current.default_rate_limit_rps
        ),
        theme=payload.theme if payload.theme is not None else current.theme,
    )
    _save_prefs(updated)
    return updated


@router.post("/purge-scans", response_model=PurgeTargetScansResponse)
def purge_target_scan_data(
    payload: PurgeTargetScansRequest,
    db: Session = Depends(get_db),
) -> PurgeTargetScansResponse:
    """Delete all scan data for a target after verifying the user typed the exact target name."""
    target = db.get(Target, payload.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    if payload.confirm_target_name.strip() != target.name.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirmation name does not match the target name.",
        )

    scans = list(db.scalars(select(Scan).where(Scan.target_id == target.id)).all())
    deleted_count = len(scans)
    for scan in scans:
        db.delete(scan)
    db.commit()

    return PurgeTargetScansResponse(
        target_id=target.id,
        target_name=target.name,
        scans_deleted=deleted_count,
    )
