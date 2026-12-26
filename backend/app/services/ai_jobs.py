"""In-memory background job manager for asynchronous AI explanation and fix-patch tasks."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.db.models import Finding, Scan
from app.db.session import SessionLocal
from app.services.ai_service import (
    AIInvalidOutputError,
    AIProviderConfigError,
    AIProviderUnavailableError,
    explain_finding,
    generate_fix_patch,
)

logger = logging.getLogger("marma.ai.jobs")

AIJobKind = Literal["explain", "fix"]
AIJobStatus = Literal["queued", "running", "completed", "failed"]


@dataclass
class AIJobState:
    job_id: str
    finding_id: UUID
    kind: AIJobKind
    status: AIJobStatus
    stage: str
    result: dict[str, Any] | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "finding_id": self.finding_id,
            "kind": self.kind,
            "status": self.status,
            "stage": self.stage,
            "result": self.result,
            "error": self.error,
        }


class AIJobManager:
    """Manages deduplicated background AI jobs per (finding_id, kind)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, AIJobState] = {}
        self._active_by_key: dict[tuple[UUID, AIJobKind], str] = {}

    def get_job(self, job_id: str) -> AIJobState | None:
        with self._lock:
            return self._jobs.get(job_id)

    def start_job(
        self,
        finding_id: UUID,
        kind: AIJobKind,
        *,
        session_factory: Callable[[], Session] = SessionLocal,
        immediate_result: dict[str, Any] | None = None,
    ) -> AIJobState:
        key = (finding_id, kind)
        with self._lock:
            if immediate_result is not None:
                job = AIJobState(
                    job_id=uuid4().hex,
                    finding_id=finding_id,
                    kind=kind,
                    status="completed",
                    stage="Loaded cached result.",
                    result=immediate_result,
                )
                self._jobs[job.job_id] = job
                return job

            existing_id = self._active_by_key.get(key)
            if existing_id is not None:
                existing = self._jobs.get(existing_id)
                if existing is not None and existing.status in {"queued", "running"}:
                    return existing

            initial_stage = (
                "Queued AI explanation..." if kind == "explain" else "Queued AI fix-patch job..."
            )
            job = AIJobState(
                job_id=uuid4().hex,
                finding_id=finding_id,
                kind=kind,
                status="queued",
                stage=initial_stage,
            )
            self._jobs[job.job_id] = job
            self._active_by_key[key] = job.job_id

        thread = threading.Thread(
            target=self._run_job,
            args=(job.job_id, finding_id, kind, session_factory),
            daemon=True,
        )
        thread.start()
        return job

    def _update_stage(self, job_id: str, stage: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None and job.status in {"queued", "running"}:
                job.stage = stage

    def _run_job(
        self,
        job_id: str,
        finding_id: UUID,
        kind: AIJobKind,
        session_factory: Callable[[], Session],
    ) -> None:
        with self._lock:
            job = self._jobs[job_id]
            job.status = "running"
            job.stage = (
                "Analyzing redacted finding evidence with AI..."
                if kind == "explain"
                else "Generating minimal diff patch with AI..."
            )

        try:
            with session_factory() as db:
                if kind == "explain":
                    finding = db.scalar(
                        select(Finding)
                        .options(selectinload(Finding.evidence))
                        .where(Finding.id == finding_id)
                    )
                    if finding is None:
                        raise RuntimeError("Finding not found.")
                    result = explain_finding(db, finding)
                else:
                    finding = db.scalar(
                        select(Finding)
                        .options(
                            selectinload(Finding.evidence),
                            selectinload(Finding.scan).selectinload(Scan.target),
                        )
                        .where(Finding.id == finding_id)
                    )
                    if finding is None:
                        raise RuntimeError("Finding not found.")
                    target = finding.scan.target if finding.scan else None
                    result = generate_fix_patch(
                        db,
                        finding,
                        target=target,
                        on_stage=lambda s: self._update_stage(job_id, s),
                    )
        except (AIProviderUnavailableError, AIInvalidOutputError, AIProviderConfigError) as exc:
            logger.warning(
                "AI job failed job_id=%s kind=%s finding_id=%s error_type=%s",
                job_id,
                kind,
                finding_id,
                type(exc).__name__,
            )
            with self._lock:
                job = self._jobs[job_id]
                job.status = "failed"
                job.stage = "Failed"
                job.error = str(exc)
                if self._active_by_key.get((finding_id, kind)) == job_id:
                    self._active_by_key.pop((finding_id, kind), None)
            return
        except Exception as exc:
            logger.exception(
                "Unexpected AI job failure job_id=%s kind=%s finding_id=%s",
                job_id,
                kind,
                finding_id,
            )
            with self._lock:
                job = self._jobs[job_id]
                job.status = "failed"
                job.stage = "Failed"
                job.error = f"AI task failed unexpectedly ({type(exc).__name__})."
                if self._active_by_key.get((finding_id, kind)) == job_id:
                    self._active_by_key.pop((finding_id, kind), None)
            return

        with self._lock:
            job = self._jobs[job_id]
            job.status = "completed"
            job.stage = "Completed"
            job.result = result
            if self._active_by_key.get((finding_id, kind)) == job_id:
                self._active_by_key.pop((finding_id, kind), None)


ai_job_manager = AIJobManager()
