from __future__ import annotations

import hashlib
import queue
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AuthProfile,
    Endpoint,
    Evidence,
    Finding,
    FindingStatus,
    HttpLog,
    Scan,
    ScanStatus,
    Target,
)
from app.db.models import CheckResult as CheckResultModel
from engine.base import BaseCheck, CheckResult, EvidenceData, FindingData, Status
from engine.context import DecryptedAuthProfile, EndpointSnapshot, ScanContext, TargetSnapshot
from engine.http_client import (
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_RPS,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT_S,
    HttpExchange,
    LoggedHttpClient,
    _collect_secret_variants,
    redact_headers,
    redact_url,
    scrub_secrets,
    truncate_body,
)
from engine.narrative import enrich_finding_narrative
from engine.registry import discover_checks

_WHITESPACE_RE = re.compile(r"\s+")


class AuthorizationError(RuntimeError):
    """Raised when attempting to scan a target without confirmed authorization."""


@dataclass(slots=True)
class ProgressEvent:
    """Structured scan progress event emitted for SSE or observers."""

    event_type: str
    scan_id: UUID
    status: str | None = None
    check_id: str | None = None
    message: str | None = None
    totals: dict[str, int] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


def generate_fingerprint(check_id: str, method: str | None, path: str | None, title: str) -> str:
    """Generate a stable SHA-256 fingerprint for scan-to-scan finding comparison."""
    norm_check = check_id.strip().lower()
    norm_method = (method or "").strip().upper()

    raw_path = (path or "/").strip()
    if "://" in raw_path:
        raw_path = urlsplit(raw_path).path or "/"
    else:
        raw_path = raw_path.split("?", 1)[0].split("#", 1)[0] or "/"
    norm_path = raw_path.lower()
    if not norm_path.startswith("/"):
        norm_path = f"/{norm_path}"
    if len(norm_path) > 1:
        norm_path = norm_path.rstrip("/")

    norm_title = _WHITESPACE_RE.sub(" ", title.strip().lower())
    payload = f"{norm_check}|{norm_method}|{norm_path}|{norm_title}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _is_intrusive_enabled(config: dict[str, Any]) -> bool:
    for key in ("include_intrusive", "allow_intrusive", "intrusive"):
        if key in config:
            return bool(config[key])
    return False


def _select_checks(
    available_checks: Sequence[BaseCheck],
    config: dict[str, Any],
) -> list[BaseCheck]:
    selected = config.get("checks")
    if selected is None:
        selected = config.get("selected_checks")
    if selected is None or selected == "all" or selected == ["all"]:
        return list(available_checks)
    if not selected:
        return []

    by_id = {check.id: check for check in available_checks}
    result: list[BaseCheck] = []
    for check_id in selected:
        if check_id in by_id:
            result.append(by_id[check_id])
    return result


def _is_scan_cancelled(
    db: Session,
    scan_id: UUID,
    cancel_event: threading.Event | None,
) -> bool:
    if cancel_event is not None and cancel_event.is_set():
        return True
    status = db.scalar(select(Scan.status).where(Scan.id == scan_id))
    return status == ScanStatus.CANCELLED


def _emit(
    event: ProgressEvent,
    on_event: Callable[[ProgressEvent], None] | None,
    event_queue: queue.Queue[ProgressEvent] | None,
) -> None:
    if on_event is not None:
        on_event(event)
    if event_queue is not None:
        event_queue.put(event)


def _derive_method_and_path(finding: FindingData) -> tuple[str, str]:
    method = finding.method
    path = finding.path
    if (not method or not path) and finding.evidence:
        first = finding.evidence[0]
        if not method:
            method = first.request_method
        if not path:
            path = urlsplit(first.request_url).path or "/"
    return method or "", path or "/"


def _build_redacted_evidence_model(
    finding_id: UUID,
    evidence: EvidenceData,
    *,
    extra_sensitive_headers: set[str],
    extra_sensitive_params: set[str],
    secret_values: set[str],
    max_body_bytes: int,
) -> Evidence:
    safe_url = redact_url(
        evidence.request_url,
        extra_sensitive_params=extra_sensitive_params,
        secret_values=secret_values,
    )
    safe_req_headers = redact_headers(
        evidence.request_headers or {},
        extra_sensitive_headers=extra_sensitive_headers,
        secret_values=secret_values,
    )
    safe_resp_headers = redact_headers(
        evidence.response_headers or {},
        extra_sensitive_headers=extra_sensitive_headers,
        secret_values=secret_values,
    )
    safe_req_body = truncate_body(
        scrub_secrets(evidence.request_body, secret_values),
        max_body_bytes,
    )
    safe_resp_body = truncate_body(
        scrub_secrets(evidence.response_body, secret_values),
        max_body_bytes,
    )
    safe_note = scrub_secrets(evidence.note, secret_values)

    return Evidence(
        finding_id=finding_id,
        request_method=evidence.request_method.upper(),
        request_url=safe_url,
        request_headers=safe_req_headers,
        request_body=safe_req_body,
        response_status=evidence.response_status,
        response_headers=safe_resp_headers,
        response_body=safe_resp_body,
        response_time_ms=evidence.response_time_ms,
        note=safe_note,
    )


def run_scan(
    db: Session,
    scan_id: UUID,
    *,
    checks: Sequence[BaseCheck] | None = None,
    on_event: Callable[[ProgressEvent], None] | None = None,
    event_queue: queue.Queue[ProgressEvent] | None = None,
    cancel_event: threading.Event | None = None,
    transport: httpx.BaseTransport | None = None,
) -> Scan:
    """Execute a scan against its target and persist all results in PostgreSQL.

    Refuses to run when ``target.authorized_confirmed`` is False.
    """
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan not found: {scan_id}")

    target = db.get(Target, scan.target_id)
    if target is None:
        raise ValueError(f"Target not found for scan {scan_id}: {scan.target_id}")

    if not target.authorized_confirmed:
        raise AuthorizationError(
            f"Target '{target.name}' is not authorized for scanning "
            "(authorized_confirmed is False)."
        )

    config: dict[str, Any] = dict(scan.config or {})

    # Load and optionally filter auth profiles, decrypting secrets in memory only.
    profile_rows = list(
        db.scalars(select(AuthProfile).where(AuthProfile.target_id == target.id)).all()
    )
    requested_profile_ids = config.get("auth_profile_ids")
    if requested_profile_ids:
        wanted = {str(pid) for pid in requested_profile_ids}
        profile_rows = [p for p in profile_rows if str(p.id) in wanted]

    auth_profiles = [DecryptedAuthProfile.from_orm(row) for row in profile_rows]
    endpoint_rows = list(db.scalars(select(Endpoint).where(Endpoint.target_id == target.id)).all())
    endpoints = [EndpointSnapshot.from_orm(row) for row in endpoint_rows]
    target_snapshot = TargetSnapshot.from_orm(target)

    available_checks = list(checks) if checks is not None else list(discover_checks().values())
    selected_checks = _select_checks(available_checks, config)
    include_intrusive = _is_intrusive_enabled(config)

    max_rps = float(config.get("rate_limit_rps", config.get("max_rps", DEFAULT_MAX_RPS)))
    delay_ms = int(config.get("delay_ms", 0))
    timeout_s = float(config.get("timeout_s", DEFAULT_TIMEOUT_S))
    retries = int(config.get("retries", DEFAULT_RETRIES))
    max_body_bytes = int(config.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES))
    max_requests_raw = config.get("max_requests")
    max_requests = int(max_requests_raw) if max_requests_raw is not None else None

    secret_values = _collect_secret_variants(auth_profiles)
    extra_sensitive_headers: set[str] = set()
    extra_sensitive_params: set[str] = set()
    for profile in auth_profiles:
        loc = str(profile.extra.get("in") or profile.extra.get("location") or "header").lower()
        if profile.type.value == "api_key" and loc == "query":
            extra_sensitive_params.add(
                (profile.header_name or str(profile.extra.get("param_name") or "api_key")).lower()
            )
        elif profile.header_name:
            extra_sensitive_headers.add(profile.header_name.lower())

    totals = {"passed": 0, "finding": 0, "skipped": 0, "failed": 0}
    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.now(UTC)
    scan.totals = dict(totals)
    db.commit()

    _emit(
        ProgressEvent(
            event_type="scan_started",
            scan_id=scan.id,
            status=scan.status.value,
            totals=dict(totals),
        ),
        on_event,
        event_queue,
    )

    def _persist_exchange(exchange: HttpExchange) -> None:
        log_row = HttpLog(
            scan_id=scan.id,
            auth_profile_id=exchange.auth_profile_id,
            request_method=exchange.request_method,
            request_url=exchange.request_url,
            request_headers=exchange.request_headers,
            request_body=exchange.request_body,
            response_status=exchange.response_status,
            response_headers=exchange.response_headers,
            response_body=exchange.response_body,
            response_time_ms=exchange.response_time_ms,
            error=exchange.error,
        )
        db.add(log_row)
        db.commit()
        _emit(
            ProgressEvent(
                event_type="http_exchange",
                scan_id=scan.id,
                message=(
                    f"{exchange.request_method} {exchange.request_url} "
                    f"-> {exchange.response_status}"
                ),
                totals=dict(totals),
            ),
            on_event,
            event_queue,
        )

    seen_fingerprints: set[str] = set()

    def _persist_check_result(
        check: BaseCheck, result: CheckResult, duration_ms: int | None
    ) -> None:
        res_row = CheckResultModel(
            scan_id=scan.id,
            check_id=result.check_id or check.id,
            endpoint_id=result.endpoint_id,
            status=result.status,
            skip_reason=scrub_secrets(result.skip_reason, secret_values),
            error_message=scrub_secrets(result.error_message, secret_values),
            duration_ms=result.duration_ms if result.duration_ms is not None else duration_ms,
        )
        db.add(res_row)
        db.flush()

        totals[result.status.value] = totals.get(result.status.value, 0) + 1

        for finding_data in result.findings:
            method, path = _derive_method_and_path(finding_data)
            finding_check_id = finding_data.check_id or check.id
            fingerprint = generate_fingerprint(finding_check_id, method, path, finding_data.title)
            if fingerprint in seen_fingerprints:
                continue
            seen_fingerprints.add(fingerprint)
            raw_desc = scrub_secrets(finding_data.description, secret_values) or ""
            raw_imp = scrub_secrets(finding_data.impact, secret_values)
            raw_rem = scrub_secrets(finding_data.remediation, secret_values)
            enriched_desc, enriched_imp, enriched_rem = enrich_finding_narrative(
                check_id=finding_check_id,
                title=finding_data.title,
                owasp_category=finding_data.owasp_category or check.owasp or None,
                description=raw_desc,
                impact=raw_imp,
                remediation=raw_rem,
                severity=finding_data.severity.value,
                endpoint=f"{method} {path}" if path else None,
            )
            finding_row = Finding(
                scan_id=scan.id,
                check_result_id=res_row.id,
                check_id=finding_check_id,
                title=finding_data.title,
                severity=finding_data.severity,
                confidence=finding_data.confidence,
                owasp_category=finding_data.owasp_category or check.owasp or None,
                cwe=finding_data.cwe,
                description=enriched_desc,
                impact=enriched_imp,
                remediation=enriched_rem,
                status=FindingStatus.OPEN,
                fingerprint=fingerprint,
            )
            db.add(finding_row)
            db.flush()

            for evidence_data in finding_data.evidence:
                ev_row = _build_redacted_evidence_model(
                    finding_row.id,
                    evidence_data,
                    extra_sensitive_headers=extra_sensitive_headers,
                    extra_sensitive_params=extra_sensitive_params,
                    secret_values=secret_values,
                    max_body_bytes=max_body_bytes,
                )
                db.add(ev_row)

            _emit(
                ProgressEvent(
                    event_type="finding_created",
                    scan_id=scan.id,
                    check_id=check.id,
                    status=finding_data.severity.value,
                    message=finding_data.title,
                    totals=dict(totals),
                ),
                on_event,
                event_queue,
            )

        scan.totals = dict(totals)
        db.commit()

    http_client = LoggedHttpClient(
        target_snapshot.allowed_hosts,
        auth_profiles=auth_profiles,
        max_rps=max_rps,
        delay_ms=delay_ms,
        timeout=timeout_s,
        retries=retries,
        max_body_bytes=max_body_bytes,
        max_requests=max_requests,
        on_exchange=_persist_exchange,
        transport=transport,
    )
    ctx = ScanContext(
        scan_id=scan.id,
        target=target_snapshot,
        auth_profiles=auth_profiles,
        endpoints=endpoints,
        config=config,
        http=http_client,
    )

    try:
        for check in selected_checks:
            if _is_scan_cancelled(db, scan.id, cancel_event):
                scan.status = ScanStatus.CANCELLED
                scan.finished_at = datetime.now(UTC)
                scan.totals = dict(totals)
                db.commit()
                _emit(
                    ProgressEvent(
                        event_type="scan_cancelled",
                        scan_id=scan.id,
                        status=scan.status.value,
                        message="Scan cancelled.",
                        totals=dict(totals),
                    ),
                    on_event,
                    event_queue,
                )
                return scan

            _emit(
                ProgressEvent(
                    event_type="check_started",
                    scan_id=scan.id,
                    check_id=check.id,
                    status="running",
                    totals=dict(totals),
                ),
                on_event,
                event_queue,
            )

            if check.intrusive and not include_intrusive:
                skipped = CheckResult.skipped(
                    "intrusive check disabled (enable intrusive checks in scan config)",
                    check_id=check.id,
                )
                _persist_check_result(check, skipped, duration_ms=0)
                _emit(
                    ProgressEvent(
                        event_type="check_completed",
                        scan_id=scan.id,
                        check_id=check.id,
                        status=Status.SKIPPED.value,
                        message=skipped.skip_reason,
                        totals=dict(totals),
                    ),
                    on_event,
                    event_queue,
                )
                continue

            unmet = ctx.unmet_requirements(check.requires)
            if unmet:
                reason = "; ".join(unmet)
                skipped = CheckResult.skipped(reason, check_id=check.id)
                _persist_check_result(check, skipped, duration_ms=0)
                _emit(
                    ProgressEvent(
                        event_type="check_completed",
                        scan_id=scan.id,
                        check_id=check.id,
                        status=Status.SKIPPED.value,
                        message=reason,
                        totals=dict(totals),
                    ),
                    on_event,
                    event_queue,
                )
                continue

            start = time.monotonic()
            try:
                results = check.run(ctx)
                elapsed_ms = int((time.monotonic() - start) * 1000)
                if not results:
                    results = [CheckResult.passed(check_id=check.id, duration_ms=elapsed_ms)]
                for result in results:
                    _persist_check_result(check, result, duration_ms=elapsed_ms)
                last_status = results[-1].status.value
                _emit(
                    ProgressEvent(
                        event_type="check_completed",
                        scan_id=scan.id,
                        check_id=check.id,
                        status=last_status,
                        totals=dict(totals),
                    ),
                    on_event,
                    event_queue,
                )
            except Exception as exc:
                elapsed_ms = int((time.monotonic() - start) * 1000)
                error_msg = scrub_secrets(str(exc), secret_values) or type(exc).__name__
                failed = CheckResult.failed(
                    error_msg,
                    check_id=check.id,
                    duration_ms=elapsed_ms,
                )
                _persist_check_result(check, failed, duration_ms=elapsed_ms)
                _emit(
                    ProgressEvent(
                        event_type="check_completed",
                        scan_id=scan.id,
                        check_id=check.id,
                        status=Status.FAILED.value,
                        message=error_msg,
                        totals=dict(totals),
                    ),
                    on_event,
                    event_queue,
                )

        scan.status = ScanStatus.COMPLETED
        scan.finished_at = datetime.now(UTC)
        scan.totals = dict(totals)
        db.commit()
        _emit(
            ProgressEvent(
                event_type="scan_completed",
                scan_id=scan.id,
                status=scan.status.value,
                totals=dict(totals),
            ),
            on_event,
            event_queue,
        )
        return scan
    except Exception as exc:
        db.rollback()
        scan.status = ScanStatus.FAILED
        scan.finished_at = datetime.now(UTC)
        scan.totals = dict(totals)
        db.commit()
        _emit(
            ProgressEvent(
                event_type="scan_failed",
                scan_id=scan.id,
                status=scan.status.value,
                message=scrub_secrets(str(exc), secret_values) or type(exc).__name__,
                totals=dict(totals),
            ),
            on_event,
            event_queue,
        )
        raise
    finally:
        http_client.close()
