from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.upstream import classify_httpx_error
from app.db.models import AuthProfile, HttpLog, Scan, Target
from app.db.session import get_db
from app.schemas.replay import HttpResponseSummary, RepeaterRequest, ReplayRequest
from engine.context import DecryptedAuthProfile
from engine.http_client import (
    HttpExchange,
    LoggedHttpClient,
    ScopeViolationError,
    _collect_secret_variants,
)

router = APIRouter(tags=["replay"])


def _send_scoped_request(
    db: Session,
    *,
    target: Target,
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None,
    auth_profile_row: AuthProfile | None,
    scan_for_log: Scan | None,
    request_id: str | None = None,
) -> HttpResponseSummary:
    decrypted_profiles: list[DecryptedAuthProfile] = []
    chosen_profile: DecryptedAuthProfile | None = None
    if auth_profile_row is not None:
        if auth_profile_row.target_id != target.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Auth profile does not belong to the target.",
            )
        chosen_profile = DecryptedAuthProfile.from_orm(auth_profile_row)
        decrypted_profiles.append(chosen_profile)

    recorded_log: HttpLog | None = None

    def _on_exchange(exchange: HttpExchange) -> None:
        nonlocal recorded_log
        if scan_for_log is None:
            return
        row = HttpLog(
            scan_id=scan_for_log.id,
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
        db.add(row)
        db.commit()
        db.refresh(row)
        recorded_log = row

    idempotent_retries = 1 if method.upper() in {"GET", "HEAD", "OPTIONS"} else 0
    try:
        with LoggedHttpClient(
            target.allowed_hosts,
            auth_profiles=decrypted_profiles,
            max_rps=0,
            timeout=10.0,
            retries=idempotent_retries,
            on_exchange=_on_exchange,
        ) as client:
            client.request(
                method.upper(),
                url,
                auth_profile=chosen_profile,
                headers=headers,
                content=body,
            )
            exchange = client.last_exchange
    except ScopeViolationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        secret_variants = _collect_secret_variants(decrypted_profiles)
        http_status, _category, message = classify_httpx_error(
            exc,
            url=url,
            service_name="target upstream",
            operation=f"{method.upper()} request",
            secret_values=secret_variants,
            request_id=request_id,
        )
        raise HTTPException(
            status_code=http_status,
            detail=message,
        ) from exc

    if exchange is None:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="No exchange recorded for request.",
        )

    return HttpResponseSummary(
        log_id=recorded_log.id if recorded_log is not None else None,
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


@router.post("/http-log/{log_id}/replay", response_model=HttpResponseSummary)
def replay_http_log(
    log_id: UUID,
    request: Request,
    payload: ReplayRequest | None = None,
    db: Session = Depends(get_db),
) -> HttpResponseSummary:
    """Replay a previously logged HTTP exchange under the target's scope lock."""
    log_row = db.get(HttpLog, log_id)
    if log_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="HTTP log not found")
    scan = db.get(Scan, log_row.scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    target = db.get(Target, scan.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    method = (payload.method if payload and payload.method else log_row.request_method).upper()
    url = payload.url if payload and payload.url else log_row.request_url
    headers = (
        dict(payload.headers)
        if payload and payload.headers is not None
        else dict(log_row.request_headers or {})
    )
    body = payload.body if payload and payload.body is not None else log_row.request_body

    profile_id = (
        payload.auth_profile_id
        if payload and payload.auth_profile_id is not None
        else log_row.auth_profile_id
    )
    profile_row = db.get(AuthProfile, profile_id) if profile_id is not None else None
    if profile_id is not None and profile_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Auth profile not found")

    return _send_scoped_request(
        db,
        target=target,
        method=method,
        url=url,
        headers=headers,
        body=body,
        auth_profile_row=profile_row,
        scan_for_log=scan,
        request_id=getattr(request.state, "request_id", None),
    )


@router.post("/repeater/send", response_model=HttpResponseSummary)
def send_repeater_request(
    payload: RepeaterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> HttpResponseSummary:
    """Send an arbitrary request via the scope-locked LoggedHttpClient."""
    scan_row: Scan | None = None
    target: Target | None = None
    profile_row: AuthProfile | None = None

    if payload.scan_id is not None:
        scan_row = db.get(Scan, payload.scan_id)
        if scan_row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
        target = db.get(Target, scan_row.target_id)

    if payload.auth_profile_id is not None:
        profile_row = db.get(AuthProfile, payload.auth_profile_id)
        if profile_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Auth profile not found"
            )
        if target is None:
            target = db.get(Target, profile_row.target_id)

    if payload.target_id is not None:
        explicit_target = db.get(Target, payload.target_id)
        if explicit_target is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
        if target is not None and target.id != explicit_target.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="target_id does not match the provided scan_id or auth_profile_id.",
            )
        target = explicit_target

    if target is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide target_id, scan_id, or auth_profile_id to enforce target scope lock.",
        )

    return _send_scoped_request(
        db,
        target=target,
        method=payload.method,
        url=payload.url,
        headers=dict(payload.headers or {}),
        body=payload.body,
        auth_profile_row=profile_row,
        scan_for_log=scan_row,
        request_id=getattr(request.state, "request_id", None),
    )
