from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import encrypt_secret
from app.core.upstream import classify_httpx_error
from app.db.models import AuthProfile, Target
from app.db.session import get_db
from app.schemas.auth_profiles import (
    AuthProfileCreate,
    AuthProfileRead,
    AuthProfileTestRequest,
    AuthProfileTestResponse,
    AuthProfileUpdate,
)
from app.services.auth_helpers import to_auth_profile_read
from engine.context import DecryptedAuthProfile
from engine.http_client import (
    LoggedHttpClient,
    ScopeViolationError,
    _collect_secret_variants,
)

router = APIRouter(tags=["auth_profiles"])


@router.get("/targets/{target_id}/auth-profiles", response_model=list[AuthProfileRead])
def list_auth_profiles(
    target_id: UUID,
    db: Session = Depends(get_db),
) -> list[AuthProfileRead]:
    if db.get(Target, target_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    rows = list(
        db.scalars(
            select(AuthProfile)
            .where(AuthProfile.target_id == target_id)
            .order_by(AuthProfile.created_at.asc())
        ).all()
    )
    return [to_auth_profile_read(row) for row in rows]


@router.post(
    "/targets/{target_id}/auth-profiles",
    response_model=AuthProfileRead,
    status_code=status.HTTP_201_CREATED,
)
def create_auth_profile(
    target_id: UUID,
    payload: AuthProfileCreate,
    db: Session = Depends(get_db),
) -> AuthProfileRead:
    if db.get(Target, target_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    secret_encrypted = encrypt_secret(payload.secret) if payload.secret else None
    refresh_encrypted = encrypt_secret(payload.refresh_token) if payload.refresh_token else None
    refresh_encrypted = encrypt_secret(payload.refresh_token) if payload.refresh_token else None
    profile = AuthProfile(
        target_id=target_id,
        label=payload.label,
        type=payload.type,
        header_name=payload.header_name,
        secret_encrypted=secret_encrypted,
        refresh_token_encrypted=refresh_encrypted,
        role_hint=payload.role_hint,
        extra=dict(payload.extra or {}),
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return to_auth_profile_read(profile)


@router.get("/auth-profiles/{profile_id}", response_model=AuthProfileRead)
def get_auth_profile(profile_id: UUID, db: Session = Depends(get_db)) -> AuthProfileRead:
    profile = db.get(AuthProfile, profile_id)
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Auth profile not found")
    return to_auth_profile_read(profile)


@router.patch("/auth-profiles/{profile_id}", response_model=AuthProfileRead)
def update_auth_profile(
    profile_id: UUID,
    payload: AuthProfileUpdate,
    db: Session = Depends(get_db),
) -> AuthProfileRead:
    profile = db.get(AuthProfile, profile_id)
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Auth profile not found")

    data = payload.model_dump(exclude_unset=True)
    if "secret" in data:
        new_secret = data.pop("secret")
        profile.secret_encrypted = encrypt_secret(new_secret) if new_secret else None

    for field_name, value in data.items():
        setattr(profile, field_name, value)
    db.commit()
    db.refresh(profile)
    return to_auth_profile_read(profile)


@router.delete("/auth-profiles/{profile_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_auth_profile(profile_id: UUID, db: Session = Depends(get_db)) -> Response:
    profile = db.get(AuthProfile, profile_id)
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Auth profile not found")
    db.delete(profile)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/auth-profiles/{profile_id}/test", response_model=AuthProfileTestResponse)
def test_auth_profile(
    profile_id: UUID,
    request: Request,
    payload: AuthProfileTestRequest | None = None,
    db: Session = Depends(get_db),
) -> AuthProfileTestResponse:
    """Send one lightweight authenticated GET request without creating a scan."""
    profile = db.get(AuthProfile, profile_id)
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Auth profile not found")

    target = db.get(Target, profile.target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")

    test_url = (payload.url if payload and payload.url else None) or target.base_url
    decrypted = DecryptedAuthProfile.from_orm(profile)

    try:
        with LoggedHttpClient(
            target.allowed_hosts,
            auth_profiles=[decrypted],
            max_rps=0,
            timeout=5.0,
            retries=0,
        ) as client:
            resp = client.get(test_url, auth_profile=decrypted)
            exchange = client.last_exchange
            return AuthProfileTestResponse(
                profile_id=profile.id,
                url=exchange.request_url if exchange is not None else test_url,
                status_code=resp.status_code,
                response_time_ms=exchange.response_time_ms if exchange is not None else None,
                authenticated_likely=200 <= resp.status_code < 300,
                error=None,
            )
    except ScopeViolationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        _status_code, _cat, message = classify_httpx_error(
            exc,
            url=test_url,
            service_name="target upstream",
            operation="credential test",
            secret_values=_collect_secret_variants([decrypted]),
            request_id=getattr(request.state, "request_id", None),
        )
        return AuthProfileTestResponse(
            profile_id=profile.id,
            url=test_url,
            status_code=None,
            response_time_ms=None,
            authenticated_likely=False,
            error=message,
        )
