from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Endpoint, EndpointSource
from app.db.session import get_db
from app.schemas.endpoints import EndpointRead, EndpointSafeToMutateRequest, EndpointUpdate

router = APIRouter(prefix="/endpoints", tags=["endpoints"])


@router.get("", response_model=list[EndpointRead])
def list_endpoints(
    target_id: UUID | None = Query(default=None),
    method: str | None = Query(default=None),
    source: EndpointSource | None = Query(default=None),
    requires_auth: bool | None = Query(default=None),
    safe_to_mutate: bool | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[Endpoint]:
    stmt = select(Endpoint).order_by(Endpoint.path.asc(), Endpoint.method.asc())
    if target_id is not None:
        stmt = stmt.where(Endpoint.target_id == target_id)
    if method is not None:
        stmt = stmt.where(Endpoint.method == method.strip().upper())
    if source is not None:
        stmt = stmt.where(Endpoint.source == source)
    if requires_auth is not None:
        stmt = stmt.where(Endpoint.requires_auth == requires_auth)
    if safe_to_mutate is not None:
        stmt = stmt.where(Endpoint.safe_to_mutate == safe_to_mutate)
    return list(db.scalars(stmt).all())


@router.get("/{endpoint_id}", response_model=EndpointRead)
def get_endpoint(endpoint_id: UUID, db: Session = Depends(get_db)) -> Endpoint:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")
    return endpoint


@router.patch("/{endpoint_id}", response_model=EndpointRead)
def update_endpoint(
    endpoint_id: UUID,
    payload: EndpointUpdate,
    db: Session = Depends(get_db),
) -> Endpoint:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")

    for field_name, value in payload.model_dump(exclude_unset=True).items():
        setattr(endpoint, field_name, value)
    db.commit()
    db.refresh(endpoint)
    return endpoint


@router.patch("/{endpoint_id}/safe-to-mutate", response_model=EndpointRead)
def set_endpoint_safe_to_mutate(
    endpoint_id: UUID,
    payload: EndpointSafeToMutateRequest,
    db: Session = Depends(get_db),
) -> Endpoint:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")
    endpoint.safe_to_mutate = payload.safe_to_mutate
    db.commit()
    db.refresh(endpoint)
    return endpoint


@router.delete("/{endpoint_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_endpoint(endpoint_id: UUID, db: Session = Depends(get_db)) -> Response:
    endpoint = db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")
    db.delete(endpoint)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
