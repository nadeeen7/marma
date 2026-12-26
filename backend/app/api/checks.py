from fastapi import APIRouter

from app.schemas.checks import CheckMetadata
from engine.registry import list_checks

router = APIRouter(prefix="/checks", tags=["checks"])


@router.get("", response_model=list[CheckMetadata])
def get_available_checks() -> list[CheckMetadata]:
    """Return metadata for all auto-discovered check plugins (read-only)."""
    return [
        CheckMetadata(
            id=check.id,
            name=check.name,
            owasp=check.owasp,
            description=check.description,
            intrusive=bool(check.intrusive),
            requires=list(check.requires or []),
        )
        for check in list_checks()
    ]
