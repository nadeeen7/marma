from app.core.security import decrypt_secret
from app.db.models import AuthProfile
from app.schemas.auth_profiles import AuthProfileRead


def build_secret_hint(secret_encrypted: str | None) -> str | None:
    """Return a masked secret hint like '••••last4' without exposing the secret."""
    if not secret_encrypted:
        return None
    try:
        plaintext = decrypt_secret(secret_encrypted)
    except ValueError:
        return "••••"
    if len(plaintext) >= 6:
        return f"••••{plaintext[-4:]}"
    return "••••"


def to_auth_profile_read(profile: AuthProfile) -> AuthProfileRead:
    has_secret = bool(profile.secret_encrypted)
    return AuthProfileRead(
        id=profile.id,
        target_id=profile.target_id,
        label=profile.label,
        type=profile.type,
        header_name=profile.header_name,
        role_hint=profile.role_hint,
        extra=dict(profile.extra or {}),
        has_secret=has_secret,
        secret_hint=build_secret_hint(profile.secret_encrypted),
        created_at=profile.created_at,
        updated_at=profile.updated_at,
    )
