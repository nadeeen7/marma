from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings


def _get_fernet() -> Fernet:
    """Build a Fernet instance from settings.fernet_key with clear validation errors."""
    raw_key = settings.fernet_key.strip()
    if not raw_key:
        raise ValueError(
            "FERNET_KEY is missing. Generate one with `python scripts/generate_fernet_key.py` "
            "and set FERNET_KEY in .env."
        )
    try:
        return Fernet(raw_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError(
            "FERNET_KEY is invalid. Expected a 32-byte URL-safe base64-encoded key. "
            "Generate a new one with `python scripts/generate_fernet_key.py`."
        ) from exc


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a secret string at rest using Fernet."""
    if not isinstance(plaintext, str):
        raise TypeError("Secret value must be a string.")
    fernet = _get_fernet()
    return fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt a Fernet-encrypted secret string."""
    if not isinstance(ciphertext, str):
        raise TypeError("Encrypted secret value must be a string.")
    fernet = _get_fernet()
    try:
        return fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeEncodeError) as exc:
        raise ValueError(
            "Failed to decrypt secret. The ciphertext is corrupted or FERNET_KEY does not match."
        ) from exc
