import pytest
from cryptography.fernet import Fernet

from app.core.config import settings
from app.core.security import decrypt_secret, encrypt_secret


def test_encrypt_and_decrypt_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode("ascii"))
    plaintext = "my-api-key-value-12345"
    encrypted = encrypt_secret(plaintext)
    assert encrypted != plaintext
    assert decrypt_secret(encrypted) == plaintext


def test_missing_fernet_key_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "fernet_key", "")
    with pytest.raises(ValueError, match="FERNET_KEY is missing"):
        encrypt_secret("secret")


def test_invalid_fernet_key_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "fernet_key", "not-a-valid-fernet-key")
    with pytest.raises(ValueError, match="FERNET_KEY is invalid"):
        encrypt_secret("secret")


def test_decrypt_with_wrong_key_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode("ascii"))
    ciphertext = encrypt_secret("sensitive-token")

    monkeypatch.setattr(settings, "fernet_key", Fernet.generate_key().decode("ascii"))
    with pytest.raises(ValueError, match="Failed to decrypt secret"):
        decrypt_secret(ciphertext)
