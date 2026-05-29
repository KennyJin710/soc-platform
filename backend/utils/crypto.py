import base64
import logging
import os
from pathlib import Path

from cryptography.fernet import Fernet

logger = logging.getLogger(__name__)

_key: Fernet | None = None


def _get_key() -> Fernet:
    global _key
    if _key is not None:
        return _key
    secret = os.environ.get("CREDENTIAL_SECRET_KEY", "")
    if not secret:
        from core.config import BASE_DIR
        secret_path = BASE_DIR / ".credential_secret"
        if secret_path.exists():
            secret = secret_path.read_text().strip()
        else:
            secret = Fernet.generate_key().decode()
            secret_path.write_text(secret)
            secret_path.chmod(0o600)
    if isinstance(secret, str):
        secret = secret.encode()
    padded = secret + b"=" * (-len(secret) % 32)
    _key = Fernet(padded[:44])
    return _key


def encrypt(plaintext: str) -> str:
    return _get_key().encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str) -> str:
    return _get_key().decrypt(ciphertext.encode()).decode()


def migrate_base64_to_fernet(encoded: str) -> str:
    try:
        plaintext = base64.b64decode(encoded.encode()).decode()
        return encrypt(plaintext)
    except Exception as e:
        logger.warning("Failed to migrate base64 credential: %s", e)
        return encoded
