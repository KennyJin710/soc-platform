"""Security utilities — password hashing, JWT, encryption."""

import hashlib
import os
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt as _jwt

from core.config import SECRET_KEY, ACCESS_TOKEN_EXPIRE, REFRESH_TOKEN_EXPIRE

_BJT = timezone(timedelta(hours=8))


def hash_password(password: str) -> str:
    """Hash a password with bcrypt."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    """Verify a password against a bcrypt hash."""
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def create_access_token(
    user_id: int,
    role: str,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a short-lived JWT access token (default 15 min)."""
    delta = expires_delta or timedelta(seconds=ACCESS_TOKEN_EXPIRE)
    now = datetime.now(_BJT)
    payload = {
        "sub": str(user_id),
        "role": role,
        "type": "access",
        "exp": now + delta,
        "iat": now,
        "jti": str(uuid.uuid4()),
    }
    return _jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def create_refresh_token(user_id: int) -> str:
    """Create a long-lived JWT refresh token (7 days)."""
    now = datetime.now(_BJT)
    payload = {
        "sub": str(user_id),
        "type": "refresh",
        "iat": now,
        "exp": now + timedelta(seconds=REFRESH_TOKEN_EXPIRE),
        "jti": str(uuid.uuid4()),
    }
    return _jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def decode_token(token: str) -> dict:
    """Decode and verify a JWT token. Raises on invalid/expired."""
    return _jwt.decode(token, SECRET_KEY, algorithms=["HS256"])


def create_api_token_hash(token: str) -> str:
    """Hash an API token for storage (SHA-256)."""
    return hashlib.sha256(token.encode()).hexdigest()


def _get_encryption_key() -> bytes:
    """Get AES-256 encryption key from env or derive from SECRET_KEY."""
    env_key = os.getenv("APP_ENCRYPTION_KEY")
    if env_key:
        # Ensure 32 bytes
        return hashlib.sha256(env_key.encode()).digest()
    return hashlib.sha256(SECRET_KEY.encode()).digest()


def encrypt_data(plaintext: str) -> tuple[bytes, bytes, bytes]:
    """AES-256-GCM encrypt. Returns (ciphertext, nonce, tag).

    Store all three; pass all three to decrypt_data.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = _get_encryption_key()
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext.encode(), None)
    # AESGCM.encrypt returns ciphertext+tag concatenated
    return ct, nonce, ct[-16:]


def decrypt_data(ciphertext: bytes, nonce: bytes, tag: bytes) -> str:
    """AES-256-GCM decrypt."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = _get_encryption_key()
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode()
