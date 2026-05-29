"""Credential service — AES-256-GCM encryption, CRUD, usage logging."""

import base64
import hashlib
import logging
import os
from datetime import datetime, timezone, timedelta
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from models.credential import CredentialVault, CredentialUsageLog

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))


def _get_encryption_key() -> bytes:
    """Get 32-byte AES key from APP_ENCRYPTION_KEY env or derive from SECRET_KEY."""
    env_key = os.getenv("APP_ENCRYPTION_KEY")
    if env_key:
        key_bytes = base64.b64decode(env_key)
        if len(key_bytes) == 32:
            return key_bytes
        # If not exactly 32 bytes, derive via SHA-256
        return hashlib.sha256(env_key.encode()).digest()
    from core.config import SECRET_KEY
    return hashlib.sha256(SECRET_KEY.encode()).digest()


def encrypt_credential(data: str, key: Optional[bytes] = None) -> tuple[str, str]:
    """Encrypt credential value with AES-256-GCM. Returns (ciphertext_b64, nonce_b64)."""
    if key is None:
        key = _get_encryption_key()
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data.encode("utf-8"), None)
    return base64.b64encode(ciphertext).decode(), base64.b64encode(nonce).decode()


def decrypt_credential(ciphertext_b64: str, nonce_b64: str, key: Optional[bytes] = None) -> str:
    """Decrypt credential value with AES-256-GCM."""
    if key is None:
        key = _get_encryption_key()
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def _log_usage(db: Session, credential_id: int, user_id: int,
               task_id: Optional[int] = None, purpose: Optional[str] = None) -> None:
    """Write credential usage log entry."""
    log = CredentialUsageLog(
        credential_id=credential_id,
        used_by=user_id,
        task_id=task_id,
        purpose=purpose or "view_plaintext",
    )
    db.add(log)
    # Update last_used_at on the credential
    db.query(CredentialVault).filter(CredentialVault.id == credential_id).update(
        {"last_used_at": datetime.now(_BJT)},
        synchronize_session="fetch",
    )


def create_credential(db: Session, data: dict, user_id: int) -> CredentialVault:
    """Create a new credential (encrypted)."""
    value = data.pop("value", None)
    ct_b64, nonce_b64 = encrypt_credential(value)
    cred = CredentialVault(
        **data,
        encrypted_data=ct_b64,
        nonce=nonce_b64,
        owner_id=user_id,
    )
    db.add(cred)
    db.flush()
    return cred


def get_credential(db: Session, cred_id: int, user_id: int) -> Optional[CredentialVault]:
    """Get credential metadata (no plaintext)."""
    return (
        db.query(CredentialVault)
        .filter(CredentialVault.id == cred_id, CredentialVault.owner_id == user_id)
        .first()
    )


def get_credential_plaintext(db: Session, cred_id: int, user_id: int,
                             task_id: Optional[int] = None, purpose: Optional[str] = None) -> Optional[dict]:
    """Decrypt and return plaintext. Logs usage."""
    cred = (
        db.query(CredentialVault)
        .filter(CredentialVault.id == cred_id, CredentialVault.owner_id == user_id)
        .first()
    )
    if not cred:
        return None
    try:
        plaintext = decrypt_credential(cred.encrypted_data, cred.nonce)
    except Exception as e:
        logger.error("Failed to decrypt credential %s: %s", cred_id, e)
        return None
    _log_usage(db, cred_id, user_id, task_id, purpose)
    return {"id": cred.id, "name": cred.name, "type": cred.type, "value": plaintext}


def list_credentials(db: Session, user_id: int, page: int = 1, page_size: int = 20,
                     type_filter: Optional[str] = None, group: Optional[str] = None) -> dict:
    """List credentials (no encrypted data)."""
    q = db.query(CredentialVault).filter(CredentialVault.owner_id == user_id)
    if type_filter:
        q = q.filter(CredentialVault.type == type_filter)
    if group:
        q = q.filter(CredentialVault.credential_group == group)
    total = q.count()
    items = q.order_by(CredentialVault.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "items": items, "page": page, "page_size": page_size}


def update_credential(db: Session, cred_id: int, data: dict, user_id: int) -> Optional[CredentialVault]:
    """Update credential (re-encrypt if value changed)."""
    cred = get_credential(db, cred_id, user_id)
    if not cred:
        return None
    if "value" in data and data["value"] is not None:
        ct_b64, nonce_b64 = encrypt_credential(data.pop("value"))
        cred.encrypted_data = ct_b64
        cred.nonce = nonce_b64
    for k, v in data.items():
        if v is not None and hasattr(cred, k):
            setattr(cred, k, v)
    db.flush()
    return cred


def delete_credential(db: Session, cred_id: int, user_id: int) -> bool:
    """Delete a credential."""
    cred = get_credential(db, cred_id, user_id)
    if not cred:
        return False
    db.delete(cred)
    db.flush()
    return True


def batch_delete(db: Session, ids: list[int], user_id: int) -> int:
    """Batch delete credentials. Returns count of deleted."""
    count = (
        db.query(CredentialVault)
        .filter(CredentialVault.id.in_(ids), CredentialVault.owner_id == user_id)
        .delete(synchronize_session="fetch")
    )
    return count


def test_credential(db: Session, cred_id: int, user_id: int) -> bool:
    """Test credential validity (placeholder — always True)."""
    cred = get_credential(db, cred_id, user_id)
    return cred is not None


def get_credential_groups(db: Session, user_id: int) -> list[dict]:
    """Get credential groups with counts."""
    rows = (
        db.query(CredentialVault.credential_group, func.count(CredentialVault.id))
        .filter(CredentialVault.owner_id == user_id, CredentialVault.credential_group.isnot(None))
        .group_by(CredentialVault.credential_group)
        .all()
    )
    return [{"group": r[0], "count": r[1]} for r in rows]
