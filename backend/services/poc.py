"""POC service — file upload, CRUD, status management."""

import hashlib
import logging
import os
import shutil
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session

from models.poc import CustomPoc

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))

# Base directory for POC files (relative to backend/)
POC_STORAGE_BASE = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "pocs")

ALLOWED_EXTENSIONS = {".yaml", ".yml", ".py"}


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def upload_poc(db: Session, file, metadata: dict, user_id: int) -> CustomPoc:
    """Save uploaded file and create POC record."""
    # Validate extension
    filename = file.filename or "poc.yaml"
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file type: {ext}. Allowed: {', '.join(ALLOWED_EXTENSIONS)}")

    # Create record first to get ID
    poc = CustomPoc(
        name=metadata.get("name", filename),
        description=metadata.get("description"),
        poc_type=metadata.get("poc_type", "nuclei"),
        target_component=metadata.get("target_component"),
        cve_id=metadata.get("cve_id"),
        severity=metadata.get("severity", "medium"),
        tags=metadata.get("tags"),
        author_id=user_id,
        status="draft",
    )
    db.add(poc)
    db.flush()

    # Save file
    poc_dir = os.path.join(POC_STORAGE_BASE, str(poc.id))
    os.makedirs(poc_dir, exist_ok=True)
    file_path = os.path.join(poc_dir, filename)
    with open(file_path, "wb") as f:
        shutil.copyfileobj(file.file, f)

    # Update record with file info
    poc.file_path = file_path
    poc.file_hash = _sha256_file(file_path)
    db.flush()
    return poc


def list_pocs(db: Session, page: int = 1, page_size: int = 20,
              poc_type: Optional[str] = None, severity: Optional[str] = None,
              status: Optional[str] = None, search: Optional[str] = None) -> dict:
    """List POCs with filters."""
    q = db.query(CustomPoc)
    if poc_type:
        q = q.filter(CustomPoc.poc_type == poc_type)
    if severity:
        q = q.filter(CustomPoc.severity == severity)
    if status:
        q = q.filter(CustomPoc.status == status)
    if search:
        pattern = f"%{search}%"
        q = q.filter(or_(
            CustomPoc.name.ilike(pattern),
            CustomPoc.description.ilike(pattern),
            CustomPoc.cve_id.ilike(pattern),
            CustomPoc.target_component.ilike(pattern),
        ))
    total = q.count()
    items = q.order_by(CustomPoc.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"total": total, "items": items, "page": page, "page_size": page_size}


def get_poc(db: Session, poc_id: int) -> Optional[CustomPoc]:
    """Get POC detail."""
    return db.query(CustomPoc).filter(CustomPoc.id == poc_id).first()


def update_poc(db: Session, poc_id: int, data: dict, user_id: int) -> Optional[CustomPoc]:
    """Update POC metadata."""
    poc = get_poc(db, poc_id)
    if not poc:
        return None
    for k, v in data.items():
        if v is not None and hasattr(poc, k):
            setattr(poc, k, v)
    db.flush()
    return poc


def delete_poc(db: Session, poc_id: int, user_id: int) -> bool:
    """Delete POC record and files."""
    poc = get_poc(db, poc_id)
    if not poc:
        return False
    # Remove files
    poc_dir = os.path.join(POC_STORAGE_BASE, str(poc.id))
    if os.path.isdir(poc_dir):
        shutil.rmtree(poc_dir, ignore_errors=True)
    db.delete(poc)
    db.flush()
    return True


def batch_delete(db: Session, ids: list[int], user_id: int) -> int:
    """Batch delete POCs. Returns count."""
    pocs = db.query(CustomPoc).filter(CustomPoc.id.in_(ids)).all()
    count = len(pocs)
    for poc in pocs:
        poc_dir = os.path.join(POC_STORAGE_BASE, str(poc.id))
        if os.path.isdir(poc_dir):
            shutil.rmtree(poc_dir, ignore_errors=True)
        db.delete(poc)
    db.flush()
    return count


def update_poc_status(db: Session, poc_id: int, status: str,
                      user_id: int, comment: Optional[str] = None) -> Optional[CustomPoc]:
    """Update POC verification status."""
    poc = get_poc(db, poc_id)
    if not poc:
        return None
    poc.status = status
    db.flush()
    return poc
