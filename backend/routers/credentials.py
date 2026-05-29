"""凭证管理路由 — 凭证 CRUD、批量操作、连通性测试"""

import uuid
import base64
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from core.database import get_db
from core.rbac import require_role
from core.audit import add_audit_log
from models.models import User, AuthCredential

router = APIRouter(tags=["credentials"])

DEFAULT_PORTS = {"ssh": 22, "winrm": 5985, "snmp": 161}


class CredentialCreate(BaseModel):
    name: str
    auth_type: str
    username: str
    password: str
    port: int = 0
    private_key: str = ""
    description: str = ""


class CredentialUpdate(BaseModel):
    name: Optional[str] = None
    auth_type: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    port: Optional[int] = None
    private_key: Optional[str] = None
    description: Optional[str] = None


class CredentialTest(BaseModel):
    target: str


def _cred_to_dict(c: AuthCredential) -> dict:
    return {
        "id": c.id, "name": c.name, "auth_type": c.auth_type,
        "username": c.username, "port": c.port,
        "private_key": "***" if c.private_key else "",
        "description": c.description, "created_by": c.created_by,
        "created_at": c.created_at.isoformat() if c.created_at else None,
    }


def _encode_password(pw: str) -> str:
    from utils.crypto import encrypt
    return encrypt(pw)


def _decode_password(encoded: str) -> str:
    from utils.crypto import decrypt
    try:
        return decrypt(encoded)
    except Exception:
        return base64.b64decode(encoded.encode()).decode()


@router.get("")
def list_credentials(
    auth_type: Optional[str] = None,
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    q = db.query(AuthCredential)
    if auth_type:
        q = q.filter(AuthCredential.auth_type == auth_type)
    total = q.count()
    items = q.order_by(AuthCredential.created_at.desc()).offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_cred_to_dict(c) for c in items], "total": total, "page": page, "page_size": page_size}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_credential(
    req: CredentialCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    if req.auth_type not in DEFAULT_PORTS:
        raise HTTPException(400, f"auth_type must be one of: {list(DEFAULT_PORTS.keys())}")
    port = req.port or DEFAULT_PORTS[req.auth_type]
    cred = AuthCredential(
        id=str(uuid.uuid4()), name=req.name, auth_type=req.auth_type,
        username=req.username, password=_encode_password(req.password),
        port=port, private_key=req.private_key, description=req.description,
        created_by=current_user.id,
    )
    db.add(cred)
    db.commit()
    db.refresh(cred)
    add_audit_log(db, current_user.username, "create", "credential", cred.id, ip_address=request.client.host)
    return _cred_to_dict(cred)


@router.get("/{cred_id}")
def get_credential(
    cred_id: str, db: Session = Depends(get_db),
    _: User = Depends(require_role("viewer")),
):
    cred = db.query(AuthCredential).filter(AuthCredential.id == cred_id).first()
    if not cred:
        raise HTTPException(404, "Credential not found")
    return _cred_to_dict(cred)


@router.put("/{cred_id}")
def update_credential(
    cred_id: str, req: CredentialUpdate, request: Request,
    db: Session = Depends(get_db), current_user: User = Depends(require_role("security_admin")),
):
    cred = db.query(AuthCredential).filter(AuthCredential.id == cred_id).first()
    if not cred:
        raise HTTPException(404, "Credential not found")
    for k, v in req.model_dump(exclude_unset=True).items():
        if k == "password" and v:
            v = _encode_password(v)
        if k == "auth_type" and v and v not in DEFAULT_PORTS:
            raise HTTPException(400, f"auth_type must be one of: {list(DEFAULT_PORTS.keys())}")
        setattr(cred, k, v)
    db.commit()
    db.refresh(cred)
    add_audit_log(db, current_user.username, "update", "credential", cred.id, ip_address=request.client.host)
    return _cred_to_dict(cred)


@router.delete("/{cred_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_credential(
    cred_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    cred = db.query(AuthCredential).filter(AuthCredential.id == cred_id).first()
    if not cred:
        raise HTTPException(404, "Credential not found")
    db.delete(cred)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "credential", cred_id, ip_address=request.client.host)


@router.post("/batch-delete", status_code=status.HTTP_200_OK)
def batch_delete_credentials(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    deleted = db.query(AuthCredential).filter(AuthCredential.id.in_(ids)).delete(synchronize_session=False)
    db.commit()
    add_audit_log(db, current_user.username, "batch_delete", "credential", f"batch({len(ids)} items)",
                  detail={"deleted": deleted}, ip_address=request.client.host)
    return {"deleted": deleted}


@router.post("/{cred_id}/test")
def test_credential(
    cred_id: str, req: CredentialTest, db: Session = Depends(get_db),
    current_user: User = Depends(require_role("security_admin")),
):
    cred = db.query(AuthCredential).filter(AuthCredential.id == cred_id).first()
    if not cred:
        raise HTTPException(404, "Credential not found")
    from services.engines.auth_scan_engine import AuthScanEngine
    engine = AuthScanEngine()
    if not engine.is_available():
        raise HTTPException(503, f"Required library for {cred.auth_type} is not installed")
    result = engine.test_connection(
        target=req.target, auth_type=cred.auth_type,
        username=cred.username, password=_decode_password(cred.password),
        port=cred.port, private_key=cred.private_key,
    )
    if result.get("success"):
        return {"success": True, "message": result.get("message", "Connection successful")}
    raise HTTPException(502, result.get("error", "Connection failed"))
