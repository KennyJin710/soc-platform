import uuid
import csv
import io
import ipaddress
import logging
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request, UploadFile, File, Form
from pydantic import BaseModel, Field, field_validator, model_validator
from typing import Optional
from sqlalchemy.orm import Session
from sqlalchemy import func

logger = logging.getLogger(__name__)

from core.database import get_db
from core.rbac import require_role, require_admin, require_analyst
from core.audit import add_audit_log
from models.models import User, Asset

router = APIRouter(tags=["assets"])


VALID_ASSET_TYPES = {
    "server", "virtual_machine", "network_device", "storage", "database_server",
    "management_console", "workstation", "printer", "unknown",
}


class AssetCreate(BaseModel):
    ip_address: str = Field(default="", max_length=255)
    ip: str = ""
    name: str = Field(default="", max_length=255)
    hostname: str = ""
    asset_type: str = "server"
    os: str = ""
    business_unit: str = ""
    business_system: str = ""
    location: str = ""
    datacenter: str = ""
    region: str = ""
    owner: str = ""
    status: str = "unknown"
    criticality: str = "medium"
    tags: list = []
    remark: str = ""

    @field_validator("asset_type")
    @classmethod
    def validate_asset_type(cls, v):
        if v not in VALID_ASSET_TYPES:
            raise ValueError(f"Invalid asset_type. Must be one of: {VALID_ASSET_TYPES}")
        return v

    @model_validator(mode="after")
    def validate_required_fields(self):
        ip = self.ip.strip() if self.ip else self.ip_address.strip()
        hostname = self.hostname.strip() if self.hostname else self.name.strip()
        if not ip and not hostname:
            raise ValueError("At least one of 'ip_address'/'ip' or 'hostname'/'name' is required")
        # If ip alias provided but ip_address empty, use it
        if self.ip and not self.ip_address:
            self.ip_address = self.ip.strip()
        return self

    def to_model_fields(self):
        return {
            "ip_address": self.ip_address,
            "name": self.name,
            "hostname": self.hostname,
            "asset_type": self.asset_type,
            "os": self.os,
            "business_unit": self.business_unit or self.business_system,
            "location": self.location or self.datacenter,
            "owner": self.owner,
            "status": self.status,
            "criticality": self.criticality,
            "tags": self.tags,
        }


class AssetUpdate(BaseModel):
    name: Optional[str] = None
    hostname: Optional[str] = None
    asset_type: Optional[str] = None
    os: Optional[str] = None
    business_unit: Optional[str] = None
    location: Optional[str] = None
    owner: Optional[str] = None
    status: Optional[str] = None
    criticality: Optional[str] = None
    tags: Optional[list] = None


class AssetBatchCreate(BaseModel):
    items: list[AssetCreate]


def _asset_to_dict(a: Asset) -> dict:
    return {
        "id": a.id, "name": getattr(a, "name", "") or a.hostname or a.ip_address, "ip": a.ip_address,
        "ip_address": a.ip_address, "hostname": a.hostname,
        "management_ip": getattr(a, 'management_ip', None),
        "asset_type": a.asset_type, "os": a.os,
        "business_unit": a.business_unit, "business_system": a.business_unit,
        "datacenter": a.location, "region": getattr(a, 'region', None),
        "location": a.location, "owner": a.owner, "status": a.status,
        "criticality": a.criticality, "vendor": a.vendor,
        "model": getattr(a, 'model', None),
        "tags": a.tags, "remark": getattr(a, 'remark', None),
        "os_info": a.os_info, "device_type": a.device_type,
        "mac_address": a.mac_address, "fingerprint": a.fingerprint,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "updated_at": a.updated_at.isoformat() if a.updated_at else None,
    }


@router.get("")
def list_assets(
    page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
    asset_type: Optional[str] = None, status: Optional[str] = None,
    criticality: Optional[str] = None, search: Optional[str] = None,
    device_type: Optional[str] = None,
    db: Session = Depends(get_db), _: User = Depends(require_role("viewer")),
):
    q = db.query(Asset)
    if asset_type:
        q = q.filter(Asset.asset_type == asset_type)
    if status:
        q = q.filter(Asset.status == status)
    if criticality:
        q = q.filter(Asset.criticality == criticality)
    if device_type:
        q = q.filter(Asset.device_type == device_type)
    if search:
        q = q.filter((Asset.ip_address.contains(search)) | (Asset.hostname.contains(search)))
    total = q.count()
    items = q.offset((page - 1) * page_size).limit(page_size).all()
    return {"items": [_asset_to_dict(a) for a in items], "total": total, "page": page, "page_size": page_size}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_asset(
    req: AssetCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    fields = req.to_model_fields()
    ip = fields.get('ip_address', '').strip()
    if ip:
        existing = db.query(Asset).filter(Asset.ip_address == ip).first()
        if existing:
            raise HTTPException(status_code=409, detail=f"Asset with IP {ip} already exists (id={existing.id})")
    asset = Asset(**fields, id=str(uuid.uuid4()))
    db.add(asset)
    db.commit()
    db.refresh(asset)
    add_audit_log(db, current_user.username, "create", "asset", asset.id, ip_address=request.client.host)
    return _asset_to_dict(asset)


@router.get("/stats")
def asset_stats(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    type_counts = db.query(Asset.asset_type, func.count(Asset.id)).group_by(Asset.asset_type).all()
    status_counts = db.query(Asset.status, func.count(Asset.id)).group_by(Asset.status).all()
    return {
        "by_type": {r[0]: r[1] for r in type_counts},
        "by_status": {r[0]: r[1] for r in status_counts},
        "total": db.query(func.count(Asset.id)).scalar() or 0,
    }


@router.get("/export")
def export_assets(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    assets = db.query(Asset).all()
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["id", "ip_address", "hostname", "asset_type", "os", "status", "criticality"])
    writer.writeheader()
    for a in assets:
        writer.writerow({"id": a.id, "ip_address": a.ip_address, "hostname": a.hostname,
                         "asset_type": a.asset_type, "os": a.os, "status": a.status, "criticality": a.criticality})
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=assets.csv"})


@router.post("/fingerprint/refresh", status_code=status.HTTP_200_OK)
def refresh_fingerprints(
    request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    from services.fingerprint import update_fingerprint
    assets = db.query(Asset).all()
    updated = 0
    for asset in assets:
        old_fp = asset.fingerprint
        update_fingerprint(asset)
        if asset.fingerprint != old_fp:
            updated += 1
    db.commit()
    add_audit_log(db, current_user.username, "refresh_fingerprints", "asset", "", detail={"total": len(assets), "updated": updated}, ip_address=request.client.host)
    return {"total": len(assets), "updated": updated}


@router.get("/{asset_id}")
def get_asset(asset_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return _asset_to_dict(asset)


@router.put("/{asset_id}")
def update_asset(
    asset_id: str, req: AssetUpdate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    data = req.model_dump(exclude_unset=True)
    if 'name' in data and data['name'] is not None:
        asset.name = data.pop('name')
    for k, v in data.items():
        setattr(asset, k, v)
    for k, v in data.items():
        setattr(asset, k, v)
    db.commit()
    db.refresh(asset)
    add_audit_log(db, current_user.username, "update", "asset", asset.id, ip_address=request.client.host)
    return _asset_to_dict(asset)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: str, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
    force: bool = Query(default=False),
):
    from models.models import Vulnerability
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    # 级联清理关联数据
    vulns = db.query(Vulnerability).filter(Vulnerability.affected_asset == asset_id).all()
    if vulns and not force:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"该资产关联了 {len(vulns)} 个漏洞，请先处理相关漏洞后再删除",
        )
    for v in vulns:
        db.delete(v)
    if vulns:
        db.flush()
    # 级联删除资产评分记录
    from models.models import AssetCriticalityScore
    db.query(AssetCriticalityScore).filter(AssetCriticalityScore.asset_id == asset_id).delete()
    db.delete(asset)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "asset", asset_id,
                  detail={"force": force, "cascade_vulns": len(vulns)}, ip_address=request.client.host)


@router.post("/batch-delete", status_code=status.HTTP_200_OK)
def batch_delete_assets(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    """批量删除资产（级联删除关联漏洞和评分）"""
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    from models.models import Vulnerability, AssetCriticalityScore
    assets = db.query(Asset).filter(Asset.id.in_(ids)).all()
    deleted, cascade_vulns = 0, 0
    for a in assets:
        vulns = db.query(Vulnerability).filter(Vulnerability.affected_asset == a.id).all()
        for v in vulns:
            db.delete(v)
            cascade_vulns += 1
        db.query(AssetCriticalityScore).filter(AssetCriticalityScore.asset_id == a.id).delete()
        db.delete(a)
        deleted += 1
    db.commit()
    add_audit_log(db, current_user.username, "batch_delete", "asset", f"batch({len(ids)} items)",
                  detail={"deleted": deleted, "cascade_vulns": cascade_vulns}, ip_address=request.client.host)
    return {"deleted": deleted, "cascade_vulns": cascade_vulns}


@router.post("/import")
def import_assets(
    request: Request,
    file: UploadFile = File(...),
    import_type: str = Form(default="idc"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    if not file.filename or not file.filename.endswith((".xlsx", ".xls")):
        raise HTTPException(status_code=400, detail="Only .xlsx/.xls files are supported")

    try:
        from openpyxl import load_workbook
    except ImportError:
        raise HTTPException(status_code=500, detail="openpyxl not installed. Run: pip install openpyxl")

    content = file.file.read()
    try:
        wb = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse Excel: {e}")

    if import_type == "idc":
        rows = _parse_idc_excel(wb)
    elif import_type == "store":
        rows = _parse_store_excel(wb)
    else:
        raise HTTPException(status_code=400, detail="import_type must be 'idc' or 'store'")

    wb.close()
    return _upsert_assets(db, rows, current_user, request.client.host)


@router.post("/batch", status_code=status.HTTP_201_CREATED)
def batch_create(
    req: AssetBatchCreate, request: Request, db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    items = [Asset(**item.model_dump(), id=str(uuid.uuid4())) for item in req.items]
    db.add_all(items)
    db.commit()
    add_audit_log(db, current_user.username, "batch_create", "asset", "", detail={"count": len(items)}, ip_address=request.client.host)
    return {"created": len(items)}


@router.post("/discover")
def discover_assets(
    target: str = "", db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst()),
):
    return {"message": "Discovery started", "target": target}


def _cell(ws, row, col, default="") -> str:
    try:
        v = ws.cell(row=row, column=col).value
        return str(v).strip() if v is not None else default
    except Exception:
        return default


def _normalize_ip(val: str) -> str:
    val = val.strip()
    if not val:
        return ""
    try:
        ipaddress.ip_address(val)
        return val
    except ValueError:
        return ""


def _detect_asset_type(raw_type: str) -> str:
    t = raw_type.lower().strip()
    type_map = {
        "server": "physical_server", "physical": "physical_server", "物理服务器": "physical_server",
        "vm": "virtual_machine", "virtual": "virtual_machine", "虚拟机": "virtual_machine",
        "storage": "storage", "存储": "storage",
        "switch": "network_device", "router": "network_device", "firewall": "network_device",
        "交换机": "network_device", "路由器": "network_device", "防火墙": "network_device",
        "idrac": "management_console", "ilo": "management_console", "ibmc": "management_console",
        "带外管理": "management_console",
        "database": "database_server", "数据库": "database_server",
    }
    for key, mapped in type_map.items():
        if key in t:
            return mapped
    return "unknown"


def _parse_idc_excel(wb) -> list[dict]:
    rows = []
    for sheet_name in ("Physical Devices", "Servers"):
        ws = wb[sheet_name] if sheet_name in wb.sheetnames else None
        if not ws:
            continue
        header_row = 1
        if sheet_name == "Physical Devices":
            for row in range(2, ws.max_row + 1):
                ip = _normalize_ip(_cell(ws, row, 1))
                if not ip:
                    continue
                tags = []
                raw_type = _cell(ws, row, 3)
                tags.append(raw_type) if raw_type else None
                model = _cell(ws, row, 6)
                tags.append(model) if model and model != raw_type else None
                status_val = _cell(ws, row, 4)
                if status_val and status_val.lower() in ("active", "online", "运行中"):
                    tags.append(status_val)
                rows.append({
                    "ip_address": ip,
                    "hostname": _cell(ws, row, 2),
                    "asset_type": _detect_asset_type(raw_type),
                    "os": _cell(ws, row, 7),
                    "business_unit": _cell(ws, row, 5),
                    "tags": tags,
                    "_source_sheet": sheet_name,
                    "_source_row": row,
                })
        elif sheet_name == "Servers":
            for row in range(2, ws.max_row + 1):
                raw_host = _cell(ws, row, 1)
                ip = _normalize_ip(raw_host)
                if not ip:
                    ip = _normalize_ip(_cell(ws, row, 2))
                if not ip:
                    continue
                tags = []
                desc = _cell(ws, row, 3)
                tags.append(desc) if desc else None
                rows.append({
                    "ip_address": ip,
                    "hostname": raw_host if ip != raw_host else _cell(ws, row, 2),
                    "asset_type": "server",
                    "os": _cell(ws, row, 4),
                    "business_unit": _cell(ws, row, 5),
                    "tags": tags,
                    "_source_sheet": sheet_name,
                    "_source_row": row,
                })
    return rows


def _parse_store_excel(wb) -> list[dict]:
    rows = []
    for sheet_name in wb.sheetnames:
        ws = wb[sheet_name]
        if ws.max_row < 2:
            continue
        for row in range(2, ws.max_row + 1):
            ip = _normalize_ip(_cell(ws, row, 2))
            if not ip:
                continue
            tags = []
            store_no = _cell(ws, row, 5)
            st_id = _cell(ws, row, 6)
            tags.append(f"分店:{store_no}") if store_no else None
            tags.append(f"世通:{st_id}") if st_id else None
            rows.append({
                "ip_address": ip,
                "hostname": _cell(ws, row, 1),
                "asset_type": "store_backend",
                "business_unit": _cell(ws, row, 3),
                "tags": tags,
                "_source_sheet": sheet_name,
                "_source_row": row,
            })
        break
    return rows


def _upsert_assets(db: Session, rows: list[dict], current_user, client_ip: str) -> dict:
    from schemas.asset_import import AssetImportResult, AssetImportError

    result = AssetImportResult()
    for row in rows:
        ip = row["ip_address"]
        if not ip:
            result.error_count += 1
            result.errors.append(AssetImportError(row=row.get("_source_row", 0), ip="", reason="No valid IP"))
            continue

        existing = db.query(Asset).filter(Asset.ip_address == ip).first()
        data = {k: v for k, v in row.items() if not k.startswith("_")}

        if existing:
            updated = False
            for k, v in data.items():
                current_val = getattr(existing, k, None)
                if v and current_val != v:
                    setattr(existing, k, v)
                    updated = True
            if updated:
                db.flush()
                result.update_count += 1
            else:
                result.skip_count += 1
        else:
            asset = Asset(**data, id=str(uuid.uuid4()))
            db.add(asset)
            result.success_count += 1

    db.commit()
    add_audit_log(db, current_user.username, "import", "asset", "",
                  detail={"success": result.success_count, "skip": result.skip_count, "error": result.error_count},
                  ip_address=client_ip)
    return result.model_dump()



