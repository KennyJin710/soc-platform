"""Asset management service — CRUD, tags, stats, batch operations."""

import logging
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from core.cache import cached, invalidate_cache

logger = logging.getLogger(__name__)

_BJT = timezone(timedelta(hours=8))


def create_asset(db: Session, asset_data: dict, created_by: int | None = None):
    """Create a single asset."""
    from models.asset import Asset, AssetTag

    tags = asset_data.pop("tags", [])
    now = datetime.now(_BJT)

    asset = Asset(
        **asset_data,
        first_seen_at=now,
        last_seen_at=now,
        source=asset_data.get("source", "manual"),
    )
    db.add(asset)
    db.flush()  # get asset.id

    for tag in tags:
        db.add(AssetTag(asset_id=asset.id, tag=tag))

    db.commit()
    db.refresh(asset)
    invalidate_cache("dashboard")
    invalidate_cache("assets")
    return asset


def get_asset_by_id(db: Session, asset_id: int):
    """Get asset with tags."""
    from models.asset import Asset
    return db.query(Asset).filter(Asset.id == asset_id).first()


def get_asset_tags(db: Session, asset_id: int) -> list[str]:
    """Get all tags for an asset."""
    from models.asset import AssetTag
    rows = db.query(AssetTag.tag).filter(AssetTag.asset_id == asset_id).all()
    return [r[0] for r in rows]


def add_asset_tags(db: Session, asset_id: int, tags: list[str]) -> list[str]:
    """Add tags to an asset (skips duplicates)."""
    from models.asset import AssetTag, Asset
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return []

    existing = {r[0] for r in db.query(AssetTag.tag).filter(AssetTag.asset_id == asset_id).all()}
    added = []
    for tag in tags:
        if tag not in existing:
            db.add(AssetTag(asset_id=asset_id, tag=tag))
            added.append(tag)

    if added:
        db.commit()
        invalidate_cache("assets")
    return added


def remove_asset_tag(db: Session, asset_id: int, tag: str) -> bool:
    """Remove a tag from an asset."""
    from models.asset import AssetTag
    row = db.query(AssetTag).filter(AssetTag.asset_id == asset_id, AssetTag.tag == tag).first()
    if not row:
        return False
    db.delete(row)
    db.commit()
    invalidate_cache("assets")
    return True


@cached("assets:list", ttl=300)
def list_assets(
    db: Session,
    page: int = 1,
    page_size: int = 20,
    status: Optional[str] = None,
    asset_type: Optional[str] = None,
    business_unit: Optional[str] = None,
    environment: Optional[str] = None,
    search: Optional[str] = None,
):
    """List assets with pagination and filtering."""
    from models.asset import Asset

    query = db.query(Asset)

    if status:
        query = query.filter(Asset.status == status)
    if asset_type:
        query = query.filter(Asset.asset_type == asset_type)
    if business_unit:
        query = query.filter(Asset.business_unit == business_unit)
    if environment:
        query = query.filter(Asset.environment == environment)
    if search:
        pattern = f"%{search}%"
        query = query.filter(or_(Asset.ip.ilike(pattern), Asset.hostname.ilike(pattern)))

    total = query.count()
    offset = (page - 1) * page_size
    assets = query.order_by(Asset.id.desc()).offset(offset).limit(page_size).all()
    return assets, total


def update_asset(db: Session, asset_id: int, update_data: dict):
    from models.asset import Asset
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return None
    for key, value in update_data.items():
        if value is not None and hasattr(asset, key):
            setattr(asset, key, value)
    db.commit()
    db.refresh(asset)
    invalidate_cache("dashboard")
    invalidate_cache("assets")
    return asset


def delete_asset(db: Session, asset_id: int) -> bool:
    from models.asset import Asset, AssetTag
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        return False
    db.query(AssetTag).filter(AssetTag.asset_id == asset_id).delete()
    db.delete(asset)
    db.commit()
    invalidate_cache("dashboard")
    invalidate_cache("assets")
    return True


def batch_create_assets(db: Session, items: list[dict], created_by: int | None = None) -> list:
    """Create multiple assets in a single transaction."""
    from models.asset import Asset, AssetTag

    created = []
    now = datetime.now(_BJT)
    for item in items:
        tags = item.pop("tags", [])
        asset = Asset(**item, first_seen_at=now, last_seen_at=now, source=item.get("source", "manual"))
        db.add(asset)
        created.append((asset, tags))

    db.flush()
    for asset, tags in created:
        for tag in tags:
            db.add(AssetTag(asset_id=asset.id, tag=tag))

    db.commit()
    for asset, _ in created:
        db.refresh(asset)
    invalidate_cache("dashboard")
    invalidate_cache("assets")
    return [a for a, _ in created]


def batch_delete_assets(db: Session, asset_ids: list[int]) -> int:
    """Delete multiple assets. Returns count of deleted."""
    from models.asset import Asset, AssetTag
    count = db.query(Asset).filter(Asset.id.in_(asset_ids)).count()
    db.query(AssetTag).filter(AssetTag.asset_id.in_(asset_ids)).delete(synchronize_session=False)
    db.query(Asset).filter(Asset.id.in_(asset_ids)).delete(synchronize_session=False)
    db.commit()
    invalidate_cache("dashboard")
    invalidate_cache("assets")
    return count


def get_asset_stats(db: Session) -> dict:
    """Aggregate stats: total, by_type, by_status, by_criticality."""
    from models.asset import Asset

    total = db.query(func.count(Asset.id)).scalar() or 0

    by_type_rows = db.query(Asset.asset_type, func.count(Asset.id)).group_by(Asset.asset_type).all()
    by_type = {r[0]: r[1] for r in by_type_rows}

    by_status_rows = db.query(Asset.status, func.count(Asset.id)).group_by(Asset.status).all()
    by_status = {r[0]: r[1] for r in by_status_rows}

    by_criticality_rows = db.query(Asset.criticality, func.count(Asset.id)).group_by(Asset.criticality).all()
    by_criticality = {r[0]: r[1] for r in by_criticality_rows}

    return {
        "total": total,
        "by_type": by_type,
        "by_status": by_status,
        "by_criticality": by_criticality,
    }


def count_vulnerabilities_for_asset(db: Session, asset_id: int) -> int:
    """Count vulnerabilities linked to an asset."""
    from models.vulnerability import VulnerabilityAsset
    return db.query(func.count(VulnerabilityAsset.id)).filter(
        VulnerabilityAsset.asset_id == asset_id
    ).scalar() or 0
