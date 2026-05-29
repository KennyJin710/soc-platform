"""Global search service — cross-model full-text search."""

import logging
from typing import Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

# Category -> model mapping
SEARCH_CATEGORIES = ["assets", "vulnerabilities", "scan_tasks"]


def global_search(
    db: Session,
    query: str,
    page: int = 1,
    page_size: int = 20,
    categories: Optional[list[str]] = None,
) -> dict:
    """Global search across models using LIKE (MySQL FULLTEXT can be added later)."""
    if not query or not query.strip():
        return {"total": 0, "page": page, "page_size": page_size, "results": []}

    cats = categories or SEARCH_CATEGORIES
    pattern = f"%{query.strip()}%"
    per_cat = 5
    results = []

    if "assets" in cats:
        from models.models import Asset
        try:
            rows = (
                db.query(Asset)
                .filter(or_(
                    Asset.ip_address.ilike(pattern),
                    Asset.hostname.ilike(pattern),
                    Asset.business_unit.ilike(pattern),
                ))
                .limit(per_cat)
                .all()
            )
            for a in rows:
                results.append({
                    "category": "asset",
                    "id": a.id,
                    "title": a.ip_address + (f" — {a.hostname}" if a.hostname else ""),
                    "description": a.os or a.business_unit,
                    "extra": {"asset_type": a.asset_type, "status": a.status},
                })
        except Exception as e:
            logger.error("Error searching assets: %s", e)

    if "vulnerabilities" in cats:
        from models.models import Vulnerability
        try:
            rows = (
                db.query(Vulnerability)
                .filter(or_(
                    Vulnerability.title.ilike(pattern),
                    Vulnerability.cve_id.ilike(pattern),
                    Vulnerability.affected_asset.ilike(pattern),
                ))
                .limit(per_cat)
                .all()
            )
            for v in rows:
                results.append({
                    "category": "vulnerability",
                    "id": v.id,
                    "title": v.title,
                    "description": v.cve_id or v.description[:100] if v.description else "",
                    "extra": {"severity": v.severity, "status": v.status},
                })
        except Exception as e:
            logger.error("Error searching vulnerabilities: %s", e)

    if "scan_tasks" in cats:
        from models.models import ScanTask
        try:
            rows = (
                db.query(ScanTask)
                .filter(or_(
                    ScanTask.name.ilike(pattern),
                    ScanTask.target.ilike(pattern),
                ))
                .limit(per_cat)
                .all()
            )
            for s in rows:
                results.append({
                    "category": "scan_task",
                    "id": s.id,
                    "title": s.name,
                    "description": s.target,
                    "extra": {"status": s.status, "engine": s.engine},
                })
        except Exception as e:
            logger.error("Error searching scan_tasks: %s", e)

    total = len(results)
    start = (page - 1) * page_size
    end = start + page_size
    paged = results[start:end]

    return {"total": total, "page": page, "page_size": page_size, "results": paged}


def suggest(db: Session, query: str, limit: int = 10) -> list[str]:
    """Return search suggestions."""
    if not query or not query.strip():
        return []

    pattern = f"%{query.strip()}%"
    suggestions = set()

    try:
        from models.models import Asset
        for title in db.query(Asset.ip_address).filter(Asset.ip_address.ilike(pattern)).limit(limit).all():
            suggestions.add(title[0])
        for title in db.query(Asset.hostname).filter(Asset.hostname.ilike(pattern)).limit(limit).all():
            suggestions.add(title[0])

        from models.models import Vulnerability
        for title in db.query(Vulnerability.title).filter(Vulnerability.title.ilike(pattern)).limit(limit).all():
            suggestions.add(title[0])
        for title in db.query(Vulnerability.cve_id).filter(Vulnerability.cve_id.ilike(pattern)).limit(limit).all():
            suggestions.add(title[0])

        from models.models import ScanTask
        for title in db.query(ScanTask.name).filter(ScanTask.name.ilike(pattern)).limit(limit).all():
            suggestions.add(title[0])
    except Exception as e:
        logger.error("Error generating suggestions: %s", e)

    return sorted(suggestions)[:limit]
