"""资产关键性评分路由 — 评分查询、手动覆盖、重新计算"""

import logging
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from core.database import get_db
from core.rbac import require_role, require_analyst, require_admin
from models.models import User
from services.asset_criticality import get_scores, get_asset_score_detail, recalculate_all, get_distribution, update_score_override

logger = logging.getLogger(__name__)

router = APIRouter(tags=["asset-criticality"])


class ScoreOverride(BaseModel):
    business_weight: Optional[float] = None
    exposure_override: Optional[float] = None


@router.get("/scores")
def scores(sort_by: str = Query("score", pattern="^(score|business_unit)$"),
           order: str = Query("desc", pattern="^(asc|desc)$"),
           business_unit: Optional[str] = None, rating: Optional[str] = None,
           page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
           db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    return {"success": True, "data": get_scores(db, sort_by, order, business_unit, rating, page, page_size)}


@router.get("/scores/{asset_id}")
def score_detail(asset_id: str, db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    result = get_asset_score_detail(db, asset_id)
    if not result:
        raise HTTPException(status_code=404, detail="Asset not found")
    return {"success": True, "data": result}


@router.post("/recalculate")
def recalculate(db: Session = Depends(get_db), _: User = Depends(require_admin())):
    result = recalculate_all(db)
    return {"success": True, "data": result}


@router.get("/distribution")
def distribution(db: Session = Depends(get_db), _: User = Depends(require_role("viewer"))):
    return {"success": True, "data": get_distribution(db)}


@router.put("/scores/{asset_id}")
def update_override(asset_id: str, body: ScoreOverride, db: Session = Depends(get_db),
                    current_user: User = Depends(require_analyst())):
    score = update_score_override(db, asset_id, body.business_weight, body.exposure_override)
    if not score:
        raise HTTPException(status_code=404, detail="Asset not found")
    return {"success": True, "data": {
        "asset_id": score.asset_id, "total_score": score.total_score,
        "rating": score.rating, "base_score": score.base_score,
        "vuln_risk_score": score.vuln_risk_score,
        "business_impact_score": score.business_impact_score,
        "exposure_score": score.exposure_score,
    }}
