"""事件关联分析路由 — 关联规则、关联图、时间线"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import Optional, List, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field
import uuid

from core.database import get_db
from core.rbac import require_role, require_analyst
from models.models import CorrelationRule, CorrelationResult
from services import correlation_engine

router = APIRouter(tags=["correlation"])


class CorrelationRuleCreate(BaseModel):
    name: str = Field(..., max_length=256)
    description: str = ""
    rule_type: str = "asset_vuln"
    conditions: List[Dict[str, Any]] = []
    weight: float = 1.0
    is_active: bool = True


@router.get("/analysis")
async def run_analysis(
    asset_id: Optional[str] = Query(None),
    vuln_id: Optional[str] = Query(None),
    alert_id: Optional[str] = Query(None),
    time_range: Optional[str] = Query(None, description="ISO format: start,end"),
    db: Session = Depends(get_db),
    user=Depends(require_role("viewer")),
):
    return {"success": True, "data": correlation_engine.run_correlation(
        db, asset_id=asset_id, vuln_id=vuln_id, alert_id=alert_id, time_range=time_range
    )}


@router.get("/graph")
@router.post("/graph")
async def get_graph(
    min_score: float = Query(0.1, ge=0, le=1),
    asset_id: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    user=Depends(require_role("viewer")),
):
    return {"success": True, "data": correlation_engine.build_graph_data(db, min_score=min_score, asset_id=asset_id)}


@router.post("/rules")
async def create_rule(rule_in: CorrelationRuleCreate, db: Session = Depends(get_db),
                      user=Depends(require_analyst())):
    rule = CorrelationRule(
        id=str(uuid.uuid4()),
        name=rule_in.name,
        description=rule_in.description,
        rule_type=rule_in.rule_type,
        conditions=rule_in.conditions,
        weight=rule_in.weight,
        is_active=rule_in.is_active,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return {"success": True, "data": _rule_to_dict(rule)}


@router.get("/rules")
async def list_rules(
    rule_type: Optional[str] = Query(None),
    is_active: Optional[bool] = Query(None),
    db: Session = Depends(get_db),
    user=Depends(require_role("viewer")),
):
    query = db.query(CorrelationRule)
    if rule_type:
        query = query.filter(CorrelationRule.rule_type == rule_type)
    if is_active is not None:
        query = query.filter(CorrelationRule.is_active == is_active)
    rules = query.order_by(CorrelationRule.created_at.desc()).all()
    return {"success": True, "data": [_rule_to_dict(r) for r in rules]}


@router.patch("/rules/{rule_id}")
async def update_rule(
    rule_id: str,
    rule_in: CorrelationRuleCreate,
    db: Session = Depends(get_db),
    user=Depends(require_analyst()),
):
    rule = db.query(CorrelationRule).filter(CorrelationRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule.name = rule_in.name
    rule.description = rule_in.description
    rule.rule_type = rule_in.rule_type
    rule.conditions = rule_in.conditions
    rule.weight = rule_in.weight
    rule.is_active = rule_in.is_active
    db.commit()
    db.refresh(rule)
    return {"success": True, "data": _rule_to_dict(rule)}


@router.delete("/rules/{rule_id}")
async def delete_rule(rule_id: str, db: Session = Depends(get_db),
                      user=Depends(require_analyst())):
    rule = db.query(CorrelationRule).filter(CorrelationRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(rule)
    db.commit()
    return {"success": True, "message": "Rule deleted"}


@router.get("/statistics")
async def get_statistics(db: Session = Depends(get_db),
                         user=Depends(require_role("viewer"))):
    return {"success": True, "data": correlation_engine.get_statistics(db)}


@router.get("/timeline/{asset_id}")
async def get_timeline(
    asset_id: str,
    time_start: Optional[str] = Query(None),
    time_end: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    user=Depends(require_role("viewer")),
):
    ts = datetime.fromisoformat(time_start) if time_start else None
    te = datetime.fromisoformat(time_end) if time_end else None
    return {"success": True, "data": correlation_engine.get_asset_timeline(db, asset_id, ts, te)}


@router.delete("/results")
async def clear_results(db: Session = Depends(get_db),
                         user=Depends(require_analyst())):
    db.query(CorrelationResult).delete()
    db.commit()
    return {"success": True, "message": "All correlation results cleared"}


def _rule_to_dict(rule: CorrelationRule) -> Dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.name,
        "description": rule.description,
        "rule_type": rule.rule_type,
        "conditions": rule.conditions,
        "weight": rule.weight,
        "is_active": rule.is_active,
        "created_by": rule.created_by,
        "created_at": rule.created_at.isoformat() if rule.created_at else None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
    }
