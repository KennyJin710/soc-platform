from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import List, Dict, Optional, Any
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from pydantic import BaseModel, Field, field_validator

from models.models import ThreatSource, ThreatFeed, IOC, ThreatIntel, AlertThreatIntel, Alert
from services.threat_intel import ThreatIntelService
from core.database import get_db
from core.rbac import require_role, require_analyst, require_admin
from core.audit import add_audit_log

router = APIRouter(tags=["threat_intel"])


@router.get("/sources", response_model=List[Dict])
async def list_threat_sources(db: Session = Depends(get_db), _: Any = Depends(require_role("viewer"))):
    """获取威胁情报源列表"""
    sources = db.query(ThreatSource).filter(ThreatSource.is_active == True).all()
    return [
        {
            "id": source.id,
            "name": source.name,
            "display_name": source.display_name,
            "description": source.description,
            "source_type": source.source_type,
            "is_active": source.is_active,
            "last_sync_at": source.last_sync_at.isoformat() if source.last_sync_at else None,
            "sync_interval": source.sync_interval,
            "created_at": source.created_at.isoformat(),
            "feeds_count": len(source.feeds)
        }
        for source in sources
    ]


@router.post("/sources/{source_id}/sync")
async def sync_threat_feed(source_id: str, request: Request, db: Session = Depends(get_db), current_user: Any = Depends(require_analyst())):
    """同步威胁情报源"""
    try:
        service = ThreatIntelService(db)
        result = await service.sync_threat_feed(source_id)
        add_audit_log(db, current_user.username, "sync", "threat_source", source_id, ip_address=request.client.host)
        return {"success": True, **result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/feeds/{feed_id}/sync")
async def sync_threat_feed_by_feed(feed_id: str, request: Request, db: Session = Depends(get_db), current_user: Any = Depends(require_analyst())):
    """同步指定的威胁情报数据源"""
    try:
        service = ThreatIntelService(db)
        result = await service.sync_threat_feed(feed_id)
        add_audit_log(db, current_user.username, "sync", "threat_feed", feed_id, ip_address=request.client.host)
        return {"success": True, **result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/iocs/search")
async def search_iocs(
    value: Optional[str] = Query(None, description="IOC值"),
    ioc_type: Optional[str] = Query(None, description="IOC类型"),
    threat_type: Optional[str] = Query(None, description="威胁类型"),
    threat_actor: Optional[str] = Query(None, description="威胁行为者"),
    limit: int = Query(50, le=100, description="返回结果数量限制"),
    offset: int = Query(0, ge=0, description="偏移量"),
    db: Session = Depends(get_db), _: Any = Depends(require_role("viewer"))
):
    """搜索IOC信息"""
    query = db.query(IOC).filter(IOC.status == "active")
    
    if value:
        query = query.filter(IOC.value.contains(value))
    if ioc_type:
        query = query.filter(IOC.ioc_type == ioc_type)
    if threat_type:
        query = query.filter(IOC.threat_type.contains(threat_type))
    if threat_actor:
        query = query.filter(IOC.threat_actor.contains(threat_actor))
    
    total = query.count()
    iocs = query.offset(offset).limit(limit).all()
    
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "results": [
            {
                "id": ioc.id,
                "value": ioc.value,
                "ioc_type": ioc.ioc_type,
                "threat_type": ioc.threat_type,
                "threat_actor": ioc.threat_actor,
                "malware_family": ioc.malware_family,
                "description": ioc.description,
                "confidence_score": ioc.confidence_score,
                "severity": ioc.severity,
                "first_seen": ioc.first_seen.isoformat() if ioc.first_seen else None,
                "last_seen": ioc.last_seen.isoformat() if ioc.last_seen else None,
                "tags": ioc.tags,
                "categories": ioc.categories,
                "source": ioc.source.name if ioc.source else None,
                "feed": ioc.feed.name if ioc.feed else None,
                "created_at": ioc.created_at.isoformat()
            }
            for ioc in iocs
        ]
    }


@router.post("/iocs/query")
async def query_iocs_batch(
    request: Dict[str, Any],
    db: Session = Depends(get_db), _: Any = Depends(require_role("viewer"))
):
    """批量查询IOC信息"""
    ioc_values = request.get("ioc_values", [])
    ioc_types = request.get("ioc_types", None)
    
    # 兼容 string 和 list 两种入参格式
    if isinstance(ioc_values, str):
        ioc_values = [v.strip() for v in ioc_values.split(",") if v.strip()]
    if isinstance(ioc_types, str):
        ioc_types = [t.strip() for t in ioc_types.split(",") if t.strip()]
    
    if not ioc_values:
        raise HTTPException(status_code=400, detail="必须提供ioc_values参数")
    
    service = ThreatIntelService(db)
    results = await service.query_iocs(ioc_values, ioc_types)
    
    return {
        "count": len(results),
        "results": results
    }


@router.post("/iocs")
async def create_ioc(
    ioc_data: Dict[str, Any],
    request: Request, db: Session = Depends(get_db), current_user: Any = Depends(require_analyst())
):
    """创建IOC记录"""
    required_fields = ["value", "ioc_type"]
    for field in required_fields:
        if field not in ioc_data:
            raise HTTPException(status_code=400, detail=f"缺少必需字段: {field}")
    
    # 检查是否已存在
    existing = db.query(IOC).filter(
        IOC.value == ioc_data["value"],
        IOC.ioc_type == ioc_data["ioc_type"]
    ).first()
    
    if existing:
        raise HTTPException(status_code=400, detail="该IOC已存在")
    
    # 只接受模型定义的字段
    allowed = {"value", "ioc_type", "threat_type", "threat_actor", "malware_family", "description", "confidence_score", "severity", "tags", "categories", "first_seen", "last_seen", "source_id", "feed_id"}
    filtered = {k: v for k, v in ioc_data.items() if k in allowed}
    ioc = IOC(**filtered, created_by=current_user.id)
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    add_audit_log(db, current_user.username, "create", "ioc", ioc.id, ip_address=request.client.host)
    
    return {
        "id": ioc.id,
        "value": ioc.value,
        "ioc_type": ioc.ioc_type,
        "threat_type": ioc.threat_type,
        "threat_actor": ioc.threat_actor,
        "malware_family": ioc.malware_family,
        "description": ioc.description,
        "confidence_score": ioc.confidence_score,
        "severity": ioc.severity,
        "status": ioc.status,
        "created_at": ioc.created_at.isoformat()
    }


@router.get("/feeds")
async def list_threat_feeds(
    source_id: Optional[str] = Query(None, description="威胁情报源ID"),
    limit: int = Query(50, le=100, description="返回结果数量限制"),
    offset: int = Query(0, ge=0, description="偏移量"),
    db: Session = Depends(get_db), _: Any = Depends(require_role("viewer"))
):
    """获取威胁情报数据源列表"""
    query = db.query(ThreatFeed).filter(ThreatFeed.is_active == True)
    
    if source_id:
        query = query.filter(ThreatFeed.source_id == source_id)
    
    total = query.count()
    feeds = query.offset(offset).limit(limit).all()
    
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "results": [
            {
                "id": feed.id,
                "name": feed.name,
                "source_id": feed.source_id,
                "source_name": feed.source.name if feed.source else None,
                "feed_type": feed.feed_type,
                "description": feed.description,
                "is_active": feed.is_active,
                "last_update_at": feed.last_update_at.isoformat() if feed.last_update_at else None,
                "next_update_at": feed.next_update_at.isoformat() if feed.next_update_at else None,
                "total_iocs": feed.total_iocs,
                "created_at": feed.created_at.isoformat()
            }
            for feed in feeds
        ]
    }


@router.get("/intelligence")
async def list_threat_intelligence(
    threat_type: Optional[str] = Query(None, description="威胁类型"),
    threat_actor: Optional[str] = Query(None, description="威胁行为者"),
    malware_family: Optional[str] = Query(None, description="恶意软件家族"),
    severity: Optional[str] = Query(None, description="严重程度"),
    limit: int = Query(50, le=100, description="返回结果数量限制"),
    offset: int = Query(0, ge=0, description="偏移量"),
    db: Session = Depends(get_db), _: Any = Depends(require_role("viewer"))
):
    """获取威胁情报列表"""
    query = db.query(ThreatIntel).filter(ThreatIntel.status == "active")
    
    if threat_type:
        query = query.filter(ThreatIntel.threat_type.contains(threat_type))
    if threat_actor:
        query = query.filter(ThreatIntel.threat_actor.contains(threat_actor))
    if malware_family:
        query = query.filter(ThreatIntel.malware_family.contains(malware_family))
    if severity:
        query = query.filter(ThreatIntel.severity == severity)
    
    total = query.count()
    intelligence = query.order_by(ThreatIntel.created_at.desc()).offset(offset).limit(limit).all()
    
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "results": [
            {
                "id": intel.id,
                "title": intel.title,
                "description": intel.description,
                "threat_type": intel.threat_type,
                "threat_actor": intel.threat_actor,
                "campaign_name": intel.campaign_name,
                "malware_family": intel.malware_family,
                "attack_tactics": intel.attack_tactics,
                "attack_techniques": intel.attack_techniques,
                "severity": intel.severity,
                "confidence_score": intel.confidence_score,
                "priority_score": intel.priority_score,
                "first_seen": intel.first_seen.isoformat() if intel.first_seen else None,
                "last_seen": intel.last_seen.isoformat() if intel.last_seen else None,
                "active_until": intel.active_until.isoformat() if intel.active_until else None,
                "affected_industries": intel.affected_industries,
                "affected_countries": intel.affected_countries,
                "target_systems": intel.target_systems,
                "recommended_actions": intel.recommended_actions,
                "detection_rules": intel.detection_rules,
                "mitigation_measures": intel.mitigation_measures,
                "is_public": intel.is_public,
                "created_at": intel.created_at.isoformat(),
                "sources": intel.sources
            }
            for intel in intelligence
        ]
    }


@router.post("/alerts/{alert_id}/correlate")
async def correlate_alert_with_threat_intel(alert_id: str, request: Request, db: Session = Depends(get_db), current_user: Any = Depends(require_analyst())):
    """告警与威胁情报关联分析"""
    try:
        service = ThreatIntelService(db)
        result = await service.correlate_alert_with_ti(alert_id)
        add_audit_log(db, current_user.username, "correlate", "alert_threat_intel", alert_id, ip_address=request.client.host)
        
        if result["success"]:
            return {
                "success": True,
                "message": "告警关联成功",
                **result
            }
        else:
            return {
                "success": False,
                "message": result.get("message", "关联失败"),
                "alert_id": alert_id
            }
    
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/alerts/{alert_id}/correlations")
async def get_alert_correlations(alert_id: str, db: Session = Depends(get_db), _: Any = Depends(require_role("viewer"))):
    """获取告警的威胁情报关联信息"""
    correlations = db.query(AlertThreatIntel).filter(
        AlertThreatIntel.alert_id == alert_id
    ).all()
    
    return {
        "alert_id": alert_id,
        "correlations": [
            {
                "id": corr.id,
                "ioc_value": corr.ioc.value if corr.ioc else None,
                "ioc_type": corr.ioc.ioc_type if corr.ioc else None,
                "threat_type": corr.ioc.threat_type if corr.ioc else None,
                "threat_actor": corr.ioc.threat_actor if corr.ioc else None,
                "malware_family": corr.ioc.malware_family if corr.ioc else None,
                "match_type": corr.match_type,
                "match_confidence": corr.match_confidence,
                "correlation_score": corr.correlation_score,
                "is_processed": corr.is_processed,
                "processed_at": corr.processed_at.isoformat() if corr.processed_at else None,
                "notes": corr.notes,
                "created_at": corr.created_at.isoformat()
            }
            for corr in correlations
        ]
    }


@router.get("/statistics")
async def get_threat_intelligence_statistics(db: Session = Depends(get_db), _: Any = Depends(require_role("viewer"))):
    """获取威胁情报统计信息"""
    # IOC统计
    total_iocs = db.query(IOC).filter(IOC.status == "active").count()
    iocs_by_type = db.query(IOC.ioc_type, func.count(IOC.id)).filter(
        IOC.status == "active"
    ).group_by(IOC.ioc_type).all()
    
    iocs_by_severity = db.query(IOC.severity, func.count(IOC.id)).filter(
        IOC.status == "active"
    ).group_by(IOC.severity).all()
    
    # 威胁情报统计
    total_intelligence = db.query(ThreatIntel).filter(
        ThreatIntel.status == "active"
    ).count()
    
    intelligence_by_severity = db.query(ThreatIntel.severity, func.count(ThreatIntel.id)).filter(
        ThreatIntel.status == "active"
    ).group_by(ThreatIntel.severity).all()
    
    # 告警关联统计
    total_correlations = db.query(AlertThreatIntel).count()
    
    return {
        "total_iocs": total_iocs,
        "iocs_by_type": {item[0]: item[1] for item in iocs_by_type},
        "iocs_by_severity": {item[0]: item[1] for item in iocs_by_severity},
        "total_intelligence": total_intelligence,
        "intelligence_by_severity": {item[0]: item[1] for item in intelligence_by_severity},
        "total_correlations": total_correlations,
        "sources_count": db.query(ThreatSource).filter(ThreatSource.is_active == True).count(),
        "feeds_count": db.query(ThreatFeed).filter(ThreatFeed.is_active == True).count()
    }


@router.post("/sources")
async def create_threat_source(
    source_data: Dict[str, Any],
    request: Request, db: Session = Depends(get_db), current_user: Any = Depends(require_admin())
):
    """创建威胁情报源"""
    required_fields = ["name", "display_name", "source_type"]
    for field in required_fields:
        if field not in source_data:
            raise HTTPException(status_code=400, detail=f"缺少必需字段: {field}")
    
    # 检查名称是否重复
    existing = db.query(ThreatSource).filter(
        ThreatSource.name == source_data["name"]
    ).first()
    
    if existing:
        raise HTTPException(status_code=400, detail="威胁情报源名称已存在")
    
    # 只接受模型定义的字段
    allowed = {"name", "display_name", "description", "source_type", "base_url", "api_key", "config", "sync_interval", "is_active"}
    filtered = {k: v for k, v in source_data.items() if k in allowed}
    source = ThreatSource(**filtered)
    db.add(source)
    db.commit()
    db.refresh(source)
    
    return {
        "id": source.id,
        "name": source.name,
        "display_name": source.display_name,
        "description": source.description,
        "source_type": source.source_type,
        "is_active": source.is_active,
        "created_at": source.created_at.isoformat()
    }


@router.post("/feeds")
async def create_threat_feed(
    feed_data: Dict[str, Any],
    request: Request, db: Session = Depends(get_db), current_user: Any = Depends(require_admin())
):
    """创建威胁情报数据源"""
    required_fields = ["name", "source_id"]
    for field in required_fields:
        if field not in feed_data:
            raise HTTPException(status_code=400, detail=f"缺少必需字段: {field}")
    
    # 验证源是否存在
    source = db.query(ThreatSource).filter(
        ThreatSource.id == feed_data["source_id"]
    ).first()
    
    if not source:
        raise HTTPException(status_code=400, detail="威胁情报源不存在")
    
    # 检查名称是否重复
    existing = db.query(ThreatFeed).filter(
        ThreatFeed.name == feed_data["name"],
        ThreatFeed.source_id == feed_data["source_id"]
    ).first()
    
    if existing:
        raise HTTPException(status_code=400, detail="威胁情报数据源名称已存在")
    
    # 创建数据源
    feed = ThreatFeed(**feed_data)
    db.add(feed)
    db.commit()
    db.refresh(feed)
    
    return {
        "id": feed.id,
        "name": feed.name,
        "source_id": feed.source_id,
        "source_name": feed.source.name if feed.source else None,
        "feed_type": feed.feed_type,
        "description": feed.description,
        "is_active": feed.is_active,
        "created_at": feed.created_at.isoformat()
    }


# ── IOC Batch Import ───────────────────────────────────────────────


class IOCImportItem(BaseModel):
    """单个 IOC 导入项"""
    value: str = Field(min_length=1, max_length=512)
    ioc_type: str = Field(min_length=1, max_length=32)
    threat_type: str = ""
    threat_actor: str = ""
    malware_family: str = ""
    description: str = ""
    confidence_score: float = 0.0
    severity: str = "medium"
    tags: list = Field(default_factory=list)
    categories: list = Field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    @field_validator("severity")
    @classmethod
    def check_severity(cls, v):
        valid = ("critical", "high", "medium", "low", "info")
        if v not in valid:
            raise ValueError(f"severity must be one of {valid}")
        return v

    @field_validator("confidence_score")
    @classmethod
    def check_confidence(cls, v):
        if not 0 <= v <= 100:
            raise ValueError("confidence_score must be 0-100")
        return v


class IOCBatchImportRequest(BaseModel):
    """批量 IOC 导入请求"""
    items: List[IOCImportItem] = Field(min_length=1, max_length=500)
    source_id: Optional[str] = None
    feed_id: Optional[str] = None
    skip_existing: bool = True  # 跳过已存在的 IOC
    tags: list = Field(default_factory=list)  # 全局标签，合并到每个 IOC


def _parse_datetime(s: Optional[str]) -> Optional[datetime]:
    """Parse ISO datetime string."""
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


@router.post("/iocs/batch")
async def batch_import_iocs(
    req: IOCBatchImportRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_analyst()),
):
    """批量导入 IOC（最多 500 条）"""
    # Validate source/feed if provided
    if req.source_id:
        source = db.query(ThreatSource).filter(ThreatSource.id == req.source_id).first()
        if not source:
            raise HTTPException(status_code=404, detail="Threat source not found")
    if req.feed_id:
        feed = db.query(ThreatFeed).filter(ThreatFeed.id == req.feed_id).first()
        if not feed:
            raise HTTPException(status_code=404, detail="Threat feed not found")

    added, skipped, errors = 0, 0, []
    for i, item in enumerate(req.items):
        try:
            # Check existing
            existing = db.query(IOC).filter(
                IOC.value == item.value, IOC.ioc_type == item.ioc_type
            ).first()
            if existing:
                if req.skip_existing:
                    skipped += 1
                    continue
                # Update existing
                if item.description:
                    existing.description = item.description
                if item.threat_type:
                    existing.threat_type = item.threat_type
                if item.confidence_score:
                    existing.confidence_score = item.confidence_score
                existing.tags = list(set((existing.tags or []) + (item.tags or []) + req.tags))
                added += 1
                continue

            # Merge global tags
            merged_tags = list(set(item.tags + req.tags))

            ioc = IOC(
                value=item.value,
                ioc_type=item.ioc_type,
                source_id=req.source_id or None,
                feed_id=req.feed_id or None,
                threat_type=item.threat_type,
                threat_actor=item.threat_actor,
                malware_family=item.malware_family,
                description=item.description,
                confidence_score=item.confidence_score,
                severity=item.severity,
                tags=merged_tags,
                categories=item.categories,
                first_seen=_parse_datetime(item.first_seen),
                last_seen=_parse_datetime(item.last_seen),
                created_by=current_user.id,
            )
            db.add(ioc)
            added += 1
        except Exception as e:
            errors.append({"index": i, "value": item.value, "error": str(e)})

    db.commit()

    add_audit_log(
        db, current_user.username, "batch_import", "ioc", "",
        detail={"total": len(req.items), "added": added, "skipped": skipped, "errors": len(errors)},
        ip_address=request.client.host,
    )

    return {
        "success": True,
        "total": len(req.items),
        "added": added,
        "skipped": skipped,
        "errors": errors,
    }


@router.delete("/iocs/{ioc_id}", status_code=204)
async def delete_ioc(
    ioc_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_admin()),
):
    """删除 IOC（仅 admin）"""
    ioc = db.query(IOC).filter(IOC.id == ioc_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")
    db.delete(ioc)
    db.commit()
    add_audit_log(db, current_user.username, "delete", "ioc", ioc_id, ip_address=request.client.host)


@router.post("/iocs/batch-delete", status_code=status.HTTP_200_OK)
async def batch_delete_iocs(
    req: dict, request: Request, db: Session = Depends(get_db),
    current_user: Any = Depends(require_admin()),
):
    ids = req.get("ids", [])
    if not ids:
        raise HTTPException(status_code=400, detail="ids is required")
    if len(ids) > 100:
        raise HTTPException(status_code=400, detail="Max 100 items per batch")
    deleted = db.query(IOC).filter(IOC.id.in_(ids)).delete(synchronize_session=False)
    db.commit()
    add_audit_log(db, current_user.username, "batch_delete", "ioc", f"batch({len(ids)} items)",
                  detail={"deleted": deleted}, ip_address=request.client.host)
    return {"deleted": deleted}


# ── Auto-Correlation Engine ────────────────────────────────────────


class AutoCorrelateRequest(BaseModel):
    """自动关联请求"""
    alert_ids: Optional[List[str]] = None  # 指定告警 ID
    since_hours: int = Field(default=24, ge=1, le=168)  # 或按时间范围（默认 24h）
    severity_threshold: str = Field(default="medium", description="只关联此严重度及以上的告警")


@router.post("/auto-correlate")
async def auto_correlate_alerts(
    req: AutoCorrelateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: Any = Depends(require_analyst()),
):
    """自动关联告警与威胁情报

    可指定告警 ID 列表，或按时间范围自动扫描未关联的告警。
    """
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    threshold = severity_order.get(req.severity_threshold, 2)

    # Build query for alerts to correlate
    if req.alert_ids:
        alerts = db.query(Alert).filter(Alert.id.in_(req.alert_ids)).all()
    else:
        since = datetime.now(_BJT) - __import__("datetime").timedelta(hours=req.since_hours)
        alerts = db.query(Alert).filter(
            Alert.created_at >= since,
            Alert.status == "active",
        ).all()

    # Filter by severity threshold
    alerts = [
        a for a in alerts
        if severity_order.get(a.severity or "info", 0) >= threshold
    ]

    service = ThreatIntelService(db)
    results = {"total": len(alerts), "correlated": 0, "failed": 0, "skipped": 0, "details": []}

    for alert in alerts:
        try:
            # Skip already correlated alerts
            existing_corr = db.query(AlertThreatIntel).filter(
                AlertThreatIntel.alert_id == alert.id
            ).first()
            if existing_corr:
                results["skipped"] += 1
                continue

            result = await service.correlate_alert_with_ti(alert.id)
            if result.get("success"):
                results["correlated"] += 1
                results["details"].append({
                    "alert_id": alert.id,
                    "alert_title": alert.title[:80],
                    "correlations": result.get("correlation_count", 0),
                    "score": result.get("total_score", 0),
                })
            else:
                results["skipped"] += 1
        except Exception as e:
            results["failed"] += 1
            results["details"].append({"alert_id": alert.id, "error": str(e)})

    add_audit_log(
        db, current_user.username, "auto_correlate", "threat_intel", "",
        detail=results,
        ip_address=request.client.host,
    )

    return results