from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import Dict, Optional, Any
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))

from models.models import EventAggregation, AggregationRule, AggregationResult, Alert
from services.alert_engine import (
    process_alert_aggregation, _process_aggregation_rule,
    _create_aggregation, _apply_aggregation_strategy
)
from core.database import get_db
from core.rbac import require_role, require_analyst

router = APIRouter(tags=["events"])


@router.get("/aggregations")
async def list_event_aggregations(
    aggregation_type: Optional[str] = Query(None, description="聚合类型"),
    status: Optional[str] = Query(None, description="状态"),
    severity: Optional[str] = Query(None, description="严重程度"),
    start_time: Optional[str] = Query(None, description="开始时间"),
    end_time: Optional[str] = Query(None, description="结束时间"),
    limit: int = Query(50, le=100, description="返回结果数量限制"),
    offset: int = Query(0, ge=0, description="偏移量"),
    db: Session = Depends(get_db),
    user=Depends(require_role("viewer")),
):
    """获取事件聚合列表"""
    query = db.query(EventAggregation).filter(EventAggregation.is_public == True)
    
    if aggregation_type:
        query = query.filter(EventAggregation.aggregation_type == aggregation_type)
    if status:
        query = query.filter(EventAggregation.status == status)
    if severity:
        query = query.filter(EventAggregation.severity == severity)
    if start_time:
        query = query.filter(EventAggregation.start_time >= datetime.fromisoformat(start_time))
    if end_time:
        query = query.filter(EventAggregation.end_time <= datetime.fromisoformat(end_time))
    
    total = query.count()
    aggregations = query.order_by(EventAggregation.created_at.desc()).offset(offset).limit(limit).all()
    
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "results": [
            {
                "id": agg.id,
                "title": agg.title,
                "description": agg.description,
                "aggregation_type": agg.aggregation_type,
                "start_time": agg.start_time.isoformat(),
                "end_time": agg.end_time.isoformat(),
                "severity": agg.severity,
                "confidence_score": agg.confidence_score,
                "priority_score": agg.priority_score,
                "total_alerts": agg.total_alerts,
                "critical_count": agg.critical_count,
                "high_count": agg.high_count,
                "medium_count": agg.medium_count,
                "low_count": agg.low_count,
                "status": agg.status,
                "is_public": agg.is_public,
                "created_at": agg.created_at.isoformat(),
                "updated_at": agg.updated_at.isoformat(),
                "affected_assets": agg.affected_assets,
                "affected_rules": agg.affected_rules,
                "threat_actors": agg.threat_actors,
                "malware_families": agg.malware_families
            }
            for agg in aggregations
        ]
    }


@router.get("/aggregations/{aggregation_id}")
async def get_event_aggregation(aggregation_id: str, db: Session = Depends(get_db),
                                      user=Depends(require_role("viewer"))):
    """获取单个事件聚合详情"""
    aggregation = db.query(EventAggregation).filter(EventAggregation.id == aggregation_id).first()
    if not aggregation:
        raise HTTPException(status_code=404, detail="事件聚合不存在")
    
    # 获取关联的告警
    alerts = db.query(Alert).filter(Alert.aggregation_id == aggregation_id).all()
    
    # 获取聚合结果
    results = db.query(AggregationResult).filter(
        AggregationResult.aggregation_id == aggregation_id
    ).all()
    
    return {
        "id": aggregation.id,
        "title": aggregation.title,
        "description": aggregation.description,
        "aggregation_type": aggregation.aggregation_type,
        "start_time": aggregation.start_time.isoformat(),
        "end_time": aggregation.end_time.isoformat(),
        "severity": aggregation.severity,
        "confidence_score": aggregation.confidence_score,
        "priority_score": aggregation.priority_score,
        "total_alerts": aggregation.total_alerts,
        "critical_count": aggregation.critical_count,
        "high_count": aggregation.high_count,
        "medium_count": aggregation.medium_count,
        "low_count": aggregation.low_count,
        "status": aggregation.status,
        "is_public": aggregation.is_public,
        "created_at": aggregation.created_at.isoformat(),
        "updated_at": aggregation.updated_at.isoformat(),
        "affected_assets": aggregation.affected_assets,
        "affected_rules": aggregation.affected_rules,
        "threat_actors": aggregation.threat_actors,
        "malware_families": aggregation.malware_families,
        "related_incidents": aggregation.related_incidents,
        "alerts": [
            {
                "id": alert.id,
                "rule_id": alert.rule_id,
                "title": alert.title,
                "content": alert.content,
                "severity": alert.severity,
                "status": alert.status,
                "triggered_at": alert.triggered_at.isoformat(),
                "is_aggregated": alert.is_aggregated
            }
            for alert in alerts
        ],
        "aggregation_results": [
            {
                "id": result.id,
                "rule_id": result.rule_id,
                "result_data": result.result_data,
                "processed_alerts": result.processed_alerts,
                "merged_alerts": result.merged_alerts,
                "reduction_count": result.reduction_count,
                "false_positive_count": result.false_positive_count,
                "execution_time": result.execution_time,
                "status": result.status,
                "created_at": result.created_at.isoformat()
            }
            for result in results
        ]
    }


@router.post("/aggregation/rules")
async def create_aggregation_rule(
    rule_data: Dict[str, Any],
    db: Session = Depends(get_db),
    user=Depends(require_analyst()),
):
    """创建聚合规则"""
    required_fields = ["name", "aggregation_type"]
    for field in required_fields:
        if field not in rule_data:
            raise HTTPException(status_code=400, detail=f"缺少必需字段: {field}")
    
    # 检查名称是否重复
    existing = db.query(AggregationRule).filter(
        AggregationRule.name == rule_data["name"]
    ).first()
    
    if existing:
        raise HTTPException(status_code=400, detail="聚合规则名称已存在")
    
    # 只接受模型定义的字段
    allowed = {"name", "description", "aggregation_type", "conditions", "time_window", "max_alerts", "strategy", "merge_logic", "severity_logic", "priority_logic", "noise_reduction", "auto_process", "auto_assign", "auto_escalate", "is_active"}
    filtered = {k: v for k, v in rule_data.items() if k in allowed}
    if "window_minutes" in rule_data and "time_window" not in filtered:
        filtered["time_window"] = rule_data["window_minutes"] * 60
    rule = AggregationRule(**filtered)
    db.add(rule)
    db.commit()
    db.refresh(rule)
    
    return {
        "id": rule.id,
        "name": rule.name,
        "description": rule.description,
        "aggregation_type": rule.aggregation_type,
        "conditions": rule.conditions,
        "time_window": rule.time_window,
        "max_alerts": rule.max_alerts,
        "strategy": rule.strategy,
        "is_active": rule.is_active,
        "created_at": rule.created_at.isoformat()
    }


@router.get("/aggregation/rules")
async def list_aggregation_rules(
    limit: int = Query(50, le=100, description="返回结果数量限制"),
    offset: int = Query(0, ge=0, description="偏移量"),
    db: Session = Depends(get_db),
    user=Depends(require_role("viewer")),
):
    """获取聚合规则列表"""
    rules = db.query(AggregationRule).filter(AggregationRule.is_active == True).all()
    
    return {
        "total": len(rules),
        "results": [
            {
                "id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "aggregation_type": rule.aggregation_type,
                "conditions": rule.conditions,
                "time_window": rule.time_window,
                "max_alerts": rule.max_alerts,
                "strategy": rule.strategy,
                "is_active": rule.is_active,
                "created_by": rule.created_by,
                "created_at": rule.created_at.isoformat(),
                "updated_at": rule.updated_at.isoformat()
            }
            for rule in rules
        ]
    }


@router.post("/aggregate")
async def trigger_aggregation(
    rule_id: Optional[str] = None,
    aggregation_type: Optional[str] = None,
    db: Session = Depends(get_db),
    user=Depends(require_analyst()),
):
    """手动触发聚合操作"""
    try:
        if rule_id:
            # 按指定规则聚合
            rule = db.query(AggregationRule).filter(
                AggregationRule.id == rule_id,
                AggregationRule.is_active == True
            ).first()
            
            if not rule:
                raise HTTPException(status_code=404, detail="聚合规则不存在")
            
            from services.alert_engine import _process_aggregation_rule
            from datetime import datetime, timezone
            _process_aggregation_rule(db, rule, datetime.now(_BJT))
            
            return {
                "success": True,
                "message": f"按规则 {rule.name} 执行聚合成功",
                "rule_id": rule_id
            }
        
        elif aggregation_type:
            # 按类型聚合所有规则
            rules = db.query(AggregationRule).filter(
                AggregationRule.is_active == True,
                AggregationRule.aggregation_type == aggregation_type
            ).all()
            
            from services.alert_engine import _process_aggregation_rule
            from datetime import datetime, timezone
            from sqlalchemy.orm import Session
            
            for rule in rules:
                try:
                    _process_aggregation_rule(db, rule, datetime.now(_BJT))
                except Exception as e:
                    continue  # 继续处理其他规则
            
            return {
                "success": True,
                "message": f"按类型 {aggregation_type} 执行聚合成功",
                "processed_rules": len(rules)
            }
        
        else:
            # 执行所有聚合规则
            from services.alert_engine import process_alert_aggregation
            process_alert_aggregation(db)
            
            return {
                "success": True,
                "message": "执行所有聚合规则成功"
            }
            
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/aggregations")
async def create_event_aggregation(
    aggregation_data: Dict[str, Any],
    db: Session = Depends(get_db),
    user=Depends(require_analyst()),
):
    """手动创建事件聚合"""
    required_fields = ["title", "aggregation_type", "start_time", "end_time"]
    for field in required_fields:
        if field not in aggregation_data:
            raise HTTPException(status_code=400, detail=f"缺少必需字段: {field}")
    
    # 验证时间格式
    try:
        start_time = datetime.fromisoformat(aggregation_data["start_time"])
        end_time = datetime.fromisoformat(aggregation_data["end_time"])
    except ValueError:
        raise HTTPException(status_code=400, detail="时间格式无效")
    
    if start_time >= end_time:
        raise HTTPException(status_code=400, detail="开始时间必须早于结束时间")
    
    # 创建聚合事件
    aggregation = EventAggregation(**aggregation_data)
    db.add(aggregation)
    db.commit()
    db.refresh(aggregation)
    
    return {
        "id": aggregation.id,
        "title": aggregation.title,
        "description": aggregation.description,
        "aggregation_type": aggregation.aggregation_type,
        "start_time": aggregation.start_time.isoformat(),
        "end_time": aggregation.end_time.isoformat(),
        "severity": aggregation.severity,
        "confidence_score": aggregation.confidence_score,
        "priority_score": aggregation.priority_score,
        "total_alerts": aggregation.total_alerts,
        "critical_count": aggregation.critical_count,
        "high_count": aggregation.high_count,
        "medium_count": aggregation.medium_count,
        "low_count": aggregation.low_count,
        "status": aggregation.status,
        "created_at": aggregation.created_at.isoformat()
    }


@router.put("/aggregations/{aggregation_id}")
async def update_event_aggregation(
    aggregation_id: str,
    update_data: Dict[str, Any],
    db: Session = Depends(get_db),
    user=Depends(require_analyst()),
):
    """更新事件聚合"""
    aggregation = db.query(EventAggregation).filter(EventAggregation.id == aggregation_id).first()
    if not aggregation:
        raise HTTPException(status_code=404, detail="事件聚合不存在")
    
    # 更新字段
    updatable_fields = ["title", "description", "status", "is_public", "priority_score", "acknowledged_at", "resolved_at"]
    for field in updatable_fields:
        if field in update_data:
            setattr(aggregation, field, update_data[field])
    
    db.commit()
    db.refresh(aggregation)
    
    return {
        "id": aggregation.id,
        "title": aggregation.title,
        "description": aggregation.description,
        "status": aggregation.status,
        "is_public": aggregation.is_public,
        "priority_score": aggregation.priority_score,
        "updated_at": aggregation.updated_at.isoformat()
    }


@router.post("/aggregations/{aggregation_id}/acknowledge")
async def acknowledge_aggregation(
    aggregation_id: str,
    db: Session = Depends(get_db),
    user=Depends(require_analyst()),
):
    """确认事件聚合"""
    aggregation = db.query(EventAggregation).filter(EventAggregation.id == aggregation_id).first()
    if not aggregation:
        raise HTTPException(status_code=404, detail="事件聚合不存在")
    
    if aggregation.status != "active":
        raise HTTPException(status_code=400, detail="只能确认活跃状态的事件聚合")
    
    aggregation.status = "acknowledged"
    aggregation.acknowledged_at = datetime.now(_BJT)
    db.commit()
    
    return {
        "success": True,
        "message": "事件聚合已确认",
        "aggregation_id": aggregation_id,
        "status": aggregation.status
    }


@router.post("/aggregations/{aggregation_id}/resolve")
async def resolve_aggregation(
    aggregation_id: str,
    db: Session = Depends(get_db),
    user=Depends(require_analyst()),
):
    """解决事件聚合"""
    aggregation = db.query(EventAggregation).filter(EventAggregation.id == aggregation_id).first()
    if not aggregation:
        raise HTTPException(status_code=404, detail="事件聚合不存在")
    
    if aggregation.status not in ["active", "acknowledged"]:
        raise HTTPException(status_code=400, detail="只能解决活跃或已确认的事件聚合")
    
    aggregation.status = "resolved"
    aggregation.resolved_at = datetime.now(_BJT)
    db.commit()
    
    return {
        "success": True,
        "message": "事件聚合已解决",
        "aggregation_id": aggregation_id,
        "status": aggregation.status
    }


@router.get("/statistics")
async def get_event_statistics(db: Session = Depends(get_db),
                             user=Depends(require_role("viewer"))):
    """获取事件统计信息"""
    from sqlalchemy import func
    
    # 聚合事件统计
    total_aggregations = db.query(EventAggregation).count()
    active_aggregations = db.query(EventAggregation).filter(EventAggregation.status == "active").count()
    acknowledged_aggregations = db.query(EventAggregation).filter(EventAggregation.status == "acknowledged").count()
    resolved_aggregations = db.query(EventAggregation).filter(EventAggregation.status == "resolved").count()
    
    # 按类型统计
    type_stats = db.query(
        EventAggregation.aggregation_type,
        func.count(EventAggregation.id)
    ).group_by(EventAggregation.aggregation_type).all()
    
    # 按严重程度统计
    severity_stats = db.query(
        EventAggregation.severity,
        func.count(EventAggregation.id)
    ).group_by(EventAggregation.severity).all()
    
    # 聚合规则统计
    total_rules = db.query(AggregationRule).count()
    active_rules = db.query(AggregationRule).filter(AggregationRule.is_active == True).count()
    
    # 聚合结果统计
    total_results = db.query(AggregationResult).count()
    successful_results = db.query(AggregationResult).filter(AggregationResult.status == "success").count()
    failed_results = db.query(AggregationResult).filter(AggregationResult.status == "failed").count()
    
    # 计算总体效果
    total_reduction = db.query(func.sum(AggregationResult.reduction_count)).scalar() or 0
    total_false_positive = db.query(func.sum(AggregationResult.false_positive_count)).scalar() or 0
    
    return {
        "aggregations": {
            "total": total_aggregations,
            "active": active_aggregations,
            "acknowledged": acknowledged_aggregations,
            "resolved": resolved_aggregations
        },
        "by_type": {item[0]: item[1] for item in type_stats},
        "by_severity": {item[0]: item[1] for item in severity_stats},
        "rules": {
            "total": total_rules,
            "active": active_rules
        },
        "results": {
            "total": total_results,
            "successful": successful_results,
            "failed": failed_results,
            "total_reduction": total_reduction,
            "total_false_positive": total_false_positive
        }
    }


@router.get("/trends")
async def get_event_trends(
    days: int = Query(30, le=365, ge=1, description="统计天数"),
    db: Session = Depends(get_db),
    user=Depends(require_role("viewer")),
):
    """获取事件趋势数据"""
    end_time = datetime.now(_BJT)
    start_time = end_time - timedelta(days=days)
    
    # 按天统计聚合事件
    from sqlalchemy import func, extract
    daily_stats = db.query(
        extract('day', EventAggregation.created_at).label('day'),
        extract('month', EventAggregation.created_at).label('month'),
        extract('year', EventAggregation.created_at).label('year'),
        EventAggregation.severity,
        func.count(EventAggregation.id)
    ).filter(
        EventAggregation.created_at >= start_time,
        EventAggregation.created_at <= end_time
    ).group_by(
        extract('year', EventAggregation.created_at),
        extract('month', EventAggregation.created_at),
        extract('day', EventAggregation.created_at),
        EventAggregation.severity
    ).all()
    
    # 格式化数据
    trend_data = {}
    for stat in daily_stats:
        date_key = f"{stat.year}-{stat.month:02d}-{stat.day:02d}"
        if date_key not in trend_data:
            trend_data[date_key] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        trend_data[date_key][stat.severity] += stat.count
    
    # 填充空日期
    current_date = start_time.date()
    while current_date <= end_time.date():
        date_key = current_date.strftime("%Y-%m-%d")
        if date_key not in trend_data:
            trend_data[date_key] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        current_date += timedelta(days=1)
    
    # 按日期排序
    sorted_trends = {k: trend_data[k] for k in sorted(trend_data.keys())}
    
    return {
        "period": f"{days} days",
        "start_date": start_time.strftime("%Y-%m-%d"),
        "end_date": end_time.strftime("%Y-%m-%d"),
        "data": sorted_trends
    }