"""SIEM 集成路由 — Wazuh 告警查询、代理状态、摘要统计"""

from fastapi import APIRouter, Depends, Query, Request, HTTPException
from sqlalchemy.orm import Session
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import Optional
import httpx
import logging

from core.database import get_db
from core.rbac import require_role
from core.config import settings
from models.models import User

logger = logging.getLogger(__name__)

router = APIRouter(tags=["SIEM"])

_level_map = {15: "critical", 14: "critical", 13: "critical", 12: "critical",
              10: "high", 9: "high", 8: "high", 7: "high",
              5: "medium", 4: "medium", 3: "medium",
              2: "low", 1: "low", 0: "low"}


def _level_label(rule_level: int) -> str:
    return _level_map.get(rule_level, "low" if rule_level <= 2 else "high" if rule_level <= 6 else "critical")


async def _wazuh_token() -> str:
    async with httpx.AsyncClient(verify=False) as client:
        r = await client.post(
            f"{settings.WAZUH_API_URL}/security/user/authenticate",
            auth=(settings.WAZUH_API_USER, settings.WAZUH_API_PASS),
            timeout=10,
        )
        if r.status_code != 200:
            logger.error(f"Wazuh auth failed: {r.status_code} {r.text}")
            raise HTTPException(502, f"Wazuh API auth failed: {r.status_code}")
        return r.json()["data"]["token"]


async def _wazuh_get(path: str, token: str, params: dict = None) -> dict:
    async with httpx.AsyncClient(verify=False) as client:
        r = await client.get(
            f"{settings.WAZUH_API_URL}{path}",
            headers={"Authorization": f"Bearer {token}"},
            params=params or {},
            timeout=15,
        )
        if r.status_code != 200:
            logger.error(f"Wazuh API {path}: {r.status_code} {r.text}")
            raise HTTPException(502, f"Wazuh API error: {r.status_code}")
        return r.json()


async def _indexer_post(path: str, json_body: dict, timeout: int = 10) -> httpx.Response:
    async with httpx.AsyncClient(verify=False) as client:
        return await client.post(
            f"{settings.WAZUH_INDEXER_URL}{path}",
            json=json_body,
            auth=(settings.WAZUH_INDEXER_USER, settings.WAZUH_INDEXER_PASS),
            timeout=timeout,
        )


@router.get("/summary")
async def get_siem_summary(request: Request, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    import asyncio

    token = await _wazuh_token()

    tasks = [
        _wazuh_get("/agents?status=active,disconnected,never_connected", token),
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    agents_data = results[0] if not isinstance(results[0], Exception) else {"data": {"affected_items": [], "total_affected_items": 0}}

    agents = agents_data.get("data", {}).get("affected_items", [])
    agent_total = agents_data.get("data", {}).get("total_affected_items", 0)
    agent_active = sum(1 for a in agents if a.get("status") == "active")

    now = datetime.now(_BJT)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    today_alerts = critical_count = high_count = medium_count = low_count = 0

    try:
        r = await _indexer_post("/wazuh-alerts-4.x-*/_count", {
            "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": today_start.isoformat()}}}]}}
        })
        if r.status_code == 200:
            today_alerts = r.json().get("count", 0)

        r2 = await _indexer_post("/wazuh-alerts-4.x-*/_search", {
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": today_start.isoformat()}}},
            "aggs": {"by_level": {"range": {"field": "rule.level", "ranges": [
                {"from": 13, "key": "critical"}, {"from": 7, "to": 12.99, "key": "high"},
                {"from": 3, "to": 6.99, "key": "medium"}, {"to": 2.99, "key": "low"},
            ]}}}
        })
        if r2.status_code == 200:
            for b in r2.json().get("aggregations", {}).get("by_level", {}).get("buckets", []):
                {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}.get(b["key"]) and \
                    locals().update({f"{b['key']}_count": b["doc_count"]})
    except Exception as e:
        logger.warning(f"Indexer query failed: {e}")

    trend_7d = []
    for i in range(6, -1, -1):
        day_start = (now - timedelta(days=i)).replace(hour=0, minute=0, second=0, microsecond=0)
        day_end = day_start + timedelta(days=1)
        day_data = {"date": day_start.strftime("%Y-%m-%d"), "critical": 0, "high": 0, "medium": 0, "low": 0}
        try:
            r = await _indexer_post("/wazuh-alerts-4.x-*/_search", {
                "size": 0,
                "query": {"range": {"@timestamp": {"gte": day_start.isoformat(), "lt": day_end.isoformat()}}},
                "aggs": {"by_level": {"range": {"field": "rule.level", "ranges": [
                    {"from": 13, "key": "critical"}, {"from": 7, "to": 12.99, "key": "high"},
                    {"from": 3, "to": 6.99, "key": "medium"}, {"to": 2.99, "key": "low"},
                ]}}}
            })
            if r.status_code == 200:
                for b in r.json().get("aggregations", {}).get("by_level", {}).get("buckets", []):
                    if b["key"] in day_data:
                        day_data[b["key"]] = b["doc_count"]
        except Exception:
            pass
        trend_7d.append(day_data)

    return {
        "success": True,
        "data": {
            "total_alerts_today": today_alerts,
            "critical_count": critical_count,
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
            "resolved_count": 0,
            "resolve_rate": 0,
            "agent_total": agent_total,
            "agent_active": agent_active,
            "agent_online_rate": round(agent_active / agent_total * 100, 1) if agent_total else 0,
            "trend_7d": trend_7d,
            "top5_alert_types": [],
            "top10_source_ips": [],
        }
    }


@router.get("/alerts")
async def get_siem_alerts(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("viewer")),
    offset: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    level: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    agent: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
):
    query_filters = []

    if level:
        level_ranges = {
            "critical": {"gte": 13}, "high": {"gte": 7, "lt": 13},
            "medium": {"gte": 3, "lt": 7}, "low": {"lt": 3},
        }
        if level in level_ranges:
            query_filters.append({"range": {"rule.level": level_ranges[level]}})

    if search:
        query_filters.append({"query_string": {
            "query": f"*{search}*", "fields": ["rule.description", "data.srcip", "agent.name"]
        }})

    if agent:
        query_filters.append({"query_string": {"query": f"*{agent}*", "fields": ["agent.name"]}})

    try:
        body = {
            "from": offset, "size": limit,
            "sort": [{"@timestamp": {"order": "desc"}}],
        }
        if query_filters:
            body["query"] = {"bool": {"filter": query_filters}}
        else:
            body["query"] = {"match_all": {}}

        r = await _indexer_post("/wazuh-alerts-4.x-*/_search", body, timeout=15)

        if r.status_code != 200:
            logger.error(f"Indexer alerts search: {r.status_code}")
            raise HTTPException(502, "Indexer search failed")

        data = r.json()
        hits = data.get("hits", {}).get("hits", [])
        total = data.get("hits", {}).get("total", {}).get("value", 0)

        items = []
        for hit in hits:
            src = hit.get("_source", {})
            rule = src.get("rule", {})
            agent = src.get("agent", {})
            rl = rule.get("level", 0)
            items.append({
                "id": hit.get("_id", ""),
                "timestamp": src.get("@timestamp", ""),
                "rule_id": rule.get("id", ""),
                "rule_level": rl,
                "rule_level_label": _level_label(rl),
                "rule_description": rule.get("description", ""),
                "agent_id": agent.get("id", ""),
                "agent_name": agent.get("name", ""),
                "agent_ip": src.get("data", {}).get("srcip", ""),
                "source_ip": src.get("data", {}).get("srcip", ""),
                "status": "new",
            })

        return {"total": total, "items": items}

    except httpx.TimeoutException:
        raise HTTPException(504, "Wazuh Indexer timeout")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Alerts query error: {e}")
        raise HTTPException(502, f"Query failed: {str(e)}")


@router.get("/agents")
async def get_siem_agents(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("viewer")),
    status: Optional[str] = Query(None),
):
    token = await _wazuh_token()
    params = {"status": "active,disconnected,never_connected"}
    if status:
        params["status"] = status

    data = await _wazuh_get("/agents", token, params)
    agents = data.get("data", {}).get("affected_items", [])
    items = []
    for a in agents:
        os_info = a.get("os", {})
        items.append({
            "id": a.get("id", ""),
            "name": a.get("name", ""),
            "ip": a.get("ip", ""),
            "os": f"{os_info.get('name', '?')} {os_info.get('version', '')}",
            "status": a.get("status", "unknown"),
            "version": a.get("version", ""),
            "last_keepalive": a.get("lastKeepAlive", ""),
        })

    return {"total": data.get("data", {}).get("total_affected_items", 0), "items": items}
