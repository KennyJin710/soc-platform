import asyncio
import json
import requests
import aiohttp
import asyncio
import hashlib
from datetime import datetime, timezone, timedelta
_BJT = timezone(timedelta(hours=8))
from typing import List, Dict, Optional, Any
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func
import redis
from models.models import ThreatSource, ThreatFeed, IOC, ThreatIntel, AlertThreatIntel, Alert, THREAT_INTEL_TYPES, THREAT_INTEL_SEVERITY, THREAT_INTEL_STATUS
from core.database import get_redis_client


class ThreatIntelService:
    """威胁情报服务"""
    
    def __init__(self, db: Session):
        self.db = db
        self.redis_client = get_redis_client()
        
    async def query_iocs(self, ioc_values: List[str], ioc_types: Optional[List[str]] = None) -> Dict[str, Any]:
        """查询IOC信息"""
        results = {}
        
        # 优先从Redis缓存查询
        cache_keys = []
        for ioc_value in ioc_values:
            # 为每个IOC生成hash作为缓存key
            ioc_hash = hashlib.md5(ioc_value.encode()).hexdigest()
            cache_keys.append(f"ioc:{ioc_hash}")
        
        # 批量查询Redis
        cached_results = self.redis_client.mget(cache_keys)
        
        # 构建查询条件
        uncached_iocs = []
        uncached_indices = []
        for i, (ioc_value, cached_result) in enumerate(zip(ioc_values, cached_results)):
            if cached_result:
                results[ioc_value] = json.loads(cached_result)
            else:
                uncached_iocs.append(ioc_value)
                uncached_indices.append(i)
        
        # 查询数据库
        if uncached_iocs:
            db_results = await self._query_iocs_from_db(uncached_iocs, ioc_types)
            
            # 将结果存入Redis缓存，设置24小时过期
            for i, (ioc_value, ioc_data) in enumerate(zip(uncached_iocs, db_results)):
                if ioc_data:
                    ioc_hash = hashlib.md5(ioc_value.encode()).hexdigest()
                    self.redis_client.setex(f"ioc:{ioc_hash}", 86400, json.dumps(ioc_data))
                results[ioc_value] = ioc_data
        
        return results
    
    async def _query_iocs_from_db(self, ioc_values: List[str], ioc_types: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """从数据库查询IOC信息"""
        query = self.db.query(IOC)
        
        # 如果指定了IOC类型，只查询这些类型
        if ioc_types:
            query = query.filter(IOC.ioc_type.in_(ioc_types))
        
        # 构建查询条件
        conditions = []
        for ioc_value in ioc_values:
            conditions.append(IOC.value == ioc_value)
        
        if conditions:
            query = query.filter(or_(*conditions))
        
        # 查询活跃状态的IOC
        active_iocs = query.filter(IOC.status == "active").all()
        
        # 转换为字典格式
        results = []
        for ioc in active_iocs:
            results.append({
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
            })
        
        return results
    
    async def sync_threat_feed(self, feed_id: str) -> Dict[str, Any]:
        """同步威胁情报源"""
        feed = self.db.query(ThreatFeed).filter(ThreatFeed.id == feed_id).first()
        if not feed:
            raise ValueError(f"威胁情报源 {feed_id} 不存在")
        
        source = feed.source
        if not source.is_active:
            raise ValueError(f"威胁情报源 {source.name} 已禁用")
        
        try:
            # 根据源类型执行同步
            if source.source_type == "api":
                iocs = await self._sync_api_source(source, feed)
            elif source.source_type == "file":
                iocs = await self._sync_file_source(source, feed)
            else:
                raise ValueError(f"不支持的源类型: {source.source_type}")
            
            # 更新同步状态
            feed.last_update_at = datetime.now(_BJT)
            feed.next_update_at = self._calculate_next_update(feed.update_schedule)
            feed.total_iocs = len(iocs)
            self.db.commit()
            
            return {
                "success": True,
                "iocs_added": len(iocs),
                "feed_id": feed_id,
                "sync_time": feed.last_update_at.isoformat()
            }
            
        except Exception as e:
            # 记录同步失败
            feed.is_active = False
            self.db.commit()
            raise e
    
    async def _sync_api_source(self, source: ThreatSource, feed: ThreatFeed) -> List[str]:
        """同步API类型的威胁情报源"""
        config = source.config or {}
        headers = {"User-Agent": "SOC-Platform/1.0"}
        
        if source.api_key:
            headers["Authorization"] = f"Bearer {source.api_key}"
        
        # 根据配置调用API
        if config.get("endpoint"):
            # 直接API端点
            response = requests.get(
                config["endpoint"],
                headers=headers,
                timeout=30
            )
            response.raise_for_status()
            
            data = response.json()
            iocs = self._parse_api_response(data, config)
        elif config.get("taxii_endpoint"):
            # TAXII协议
            iocs = await self._sync_taxii_source(source, feed)
        else:
            raise ValueError("API源缺少必要配置")
        
        # 保存到数据库
        return await self._save_iocs_to_db(iocs, source.id, feed.id)
    
    async def _sync_file_source(self, source: ThreatSource, feed: ThreatFeed) -> List[str]:
        """同步文件类型的威胁情报源"""
        config = source.config or {}
        file_path = config.get("file_path")
        
        if not file_path:
            raise ValueError("文件源缺少文件路径配置")
        
        # 读取文件内容
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # 解析文件内容
        if config.get("format") == "csv":
            iocs = self._parse_csv_content(content)
        elif config.get("format") == "json":
            iocs = self._parse_json_content(content)
        else:
            raise ValueError(f"不支持的文件格式: {config.get('format')}")
        
        # 保存到数据库
        return await self._save_iocs_to_db(iocs, source.id, feed.id)
    
    async def _sync_taxii_source(self, source: ThreatSource, feed: ThreatFeed) -> List[str]:
        """同步TAXII协议的威胁情报源"""
        config = source.config or {}
        
        # 构建TAXII请求
        taxii_url = f"{config['taxii_endpoint']}/collections/{config['collection_id']}/manifest/"
        
        async with aiohttp.ClientSession() as session:
            async with session.get(taxii_url) as response:
                response.raise_for_status()
                manifest = await response.json()
        
        # 获取包内容
        iocs = []
        for bundle in manifest.get("bundles", []):
            iocs.extend(self._parse_stix_bundle(bundle))
        
        return await self._save_iocs_to_db(iocs, source.id, feed.id)
    
    def _parse_api_response(self, data: Dict, config: Dict) -> List[Dict]:
        """解析API响应数据"""
        iocs = []
        
        # 根据配置解析数据
        items = data.get(config.get("items_key", "items"), [])
        
        for item in items:
            ioc_data = {
                "value": item.get(config.get("value_key", "value")),
                "ioc_type": item.get(config.get("type_key", "ioc_type")),
                "threat_type": item.get(config.get("threat_type_key", "threat_type")),
                "threat_actor": item.get(config.get("threat_actor_key", "threat_actor")),
                "malware_family": item.get(config.get("malware_family_key", "malware_family")),
                "description": item.get(config.get("description_key", "description")),
                "confidence_score": float(item.get(config.get("confidence_key", "confidence_score"), 0)),
                "severity": item.get(config.get("severity_key", "severity"), "medium"),
                "tags": item.get(config.get("tags_key", "tags"), []),
                "categories": item.get(config.get("categories_key", "categories"), []),
                "first_seen": item.get(config.get("first_seen_key", "first_seen")),
                "last_seen": item.get(config.get("last_seen_key", "last_seen")),
                "expiration_date": item.get(config.get("expiration_key", "expiration_date")),
                "raw_data": item
            }
            
            # 验证必需字段
            if ioc_data.get("value") and ioc_data.get("ioc_type"):
                iocs.append(ioc_data)
        
        return iocs
    
    def _parse_csv_content(self, content: str) -> List[Dict]:
        """解析CSV格式内容"""
        import csv
        import io
        
        iocs = []
        csv_reader = csv.DictReader(io.StringIO(content))
        
        for row in csv_reader:
            ioc_data = {
                "value": row.get("value") or row.get("ioc"),
                "ioc_type": row.get("type") or row.get("ioc_type"),
                "threat_type": row.get("threat_type"),
                "threat_actor": row.get("threat_actor"),
                "malware_family": row.get("malware_family"),
                "description": row.get("description"),
                "severity": row.get("severity", "medium"),
                "tags": row.get("tags", "").split(",") if row.get("tags") else [],
                "first_seen": row.get("first_seen"),
                "last_seen": row.get("last_seen"),
                "expiration_date": row.get("expiration_date"),
                "raw_data": row
            }
            
            # 验证必需字段
            if ioc_data.get("value") and ioc_data.get("ioc_type"):
                iocs.append(ioc_data)
        
        return iocs
    
    def _parse_json_content(self, content: str) -> List[Dict]:
        """解析JSON格式内容"""
        data = json.loads(content)
        iocs = []
        
        # 支持多种JSON格式
        if isinstance(data, dict) and "iocs" in data:
            items = data["iocs"]
        elif isinstance(data, list):
            items = data
        else:
            items = [data]
        
        for item in items:
            ioc_data = {
                "value": item.get("value") or item.get("ioc"),
                "ioc_type": item.get("type") or item.get("ioc_type"),
                "threat_type": item.get("threat_type"),
                "threat_actor": item.get("threat_actor"),
                "malware_family": item.get("malware_family"),
                "description": item.get("description"),
                "confidence_score": float(item.get("confidence_score", 0)),
                "severity": item.get("severity", "medium"),
                "tags": item.get("tags", []),
                "categories": item.get("categories", []),
                "first_seen": item.get("first_seen"),
                "last_seen": item.get("last_seen"),
                "expiration_date": item.get("expiration_date"),
                "raw_data": item
            }
            
            # 验证必需字段
            if ioc_data.get("value") and ioc_data.get("ioc_type"):
                iocs.append(ioc_data)
        
        return iocs
    
    def _parse_stix_bundle(self, bundle: Dict) -> List[Dict]:
        """解析STIX格式的bundle"""
        iocs = []
        
        # STIX包含多个对象
        objects = bundle.get("objects", [])
        
        for obj in objects:
            obj_type = obj.get("type")
            
            if obj_type == "indicator":
                # 处理指标对象
                pattern = obj.get("pattern")
                if pattern:
                    # 解析STIX pattern
                    ioc_data = self._parse_stix_pattern(pattern, obj)
                    if ioc_data:
                        iocs.append(ioc_data)
            elif obj_type == "malware":
                # 处理恶意软件对象
                name = obj.get("name")
                family = obj.get("family")
                aliases = obj.get("aliases", [])
                
                # 为每个别名创建IOC
                for alias in aliases:
                    iocs.append({
                        "value": alias,
                        "ioc_type": "file_hash_md5" if len(alias) == 32 else "file_hash_sha1" if len(alias) == 40 else "file_hash_sha256",
                        "threat_type": "malware",
                        "malware_family": family or name,
                        "description": f"Malware alias: {alias}",
                        "severity": "high",
                        "raw_data": obj
                    })
        
        return iocs
    
    def _parse_stix_pattern(self, pattern: str, stix_obj: Dict) -> Optional[Dict]:
        """解析STIX pattern"""
        # 简化的STIX pattern解析
        if "file:hashes.MD5" in pattern:
            hash_value = pattern.split("'")[1]
            return {
                "value": hash_value,
                "ioc_type": "file_hash_md5",
                "threat_type": "malware",
                "malware_family": stix_obj.get("labels", ["malware"])[0],
                "description": f"Malware MD5 hash: {hash_value}",
                "severity": "high",
                "raw_data": stix_obj
            }
        elif "file:hashes.'SHA-1'" in pattern:
            hash_value = pattern.split("'")[1]
            return {
                "value": hash_value,
                "ioc_type": "file_hash_sha1",
                "threat_type": "malware",
                "malware_family": stix_obj.get("labels", ["malware"])[0],
                "description": f"Malware SHA-1 hash: {hash_value}",
                "severity": "high",
                "raw_data": stix_obj
            }
        elif "file:hashes.'SHA-256'" in pattern:
            hash_value = pattern.split("'")[1]
            return {
                "value": hash_value,
                "ioc_type": "file_hash_sha256",
                "threat_type": "malware",
                "malware_family": stix_obj.get("labels", ["malware"])[0],
                "description": f"Malware SHA-256 hash: {hash_value}",
                "severity": "high",
                "raw_data": stix_obj
            }
        elif "domain-name:value" in pattern:
            domain = pattern.split("'")[1]
            return {
                "value": domain,
                "ioc_type": "domain",
                "threat_type": "malware",
                "malware_family": stix_obj.get("labels", ["malware"])[0],
                "description": f"Malicious domain: {domain}",
                "severity": "medium",
                "raw_data": stix_obj
            }
        
        return None
    
    async def _save_iocs_to_db(self, iocs: List[Dict], source_id: str, feed_id: str) -> List[str]:
        """保存IOC到数据库"""
        saved_values = []
        
        for ioc_data in iocs:
            # 检查是否已存在
            existing = self.db.query(IOC).filter(
                and_(IOC.value == ioc_data["value"], IOC.ioc_type == ioc_data["ioc_type"])
            ).first()
            
            if existing:
                # 更新现有记录
                for key, value in ioc_data.items():
                    if hasattr(existing, key) and key != "id" and key != "value" and key != "ioc_type":
                        setattr(existing, key, value)
                saved_values.append(existing.value)
            else:
                # 创建新记录
                ioc = IOC(
                    value=ioc_data["value"],
                    ioc_type=ioc_data["ioc_type"],
                    source_id=source_id,
                    feed_id=feed_id,
                    **{k: v for k, v in ioc_data.items() if k not in ["value", "ioc_type", "source_id", "feed_id"]}
                )
                self.db.add(ioc)
                saved_values.append(ioc.value)
        
        self.db.commit()
        return saved_values
    
    def _calculate_next_update(self, cron_expression: str) -> Optional[datetime]:
        """计算下次更新时间"""
        # 简化的cron表达式解析
        if not cron_expression:
            return datetime.now(_BJT) + timedelta(hours=24)
        
        # 这里应该使用更完整的cron解析库，暂时简化处理
        if cron_expression == "0 */6 * * *":  # 每6小时
            return datetime.now(_BJT) + timedelta(hours=6)
        elif cron_expression == "0 */12 * * *":  # 每12小时
            return datetime.now(_BJT) + timedelta(hours=12)
        elif cron_expression == "0 0 * * *":  # 每天
            return datetime.now(_BJT) + timedelta(days=1)
        
        return datetime.now(_BJT) + timedelta(hours=24)
    
    async def correlate_alert_with_ti(self, alert_id: str) -> Dict[str, Any]:
        """告警与威胁情报关联"""
        # 获取告警信息
        alert = self.db.query(Alert).filter(Alert.id == alert_id).first()
        if not alert:
            raise ValueError(f"告警 {alert_id} 不存在")
        
        # 从告警中提取IOC
        extracted_iocs = self._extract_iocs_from_alert(alert)
        if not extracted_iocs:
            return {"success": False, "message": "告警中未发现IOC"}
        
        # 查询威胁情报
        ti_results = await self.query_iocs(
            [ioc["value"] for ioc in extracted_iocs],
            [ioc["type"] for ioc in extracted_iocs]
        )
        
        # 计算关联分数
        correlations = []
        total_score = 0
        
        for ioc_data in extracted_iocs:
            ioc_value = ioc_data["value"]
            ti_info = ti_results.get(ioc_value)
            
            if ti_info:
                # 计算关联分数
                score = self._calculate_correlation_score(alert, ti_info, ioc_data)
                total_score += score
                
                # 创建关联记录
                correlation = AlertThreatIntel(
                    alert_id=alert_id,
                    ioc_id=ti_info["id"],
                    match_type=ioc_data.get("match_type", "exact"),
                    match_confidence=ti_info.get("confidence_score", 0),
                    correlation_score=score
                )
                self.db.add(correlation)
                correlations.append({
                    "ioc_value": ioc_value,
                    "threat_type": ti_info.get("threat_type"),
                    "threat_actor": ti_info.get("threat_actor"),
                    "malware_family": ti_info.get("malware_family"),
                    "confidence": ti_info.get("confidence_score", 0),
                    "correlation_score": score
                })
        
        # 更新告警状态
        if correlations:
            alert.status = "associated_with_ti"
            self.db.commit()
            
            return {
                "success": True,
                "alert_id": alert_id,
                "correlations": correlations,
                "total_score": total_score,
                "correlation_count": len(correlations)
            }
        else:
            return {
                "success": False,
                "alert_id": alert_id,
                "message": "未找到关联的威胁情报"
            }
    
    def _extract_iocs_from_alert(self, alert) -> List[Dict[str, Any]]:
        """从告警中提取IOC"""
        extracted_iocs = []
        
        # 从告警标题和内容中提取IOC
        alert_text = f"{alert.title} {alert.content}".lower()
        
        # 提取IP地址
        import re
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, alert_text)
        for ip in ips:
            extracted_iocs.append({
                "value": ip,
                "type": "ipv4",
                "match_type": "regex"
            })
        
        # 提取域名
        domain_pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
        domains = re.findall(domain_pattern, alert_text)
        for domain in domains:
            extracted_iocs.append({
                "value": domain,
                "type": "domain",
                "match_type": "regex"
            })
        
        # 提取Hash值
        hash_pattern = r'\b[a-fA-F0-9]{32}(?![a-fA-F0-9])|\b[a-fA-F0-9]{40}(?![a-fA-F0-9])|\b[a-fA-F0-9]{64}(?![a-fA-F0-9])\b'
        hashes = re.findall(hash_pattern, alert_text)
        for hash_val in hashes:
            if len(hash_val) == 32:
                extracted_iocs.append({
                    "value": hash_val,
                    "type": "file_hash_md5",
                    "match_type": "regex"
                })
            elif len(hash_val) == 40:
                extracted_iocs.append({
                    "value": hash_val,
                    "type": "file_hash_sha1",
                    "match_type": "regex"
                })
            elif len(hash_val) == 64:
                extracted_iocs.append({
                    "value": hash_val,
                    "type": "file_hash_sha256",
                    "match_type": "regex"
                })
        
        return extracted_iocs
    
    def _calculate_correlation_score(self, alert, ti_info: Dict, ioc_data: Dict) -> int:
        """计算关联分数"""
        score = 0
        
        # 基础分数
        score += 10
        
        # 严重程度加分
        severity_scores = {"critical": 50, "high": 30, "medium": 20, "low": 10, "info": 5}
        score += severity_scores.get(ti_info.get("severity"), 10)
        
        # 置信度加分
        score += int(ti_info.get("confidence_score", 0) * 0.5)
        
        # 匹配类型加分
        match_type_scores = {"exact": 20, "fuzzy": 15, "partial": 10, "regex": 5}
        score += match_type_scores.get(ioc_data.get("match_type"), 5)
        
        # 威胁行为者加分
        if ti_info.get("threat_actor"):
            score += 15
        
        # 恶意软件家族加分
        if ti_info.get("malware_family"):
            score += 10
        
        return min(score, 100)  # 最大分数100