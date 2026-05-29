"""攻击链识别与地理分布服务"""
import uuid
from datetime import datetime, timezone, timedelta

_BJT = timezone(timedelta(hours=8))
from collections import defaultdict
from sqlalchemy.orm import Session

from models.models import Alert, Vulnerability, Asset, AttackChain

# 中国省份/城市 IP 段映射（简化版，覆盖主要运营商网段）
IP_GEO_MAP = [
    # 北京
    {"start": "1.0.1.0", "end": "1.0.3.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    {"start": "1.0.8.0", "end": "1.0.15.255", "province": "广东", "city": "广州", "lat": 23.1291, "lng": 113.2644},
    {"start": "1.0.32.0", "end": "1.0.63.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    {"start": "1.1.0.0", "end": "1.1.255.255", "province": "福建", "city": "福州", "lat": 26.0745, "lng": 119.2965},
    {"start": "1.2.0.0", "end": "1.2.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    {"start": "1.3.0.0", "end": "1.3.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    {"start": "1.4.0.0", "end": "1.7.255.255", "province": "广东", "city": "深圳", "lat": 22.5431, "lng": 114.0579},
    {"start": "1.8.0.0", "end": "1.15.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    {"start": "1.24.0.0", "end": "1.31.255.255", "province": "广东", "city": "广州", "lat": 23.1291, "lng": 113.2644},
    {"start": "1.48.0.0", "end": "1.63.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    {"start": "1.80.0.0", "end": "1.95.255.255", "province": "浙江", "city": "杭州", "lat": 30.2741, "lng": 120.1551},
    {"start": "1.116.0.0", "end": "1.119.255.255", "province": "四川", "city": "成都", "lat": 30.5728, "lng": 104.0668},
    {"start": "1.180.0.0", "end": "1.189.255.255", "province": "江苏", "city": "南京", "lat": 32.0603, "lng": 118.7969},
    {"start": "1.192.0.0", "end": "1.199.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    {"start": "1.202.0.0", "end": "1.207.255.255", "province": "湖北", "city": "武汉", "lat": 30.5928, "lng": 114.3055},
    {"start": "1.208.0.0", "end": "1.223.255.255", "province": "广东", "city": "深圳", "lat": 22.5431, "lng": 114.0579},
    # 10.x 内网段
    {"start": "10.0.0.0", "end": "10.255.255.255", "province": "内网", "city": "内网", "lat": 35.8617, "lng": 104.1954},
    # 14.x
    {"start": "14.0.0.0", "end": "14.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 27.x
    {"start": "27.0.0.0", "end": "27.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 36.x
    {"start": "36.0.0.0", "end": "36.255.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    # 39.x
    {"start": "39.0.0.0", "end": "39.255.255.255", "province": "江苏", "city": "南京", "lat": 32.0603, "lng": 118.7969},
    # 42.x
    {"start": "42.0.0.0", "end": "42.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 49.x
    {"start": "49.0.0.0", "end": "49.255.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    # 58.x
    {"start": "58.0.0.0", "end": "58.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 59.x
    {"start": "59.0.0.0", "end": "59.255.255.255", "province": "广东", "city": "广州", "lat": 23.1291, "lng": 113.2644},
    # 60.x
    {"start": "60.0.0.0", "end": "60.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 61.x
    {"start": "61.0.0.0", "end": "61.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 106.x
    {"start": "106.0.0.0", "end": "106.255.255.255", "province": "四川", "city": "成都", "lat": 30.5728, "lng": 104.0668},
    # 110.x
    {"start": "110.0.0.0", "end": "110.255.255.255", "province": "浙江", "city": "杭州", "lat": 30.2741, "lng": 120.1551},
    # 111.x
    {"start": "111.0.0.0", "end": "111.255.255.255", "province": "辽宁", "city": "大连", "lat": 38.9140, "lng": 121.6147},
    # 112.x
    {"start": "112.0.0.0", "end": "112.255.255.255", "province": "山东", "city": "济南", "lat": 36.6512, "lng": 117.1201},
    # 113.x
    {"start": "113.0.0.0", "end": "113.255.255.255", "province": "广东", "city": "广州", "lat": 23.1291, "lng": 113.2644},
    # 114.x
    {"start": "114.0.0.0", "end": "114.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 115.x
    {"start": "115.0.0.0", "end": "115.255.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    # 116.x
    {"start": "116.0.0.0", "end": "116.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 117.x
    {"start": "117.0.0.0", "end": "117.255.255.255", "province": "浙江", "city": "杭州", "lat": 30.2741, "lng": 120.1551},
    # 118.x
    {"start": "118.0.0.0", "end": "118.255.255.255", "province": "福建", "city": "福州", "lat": 26.0745, "lng": 119.2965},
    # 119.x
    {"start": "119.0.0.0", "end": "119.255.255.255", "province": "广东", "city": "深圳", "lat": 22.5431, "lng": 114.0579},
    # 120.x
    {"start": "120.0.0.0", "end": "120.255.255.255", "province": "浙江", "city": "杭州", "lat": 30.2741, "lng": 120.1551},
    # 121.x
    {"start": "121.0.0.0", "end": "121.255.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    # 122.x
    {"start": "122.0.0.0", "end": "122.255.255.255", "province": "辽宁", "city": "大连", "lat": 38.9140, "lng": 121.6147},
    # 123.x
    {"start": "123.0.0.0", "end": "123.255.255.255", "province": "山东", "city": "济南", "lat": 36.6512, "lng": 117.1201},
    # 124.x
    {"start": "124.0.0.0", "end": "124.255.255.255", "province": "辽宁", "city": "沈阳", "lat": 41.8057, "lng": 123.4315},
    # 125.x
    {"start": "125.0.0.0", "end": "125.255.255.255", "province": "广东", "city": "广州", "lat": 23.1291, "lng": 113.2644},
    # 171.x
    {"start": "171.0.0.0", "end": "171.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 172.x
    {"start": "172.16.0.0", "end": "172.31.255.255", "province": "内网", "city": "内网", "lat": 35.8617, "lng": 104.1954},
    # 175.x
    {"start": "175.0.0.0", "end": "175.255.255.255", "province": "江苏", "city": "南京", "lat": 32.0603, "lng": 118.7969},
    # 180.x
    {"start": "180.0.0.0", "end": "180.255.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    # 182.x
    {"start": "182.0.0.0", "end": "182.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 183.x
    {"start": "183.0.0.0", "end": "183.255.255.255", "province": "广东", "city": "深圳", "lat": 22.5431, "lng": 114.0579},
    # 192.168.x 内网
    {"start": "192.168.0.0", "end": "192.168.255.255", "province": "内网", "city": "内网", "lat": 35.8617, "lng": 104.1954},
    # 202.x
    {"start": "202.0.0.0", "end": "202.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 203.x
    {"start": "203.0.0.0", "end": "203.255.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    # 210.x
    {"start": "210.0.0.0", "end": "210.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 211.x
    {"start": "211.0.0.0", "end": "211.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 218.x
    {"start": "218.0.0.0", "end": "218.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 219.x
    {"start": "219.0.0.0", "end": "219.255.255.255", "province": "北京", "city": "北京", "lat": 39.9042, "lng": 116.4074},
    # 220.x
    {"start": "220.0.0.0", "end": "220.255.255.255", "province": "上海", "city": "上海", "lat": 31.2304, "lng": 121.4737},
    # 221.x
    {"start": "221.0.0.0", "end": "221.255.255.255", "province": "江苏", "city": "南京", "lat": 32.0603, "lng": 118.7969},
    # 222.x
    {"start": "222.0.0.0", "end": "222.255.255.255", "province": "浙江", "city": "杭州", "lat": 30.2741, "lng": 120.1551},
    # 223.x
    {"start": "223.0.0.0", "end": "223.255.255.255", "province": "四川", "city": "成都", "lat": 30.5728, "lng": 104.0668},
]


def _ip_to_int(ip: str) -> int:
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return 0
    return (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])


def resolve_ip_location(ip: str) -> dict:
    """根据 IP 段映射解析地理位置"""
    ip_int = _ip_to_int(ip)
    for entry in IP_GEO_MAP:
        if _ip_to_int(entry["start"]) <= ip_int <= _ip_to_int(entry["end"]):
            return {"province": entry["province"], "city": entry["city"], "lat": entry["lat"], "lng": entry["lng"]}
    # 境外或未知 IP，默认北京
    return {"province": "未知", "city": "未知", "lat": 39.9042, "lng": 116.4074}


# 攻击链识别阶段映射
CHAIN_PHASES = {
    "recon": {"label": "侦察探测", "keywords": ["扫描", "scan", "探测", "发现", "discover", "端口扫描", "port scan", "指纹", "fingerprint"]},
    "exploit": {"label": "漏洞利用", "keywords": ["利用", "exploit", "入侵", "漏洞", "vuln", "RCE", "SQL注入", "XSS", "命令注入", "远程代码"]},
    "privilege": {"label": "权限提升", "keywords": ["权限提升", "privilege", "sudo", "root", "提权", "admin", "UAC"]},
    "lateral": {"label": "横向移动", "keywords": ["横向移动", "lateral", "横向", "内网", "psexec", "wmi", "RDP", "SSH", "传递"]},
    "exfil": {"label": "数据窃取", "keywords": ["数据泄露", "exfil", "外传", "窃取", "上传", "upload", "DNS隧道", "C2"]},
}


def _classify_phase(alert: Alert) -> str:
    """根据告警内容分类攻击阶段"""
    text = (alert.title or "").lower() + " " + (alert.content or "").lower()
    for phase, config in CHAIN_PHASES.items():
        for kw in config["keywords"]:
            if kw.lower() in text:
                return phase
    return "recon"


def build_attack_chains(db: Session, hours: int = 24) -> list:
    """基于告警时间序列构建攻击链"""
    since = datetime.now(_BJT) - timedelta(hours=hours)
    alerts = db.query(Alert).filter(Alert.triggered_at >= since).order_by(Alert.triggered_at.asc()).all()

    if not alerts:
        return []

    # 按源 IP 分组
    source_groups = defaultdict(list)
    for a in alerts:
        src = _extract_source_ip(a)
        if src:
            source_groups[src].append(a)

    chains = []
    for source_ip, group_alerts in source_groups.items():
        if len(group_alerts) < 2:
            continue

        # 按时间排序，构建步骤
        steps = []
        seen_phases = set()
        for alert in group_alerts:
            phase = _classify_phase(alert)
            step = {
                "asset": _extract_target_asset(alert),
                "action": alert.title or "未知操作",
                "time": alert.triggered_at.isoformat() if alert.triggered_at else "",
                "result": "success" if alert.severity in ("critical", "high") else "attempt",
                "phase": phase,
                "phase_label": CHAIN_PHASES[phase]["label"],
                "alert_id": alert.id,
                "severity": alert.severity,
            }
            if phase not in seen_phases:
                steps.append(step)
                seen_phases.add(phase)

        if not steps:
            continue

        severity = _calc_chain_severity(group_alerts)
        chain_name = f"攻击链: {source_ip} → {steps[-1].get('asset', '未知目标')}" if steps else f"攻击链: {source_ip}"

        chain = {
            "id": str(uuid.uuid4()),
            "name": chain_name,
            "source_ip": source_ip,
            "steps": steps,
            "severity": severity,
            "step_count": len(steps),
            "alert_count": len(group_alerts),
            "detected_at": group_alerts[0].triggered_at.isoformat() if group_alerts[0].triggered_at else "",
        }
        chains.append(chain)

        # 持久化
        db_chain = AttackChain(
            id=chain["id"],
            name=chain_name,
            source_ip=source_ip,
            steps=steps,
            severity=severity,
            status="active",
            detected_at=group_alerts[0].triggered_at or datetime.now(_BJT),
        )
        db.merge(db_chain)

    db.commit()
    chains.sort(key=lambda c: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(c["severity"], 4))
    return chains


def get_geo_attacks(db: Session, hours: int = 24) -> list:
    """获取攻击地理分布数据"""
    since = datetime.now(_BJT) - timedelta(hours=hours)
    alerts = db.query(Alert).filter(Alert.triggered_at >= since).all()

    ip_stats = defaultdict(lambda: {"count": 0, "types": set()})
    for a in alerts:
        src = _extract_source_ip(a)
        if src:
            ip_stats[src]["count"] += 1
            ip_stats[src]["types"].add(a.severity or "info")

    result = []
    for ip, stats in ip_stats.items():
        loc = resolve_ip_location(ip)
        result.append({
            "ip": ip,
            "location": f"{loc['province']} {loc['city']}",
            "lat": loc["lat"],
            "lng": loc["lng"],
            "count": stats["count"],
            "type": list(stats["types"])[0] if stats["types"] else "info",
        })

    result.sort(key=lambda x: x["count"], reverse=True)
    return result[:100]


def get_realtime_stats(db: Session) -> dict:
    """获取实时统计数据"""
    from sqlalchemy import func
    now = datetime.now(_BJT)
    one_hour_ago = now - timedelta(hours=1)

    active_alerts = db.query(func.count(Alert.id)).filter(Alert.status == "active").scalar() or 0
    new_alerts_hour = db.query(func.count(Alert.id)).filter(Alert.triggered_at >= one_hour_ago).scalar() or 0
    critical_alerts = db.query(func.count(Alert.id)).filter(Alert.severity == "critical", Alert.status == "active").scalar() or 0
    running_scans = db.query(func.count(Alert.id)).scalar() or 0

    from models.models import ScanTask
    running_scans = db.query(func.count(ScanTask.id)).filter(ScanTask.status.in_(["running", "pending"])).scalar() or 0

    return {
        "timestamp": now.isoformat(),
        "active_alerts": active_alerts,
        "new_alerts_last_hour": new_alerts_hour,
        "critical_alerts": critical_alerts,
        "running_scans": running_scans,
    }


def get_recent_alerts_stream(db: Session, limit: int = 20) -> list:
    """获取最新告警列表（供 WebSocket 推送）"""
    alerts = db.query(Alert).order_by(Alert.triggered_at.desc()).limit(limit).all()
    return [
        {
            "id": a.id,
            "title": a.title,
            "severity": a.severity,
            "status": a.status,
            "triggered_at": a.triggered_at.isoformat() if a.triggered_at else "",
        }
        for a in alerts
    ]


def _extract_source_ip(alert: Alert) -> str:
    """从告警内容中提取源 IP"""
    import re
    content = (alert.content or "") + " " + (alert.title or "")
    match = re.search(r'(?:源\s*IP|source\s*ip|来自|from)[:\s]*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', content, re.IGNORECASE)
    if match:
        return match.group(1)
    # 尝试匹配任何 IP
    match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', content)
    return match.group(1) if match else ""


def _extract_target_asset(alert: Alert) -> str:
    """从告警内容中提取目标资产"""
    import re
    content = (alert.content or "") + " " + (alert.title or "")
    match = re.search(r'(?:目标|target|资产)[:\s]*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', content, re.IGNORECASE)
    if match:
        return match.group(1)
    assets = alert.affected_assets
    if isinstance(assets, list) and assets:
        return str(assets[0])
    return "未知"


def _calc_chain_severity(alerts: list) -> str:
    """计算攻击链整体严重程度"""
    severities = [a.severity for a in alerts if a.severity]
    if "critical" in severities:
        return "critical"
    if "high" in severities:
        return "high"
    if "medium" in severities:
        return "medium"
    return "low"
