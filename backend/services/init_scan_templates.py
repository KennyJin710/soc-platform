import json
import uuid
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from models.models import ScanTemplate

_BUILTIN_TEMPLATES = [
    # --- PRD 5.7 场景预设模板 ---
    {
        "name": "门店内网扫描",
        "description": "连锁门店内网快速摸底：敏感端口发现 + SSH/FTP弱口令 + Web基础检测。适用于POS终端、摄像头、路由器等设备盘点",
        "engine": "nmap",
        "scan_type": "sensitive",
        "ports": "",
        "strategy": "store_scan",
        "config": json.dumps({
            "mode": "discovery",
            "environment_type": "store",
            "engines": ["nmap", "auth_scan", "web"],
            "auth_type": "auto",
            "timeout_minutes": 15,
            "exclude_ports": "",
            "notes": "门店模板：敏感端口+弱口令+Web，轻量不干扰业务",
        }, ensure_ascii=False),
    },
    {
        "name": "AD域安全评估",
        "description": "AD域控枚举+域用户提取+SPN审计：SMB/WinRM认证检测+Kerberoasting探测+弱口令爆破",
        "engine": "auth_scan",
        "scan_type": "custom",
        "ports": "88,135,139,389,445,636,3268,3389,5985",
        "strategy": "ad_assessment",
        "config": json.dumps({
            "mode": "assessment",
            "environment_type": "office",
            "engines": ["auth_scan", "nmap"],
            "auth_type": "smb",
            "timeout_minutes": 30,
            "notes": "AD域评估：SMB/WinRM认证+域管枚举，需security_admin权限",
        }, ensure_ascii=False),
    },
    {
        "name": "IDC机房全面渗透",
        "description": "IDC机房全端口扫描+服务识别+漏洞检测+弱口令：适用于Web服务器、数据库、中间件、容器全面安全评估",
        "engine": "nmap",
        "scan_type": "full",
        "ports": "1-65535",
        "strategy": "idc_full_scan",
        "config": json.dumps({
            "mode": "penetration",
            "environment_type": "idc",
            "engines": ["nmap", "nuclei", "auth_scan", "db_audit", "trivy"],
            "auth_type": "auto",
            "timeout_minutes": 60,
            "notes": "IDC全面渗透：建议业务低峰期执行，可能影响生产",
        }, ensure_ascii=False),
    },
    {
        "name": "Web应用安全检测",
        "description": "Web应用深度安全检测：OWASP Top 10漏洞扫描+敏感信息泄露+安全头检查+SQL注入探测",
        "engine": "web",
        "scan_type": "web",
        "ports": "80,443,8080,8443,3000,5000,9000",
        "strategy": "web_deep_scan",
        "config": json.dumps({
            "mode": "assessment",
            "environment_type": "web",
            "engines": ["web", "web_full", "nuclei", "sqlmap"],
            "timeout_minutes": 30,
            "notes": "Web应用安全：XSS/SQLi/SSRF/文件上传/信息泄露等",
        }, ensure_ascii=False),
    },
    {
        "name": "敏感端口+弱口令快检",
        "description": "快速检测高危端口开放情况及常见弱口令，适用于日常安全巡检",
        "engine": "nmap",
        "scan_type": "sensitive",
        "ports": "",
        "strategy": "sensitive_brute",
        "config": json.dumps({
            "mode": "discovery",
            "engines": ["nmap", "auth_scan", "db_audit"],
            "auth_type": "auto",
            "timeout_minutes": 10,
            "notes": "敏感端口识别+SSH/SMB/RDP/FTP/数据库弱口令",
        }, ensure_ascii=False),
    },
    # --- 原有通用模板 ---
    {
        "name": "全端口扫描",
        "description": "全端口扫描（1-65535）+ 服务版本识别",
        "engine": "nmap",
        "scan_type": "full",
        "ports": "1-65535",
        "strategy": "full_port_scan",
        "config": json.dumps({
            "engines": ["nmap"],
            "timeout_minutes": 30,
            "notes": "全端口扫描，耗时较长",
        }, ensure_ascii=False),
    },
    {
        "name": "数据库安全审计",
        "description": "自动识别数据库端口，执行弱口令检测和配置审计",
        "engine": "database",
        "scan_type": "db_audit",
        "ports": "3306,5432,1521,6379,27017,1433",
        "strategy": "db_security_audit",
        "config": json.dumps({
            "engines": ["database", "db_audit"],
            "timeout_minutes": 20,
            "db_types": ["mysql", "postgresql", "mssql", "redis", "mongodb", "oracle"],
            "notes": "检测弱口令、未授权访问、配置缺陷",
        }, ensure_ascii=False),
    },
]


def init_scan_templates(db):
    if db.query(ScanTemplate).filter(ScanTemplate.is_builtin == True).first():
        return
    now = datetime.now(_BJT)
    for item in _BUILTIN_TEMPLATES:
        db.add(ScanTemplate(
            id=str(uuid.uuid4()),
            is_builtin=True,
            created_by="system",
            created_at=now,
            **item,
        ))
    db.commit()
