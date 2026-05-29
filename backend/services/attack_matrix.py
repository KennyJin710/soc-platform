"""MITRE ATT&CK 矩阵数据与映射服务"""
import uuid
import re
from datetime import datetime, timezone
from collections import defaultdict
from sqlalchemy.orm import Session
from sqlalchemy import func

from models.models import Alert, Vulnerability, AttackMatrixMapping

# MITRE ATT&CK Enterprise 矩阵数据（14 战术 × 常用技术）
ATTACK_MATRIX = [
    {
        "id": "TA0043", "name": "Reconnaissance", "name_cn": "侦察",
        "techniques": [
            {"id": "T1595", "name": "Active Scanning", "name_cn": "主动扫描", "description": "攻击者主动探测目标系统"},
            {"id": "T1592", "name": "Gather Victim Host Info", "name_cn": "收集目标主机信息", "description": "收集目标主机的各种信息"},
            {"id": "T1589", "name": "Gather Victim Identity Info", "name_cn": "收集目标身份信息", "description": "收集目标人员身份信息"},
            {"id": "T1593", "name": "Search Open Websites/Domains", "name_cn": "搜索公开网站/域名", "description": "搜索公开信息收集情报"},
            {"id": "T1590", "name": "Gather Victim Org Info", "name_cn": "收集目标组织信息", "description": "收集目标组织的各种信息"},
        ]
    },
    {
        "id": "TA0042", "name": "Resource Development", "name_cn": "资源开发",
        "techniques": [
            {"id": "T1583", "name": "Acquire Infrastructure", "name_cn": "获取基础设施", "description": "获取攻击所需的基础设施"},
            {"id": "T1585", "name": "Establish Accounts", "name_cn": "建立账户", "description": "建立各种账户用于攻击"},
            {"id": "T1587", "name": "Develop Capabilities", "name_cn": "开发能力", "description": "开发恶意软件或攻击工具"},
            {"id": "T1588", "name": "Obtain Capabilities", "name_cn": "获取能力", "description": "获取现成的恶意工具"},
        ]
    },
    {
        "id": "TA0001", "name": "Initial Access", "name_cn": "初始访问",
        "techniques": [
            {"id": "T1190", "name": "Exploit Public-Facing App", "name_cn": "利用面向公众的应用", "description": "利用公开面向的应用漏洞"},
            {"id": "T1133", "name": "External Remote Services", "name_cn": "外部远程服务", "description": "利用外部远程服务进行初始访问"},
            {"id": "T1078", "name": "Valid Accounts", "name_cn": "有效账户", "description": "使用有效账户登录系统"},
            {"id": "T1566", "name": "Phishing", "name_cn": "钓鱼攻击", "description": "通过钓鱼方式获取初始访问"},
            {"id": "T1195", "name": "Supply Chain Compromise", "name_cn": "供应链攻击", "description": "通过供应链获取初始访问"},
        ]
    },
    {
        "id": "TA0002", "name": "Execution", "name_cn": "执行",
        "techniques": [
            {"id": "T1059", "name": "Command and Scripting Interpreter", "name_cn": "命令和脚本解释器", "description": "利用命令行或脚本执行代码"},
            {"id": "T1053", "name": "Scheduled Task/Job", "name_cn": "计划任务", "description": "通过计划任务执行恶意代码"},
            {"id": "T1203", "name": "Exploitation for Client Execution", "name_cn": "利用客户端执行", "description": "利用客户端漏洞执行代码"},
            {"id": "T1204", "name": "User Execution", "name_cn": "用户执行", "description": "诱导用户执行恶意代码"},
            {"id": "T1047", "name": "Windows Management Instrumentation", "name_cn": "WMI", "description": "利用 WMI 执行命令"},
        ]
    },
    {
        "id": "TA0003", "name": "Persistence", "name_cn": "持久化",
        "techniques": [
            {"id": "T1543", "name": "Create or Modify System Process", "name_cn": "创建或修改系统进程", "description": "创建或修改系统进程实现持久化"},
            {"id": "T1053", "name": "Scheduled Task/Job", "name_cn": "计划任务", "description": "利用计划任务实现持久化"},
            {"id": "T1547", "name": "Boot or Logon Autostart", "name_cn": "启动/登录自启动", "description": "通过启动或登录自启动实现持久化"},
            {"id": "T1548", "name": "Abuse Elevation Control", "name_cn": "滥用提权控制", "description": "滥用提权机制实现持久化"},
        ]
    },
    {
        "id": "TA0004", "name": "Privilege Escalation", "name_cn": "权限提升",
        "techniques": [
            {"id": "T1068", "name": "Exploitation for Privilege Escalation", "name_cn": "利用漏洞提权", "description": "利用系统漏洞提升权限"},
            {"id": "T1548", "name": "Abuse Elevation Control", "name_cn": "滥用提权控制", "description": "滥用权限控制机制"},
            {"id": "T1078", "name": "Valid Accounts", "name_cn": "有效账户", "description": "使用高权限账户"},
            {"id": "T1134", "name": "Access Token Manipulation", "name_cn": "访问令牌操作", "description": "操作访问令牌提升权限"},
        ]
    },
    {
        "id": "TA0005", "name": "Defense Evasion", "name_cn": "防御规避",
        "techniques": [
            {"id": "T1070", "name": "Indicator Removal", "name_cn": "清除痕迹", "description": "清除攻击痕迹"},
            {"id": "T1027", "name": "Obfuscated Files or Info", "name_cn": "混淆文件或信息", "description": "通过混淆规避检测"},
            {"id": "T1055", "name": "Process Injection", "name_cn": "进程注入", "description": "通过进程注入规避安全检测"},
            {"id": "T1562", "name": "Impair Defenses", "name_cn": "削弱防御", "description": "禁用或削弱安全防御"},
            {"id": "T1036", "name": "Masquerading", "name_cn": "伪装", "description": "伪装合法文件或进程"},
        ]
    },
    {
        "id": "TA0006", "name": "Credential Access", "name_cn": "凭证访问",
        "techniques": [
            {"id": "T1110", "name": "Brute Force", "name_cn": "暴力破解", "description": "暴力破解凭证"},
            {"id": "T1003", "name": "OS Credential Dumping", "name_cn": "操作系统凭证转储", "description": "从操作系统提取凭证"},
            {"id": "T1552", "name": "Unsecured Credentials", "name_cn": "未保护的凭证", "description": "获取未保护存储的凭证"},
            {"id": "T1111", "name": "Two-Factor Auth Interception", "name_cn": "双因素认证拦截", "description": "拦截双因素认证"},
        ]
    },
    {
        "id": "TA0007", "name": "Discovery", "name_cn": "发现",
        "techniques": [
            {"id": "T1046", "name": "Network Service Discovery", "name_cn": "网络服务发现", "description": "发现网络中运行的服务"},
            {"id": "T1082", "name": "System Info Discovery", "name_cn": "系统信息发现", "description": "获取系统信息"},
            {"id": "T1083", "name": "File and Dir Discovery", "name_cn": "文件和目录发现", "description": "发现目标系统中的文件和目录"},
            {"id": "T1087", "name": "Account Discovery", "name_cn": "账户发现", "description": "发现系统中的账户"},
            {"id": "T1018", "name": "Remote System Discovery", "name_cn": "远程系统发现", "description": "发现网络中的远程系统"},
        ]
    },
    {
        "id": "TA0008", "name": "Lateral Movement", "name_cn": "横向移动",
        "techniques": [
            {"id": "T1021", "name": "Remote Services", "name_cn": "远程服务", "description": "利用远程服务进行横向移动"},
            {"id": "T1570", "name": "Lateral Tool Transfer", "name_cn": "横向工具传输", "description": "传输工具到其他系统"},
            {"id": "T1534", "name": "Internal Spearphishing", "name_cn": "内部钓鱼", "description": "对内网用户发起钓鱼攻击"},
        ]
    },
    {
        "id": "TA0009", "name": "Collection", "name_cn": "收集",
        "techniques": [
            {"id": "T1005", "name": "Data from Local System", "name_cn": "本地系统数据", "description": "从本地系统收集数据"},
            {"id": "T1039", "name": "Data from Network Shared Drive", "name_cn": "网络共享数据", "description": "从网络共享收集数据"},
            {"id": "T1114", "name": "Email Collection", "name_cn": "邮件收集", "description": "收集邮件数据"},
            {"id": "T1113", "name": "Screen Capture", "name_cn": "屏幕截图", "description": "截取屏幕内容"},
        ]
    },
    {
        "id": "TA0011", "name": "Command and Control", "name_cn": "命令与控制",
        "techniques": [
            {"id": "T1071", "name": "Application Layer Protocol", "name_cn": "应用层协议", "description": "使用应用层协议进行C2通信"},
            {"id": "T1573", "name": "Encrypted Channel", "name_cn": "加密通道", "description": "使用加密通道进行C2通信"},
            {"id": "T1095", "name": "Non-Application Layer Protocol", "name_cn": "非应用层协议", "description": "使用非应用层协议进行C2通信"},
            {"id": "T1105", "name": "Ingress Tool Transfer", "name_cn": "入口工具传输", "description": "下载工具到目标系统"},
        ]
    },
    {
        "id": "TA0010", "name": "Exfiltration", "name_cn": "数据外传",
        "techniques": [
            {"id": "T1048", "name": "Exfiltration Over Alternative Protocol", "name_cn": "替代协议外传", "description": "使用替代协议传输数据"},
            {"id": "T1041", "name": "Exfiltration Over C2 Channel", "name_cn": "C2通道外传", "description": "通过C2通道外传数据"},
            {"id": "T1567", "name": "Exfiltration Over Web Service", "name_cn": "Web服务外传", "description": "通过Web服务外传数据"},
            {"id": "T1530", "name": "Data from Cloud Storage Object", "name_cn": "云存储数据", "description": "从云存储提取数据"},
        ]
    },
    {
        "id": "TA0040", "name": "Impact", "name_cn": "影响",
        "techniques": [
            {"id": "T1486", "name": "Data Encrypted for Impact", "name_cn": "数据加密破坏", "description": "加密数据造成影响（勒索）"},
            {"id": "T1489", "name": "Service Stop", "name_cn": "停止服务", "description": "停止关键服务"},
            {"id": "T1498", "name": "Network Denial of Service", "name_cn": "网络拒绝服务", "description": "发起网络拒绝服务攻击"},
            {"id": "T1490", "name": "Inhibit System Recovery", "name_cn": "阻止系统恢复", "description": "阻止系统恢复能力"},
        ]
    },
]

# 构建 ID → 技术查找表
_TECH_LOOKUP = {}
for tactic in ATTACK_MATRIX:
    for tech in tactic["techniques"]:
        _TECH_LOOKUP[tech["id"]] = {**tech, "tactic_id": tactic["id"], "tactic_name": tactic["name"], "tactic_name_cn": tactic["name_cn"]}

# 告警关键词 → ATT&CK 技术映射规则
MAPPING_RULES = [
    {"keywords": ["端口扫描", "port scan", "服务发现", "service discover"], "technique": "T1595", "tactic": "TA0043", "confidence": 0.9},
    {"keywords": ["暴力破解", "brute force", "密码爆破", "弱口令"], "technique": "T1110", "tactic": "TA0006", "confidence": 0.9},
    {"keywords": ["SQL注入", "SQL injection", "SQLi"], "technique": "T1190", "tactic": "TA0001", "confidence": 0.95},
    {"keywords": ["XSS", "跨站脚本", "cross-site"], "technique": "T1190", "tactic": "TA0001", "confidence": 0.9},
    {"keywords": ["RCE", "远程代码执行", "remote code exec"], "technique": "T1203", "tactic": "TA0002", "confidence": 0.95},
    {"keywords": ["命令注入", "command injection", "OS command"], "technique": "T1059", "tactic": "TA0002", "confidence": 0.9},
    {"keywords": ["提权", "privilege", "权限提升", "sudo"], "technique": "T1068", "tactic": "TA0004", "confidence": 0.9},
    {"keywords": ["横向移动", "lateral", "psexec", "wmi"], "technique": "T1021", "tactic": "TA0008", "confidence": 0.9},
    {"keywords": ["钓鱼", "phishing", "社工"], "technique": "T1566", "tactic": "TA0001", "confidence": 0.85},
    {"keywords": ["后门", "backdoor", "webshell"], "technique": "T1543", "tactic": "TA0003", "confidence": 0.9},
    {"keywords": ["数据泄露", "data leak", "exfil", "外传"], "technique": "T1048", "tactic": "TA0010", "confidence": 0.85},
    {"keywords": ["DDoS", "拒绝服务", "DoS", "flood"], "technique": "T1498", "tactic": "TA0040", "confidence": 0.9},
    {"keywords": ["勒索", "ransomware", "加密文件"], "technique": "T1486", "tactic": "TA0040", "confidence": 0.95},
    {"keywords": ["DNS隧道", "DNS tunnel", "C2通信"], "technique": "T1071", "tactic": "TA0011", "confidence": 0.8},
    {"keywords": ["进程注入", "process inject", "shellcode"], "technique": "T1055", "tactic": "TA0005", "confidence": 0.9},
    {"keywords": ["凭证转储", "credential dump", "mimikatz"], "technique": "T1003", "tactic": "TA0006", "confidence": 0.95},
    {"keywords": ["清除日志", "日志清除", "log clear", "痕迹清除"], "technique": "T1070", "tactic": "TA0005", "confidence": 0.9},
    {"keywords": ["Webshell", "网页木马", "web shell"], "technique": "T1505", "tactic": "TA0003", "confidence": 0.95},
    {"keywords": ["弱口令", "默认密码", "default password"], "technique": "T1078", "tactic": "TA0001", "confidence": 0.85},
    {"keywords": ["信息收集", "信息泄露", "information disclosure"], "technique": "T1592", "tactic": "TA0043", "confidence": 0.8},
    {"keywords": ["RDP", "远程桌面", "3389"], "technique": "T1021", "tactic": "TA0008", "confidence": 0.7},
    {"keywords": ["SSH", "22端口", "远程登录"], "technique": "T1021", "tactic": "TA0008", "confidence": 0.7},
    {"keywords": ["CVE-", "NVD", "漏洞利用"], "technique": "T1190", "tactic": "TA0001", "confidence": 0.7},
    {"keywords": ["反病毒", "杀软", "AV disabled", "安全软件"], "technique": "T1562", "tactic": "TA0005", "confidence": 0.8},
    {"keywords": ["网络扫描", "nmap", "masscan", "主机发现"], "technique": "T1046", "tactic": "TA0007", "confidence": 0.85},
]

# 漏洞 CVE → ATT&CK 技术映射
CVE_TECHNIQUE_MAP = {
    "CVE-2017-0144": "T1210",  # EternalBlue
    "CVE-2019-0708": "T1210",  # BlueKeep RDP
    "CVE-2021-44228": "T1190",  # Log4Shell
    "CVE-2018-13379": "T1190",  # FortiOS VPN
    "CVE-2021-3449": "T1071",   # OpenSSL
}


def auto_map_alerts(db: Session) -> int:
    """自动将告警映射到 ATT&CK 技术，返回新映射数量"""
    alerts = db.query(Alert).filter(Alert.status == "active").all()
    new_mappings = 0

    for alert in alerts:
        text = (alert.title or "") + " " + (alert.content or "")
        # 检查是否已映射
        existing = db.query(AttackMatrixMapping).filter(AttackMatrixMapping.alert_id == alert.id).first()
        if existing:
            continue

        matched_rules = []
        for rule in MAPPING_RULES:
            for kw in rule["keywords"]:
                if kw.lower() in text.lower():
                    matched_rules.append(rule)
                    break

        # 漏洞 CVE 映射
        if alert.content:
            cve_match = re.search(r'(CVE-\d{4}-\d+)', alert.content, re.IGNORECASE)
            if cve_match:
                cve_id = cve_match.group(1).upper()
                tech_id = CVE_TECHNIQUE_MAP.get(cve_id)
                if tech_id and tech_id not in [r["technique"] for r in matched_rules]:
                    tech_info = _TECH_LOOKUP.get(tech_id, {})
                    matched_rules.append({
                        "technique": tech_id,
                        "tactic": tech_info.get("tactic_id", ""),
                        "confidence": 0.95,
                    })

        for rule in matched_rules[:3]:  # 每条告警最多映射3个技术
            tech_info = _TECH_LOOKUP.get(rule["technique"], {})
            tactic_id = rule["tactic"] or tech_info.get("tactic_id", "")
            tactic_name = ""
            for t in ATTACK_MATRIX:
                if t["id"] == tactic_id:
                    tactic_name = t["name"]
                    break

            mapping = AttackMatrixMapping(
                tactic_id=tactic_id,
                tactic_name=tactic_name,
                technique_id=rule["technique"],
                technique_name=tech_info.get("name", rule["technique"]),
                alert_id=alert.id,
                detection_rule=",".join(rule.get("keywords", [])),
                confidence=rule.get("confidence", 0.5),
                is_manual=False,
            )
            db.add(mapping)
            new_mappings += 1

    db.commit()
    return new_mappings


def get_matrix_data(db: Session) -> list:
    """获取完整 ATT&CK 矩阵数据，含检测覆盖率"""
    # 统计每个技术的检测次数
    detection_counts = {}
    mapped_alerts = defaultdict(list)

    mappings = db.query(AttackMatrixMapping).all()
    for m in mappings:
        key = m.technique_id
        detection_counts[key] = detection_counts.get(key, 0) + 1
        if m.alert_id:
            mapped_alerts[key].append({"alert_id": m.alert_id, "confidence": m.confidence, "is_manual": m.is_manual})

    total_techniques = sum(len(tactic["techniques"]) for tactic in ATTACK_MATRIX)
    covered_techniques = set()

    result = []
    for tactic in ATTACK_MATRIX:
        techniques = []
        for tech in tactic["techniques"]:
            det_count = detection_counts.get(tech["id"], 0)
            if det_count > 0:
                covered_techniques.add(tech["id"])
            techniques.append({
                **tech,
                "detection_count": det_count,
                "coverage": min(1.0, det_count / 5.0),  # 5次以上视为完全覆盖
                "mapped_alerts": mapped_alerts.get(tech["id"], []),
            })
        result.append({
            "id": tactic["id"],
            "name": tactic["name"],
            "name_cn": tactic["name_cn"],
            "techniques": techniques,
        })

    return result


def get_coverage_stats(db: Session) -> dict:
    """获取覆盖率统计"""
    matrix = get_matrix_data(db)
    total = sum(len(t["techniques"]) for t in matrix)
    covered = sum(1 for t in matrix for tech in t["techniques"] if tech["detection_count"] > 0)
    rate = round(covered / total * 100, 1) if total > 0 else 0

    by_tactic = {}
    for tactic in matrix:
        tech_count = len(tactic["techniques"])
        tech_covered = sum(1 for tech in tactic["techniques"] if tech["detection_count"] > 0)
        by_tactic[tactic["name"]] = {
            "total": tech_count,
            "covered": tech_covered,
            "rate": round(tech_covered / tech_count * 100, 1) if tech_count > 0 else 0,
        }

    return {
        "total_techniques": total,
        "covered_techniques": covered,
        "coverage_rate": rate,
        "by_tactic": by_tactic,
    }


def get_mapping_list(db: Session, alert_id: str = None) -> list:
    """获取告警到 ATT&CK 的映射关系"""
    query = db.query(AttackMatrixMapping)
    if alert_id:
        query = query.filter(AttackMatrixMapping.alert_id == alert_id)
    mappings = query.order_by(AttackMatrixMapping.created_at.desc()).limit(200).all()
    return [
        {
            "id": m.id,
            "tactic_id": m.tactic_id,
            "tactic_name": m.tactic_name,
            "technique_id": m.technique_id,
            "technique_name": m.technique_name,
            "alert_id": m.alert_id,
            "vuln_id": m.vuln_id,
            "detection_rule": m.detection_rule,
            "confidence": m.confidence,
            "is_manual": m.is_manual,
            "created_by": m.created_by,
            "created_at": m.created_at.isoformat() if m.created_at else "",
        }
        for m in mappings
    ]


def add_manual_mapping(db: Session, data: dict, user_id: str = "") -> dict:
    """手动添加告警到 ATT&CK 的映射"""
    tech_info = _TECH_LOOKUP.get(data.get("technique_id", ""), {})
    tactic_id = data.get("tactic_id", "") or tech_info.get("tactic_id", "")
    tactic_name = ""
    for t in ATTACK_MATRIX:
        if t["id"] == tactic_id:
            tactic_name = t["name"]
            break

    mapping = AttackMatrixMapping(
        tactic_id=tactic_id,
        tactic_name=tactic_name or data.get("tactic_name", ""),
        technique_id=data.get("technique_id", ""),
        technique_name=tech_info.get("name", data.get("technique_name", "")),
        alert_id=data.get("alert_id"),
        vuln_id=data.get("vuln_id"),
        detection_rule=data.get("detection_rule", ""),
        confidence=data.get("confidence", 1.0),
        is_manual=True,
        created_by=user_id,
    )
    db.add(mapping)
    db.commit()
    db.refresh(mapping)
    return {
        "id": mapping.id,
        "tactic_id": mapping.tactic_id,
        "tactic_name": mapping.tactic_name,
        "technique_id": mapping.technique_id,
        "technique_name": mapping.technique_name,
        "alert_id": mapping.alert_id,
        "confidence": mapping.confidence,
        "is_manual": True,
    }
