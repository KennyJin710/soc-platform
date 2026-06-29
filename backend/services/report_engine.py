"""
报告生成引擎 V2 — 按**目标分组**组织内容，每目标一套完整的维度分析。

保持 generate_report() 函数签名兼容，保留所有格式（html/pdf/docx/md/csv）。
"""

import os
import uuid
import csv
import io
from datetime import datetime, timezone, timedelta
from collections import Counter, defaultdict
from sqlalchemy.orm import Session

_BJT = timezone(timedelta(hours=8))

from core.config import REPORTS_DIR
from models.models import ScanTask, ScanResult, ScanStage, Vulnerability, Asset


# ---------------------------------------------------------------------------
# Report template registry (unchanged)
# ---------------------------------------------------------------------------
REPORT_TEMPLATES = {
    "security_assessment": {
        "id": "security_assessment",
        "name": "安全评估报告",
        "description": "综合安全评估报告，包含漏洞详情、合规映射和修复建议",
        "icon": "shield",
    },
    "vulnerability_report": {
        "id": "vulnerability_report",
        "name": "漏洞详情报告",
        "description": "聚焦漏洞发现，按严重级别分组展示详细信息",
        "icon": "bug",
    },
    "compliance_djcp": {
        "id": "compliance_djcp",
        "name": "等保 2.0 合规报告",
        "description": "基于等保 2.0 三级要求的合规性检查报告",
        "icon": "document",
    },
    "scan_summary": {
        "id": "scan_summary",
        "name": "扫描摘要报告",
        "description": "管理层摘要，包含关键指标和风险趋势",
        "icon": "chart",
    },
    "store_assessment": {
        "id": "store_assessment",
        "name": "门店安全评估报告",
        "description": "面向门店场景的安全评估报告",
        "icon": "shop",
    },
}


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------
_SEV_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_SEV_LABELS = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
_SEV_CVSS_DEFAULT = {"critical": 9.5, "high": 7.5, "medium": 5.5, "low": 2.5, "info": 0.0}


# 漏洞类型关键词 → 漏洞分类 → 业务影响
_VULN_TYPE_KEYWORDS = {
    "sqli": ["sql injection", "sql 注入"],
    "xss": ["xss", "cross-site scripting"],
    "rce": ["remote code", "rce", "命令注入", "code execution"],
    "env": ["environment file", "env file", ".env"],
    "backup": ["database backup", "db backup", "dump", "backup.sql"],
    "git": ["git repository", ".git"],
    "svn": ["svn repository", ".svn"],
    "admin": ["admin panel", "管理后台"],
    "phpinfo": ["php info"],
    "phpmyadmin": ["phpmyadmin"],
    "actuator": ["spring boot actuator", "actuator"],
    "debug": ["debug endpoint"],
    "cors": ["cors", "access-control-allow-origin"],
    "header_csp": ["content-security-policy"],
    "header_frame": ["x-frame-options", "clickjacking"],
    "header_hsts": ["hsts", "strict-transport"],
    "header_ct": ["x-content-type-options", "nosniff"],
    "header_xss": ["x-xss-protection"],
    "header_referrer": ["referrer-policy"],
    "header_permissions": ["permissions-policy"],
    "cookie_secure": ["cookie without secure", "secure flag"],
    "cookie_httponly": ["cookie without httponly", "httponly flag"],
    "cookie_samesite": ["samesite"],
    "tls": ["tls", "ssl", "certificate", "cert"],
    "version_expose": ["version exposed", "版本信息泄露"],
    "sensitive_path": ["wordpress admin", "wp-admin", "apache status", "sitemap"],
    "default_config": ["default config", "默认配置"],
    "open_port": ["open port", "ssh"],
}

_BIZ_IMPACT_BY_TYPE = {
    "env": "环境配置文件（.env）暴露了数据库密码、API密钥等敏感信息，攻击者可直接下载并利用这些凭据访问数据库和缓存服务",
    "backup": "数据库备份文件可通过URL直接下载，攻击者可获取完整数据库内容，造成大规模数据泄露",
    "git": "Git仓库源代码暴露，攻击者可下载全部源代码，分析业务逻辑漏洞，查找硬编码密钥",
    "svn": "SVN版本控制目录暴露，攻击者可获取源代码和提交历史，分析业务逻辑和潜在漏洞",
    "cors": "CORS配置允许任意来源跨域请求，恶意网站可读取用户敏感数据或执行未授权操作",
    "header_csp": "缺少内容安全策略(CSP)，无法防御XSS和数据注入攻击",
    "admin": "管理后台对外网开放且无IP白名单限制，攻击者可暴力破解管理员密码获取系统管理权限",
    "phpinfo": "PHP信息页暴露了服务器配置、已安装模块和路径信息，攻击者可据此精确定位其他漏洞",
    "phpmyadmin": "phpMyAdmin数据库管理工具暴露，攻击者可尝试暴力破解获取数据库直接访问权限",
    "actuator": "Spring Boot Actuator端点暴露，攻击者可获取应用配置和环境变量等敏感信息",
    "debug": "调试端点暴露在生产环境，可能泄露堆栈信息、环境变量和内部路径",
    "header_hsts": "未启用HSTS，存在协议降级攻击风险，中间人可将HTTPS降级为HTTP截获用户数据",
    "header_frame": "页面可被嵌入iframe进行点击劫持攻击，攻击者可诱导用户在不知情的情况下执行操作",
    "header_ct": "未设置X-Content-Type-Options，浏览器可能对上传文件进行MIME嗅探导致XSS攻击",
    "cookie_secure": "Cookie未设置Secure标志，可能在HTTP连接中以明文传输，被中间人截获会话凭据",
    "cookie_httponly": "Cookie未设置HttpOnly标志，可被JavaScript访问，XSS攻击可窃取会话Cookie",
    "cookie_samesite": "Cookie未设置SameSite属性，存在跨站请求伪造(CSRF)风险",
    "tls": "TLS配置存在弱点，通信加密强度不足，存在协议降级攻击风险",
    "version_expose": "服务器版本信息泄露，攻击者可利用已知版本漏洞进行针对性攻击",
    "sensitive_path": "敏感路径可直接访问，暴露了系统内部结构和配置信息",
    "default_config": "默认配置或管理界面暴露，攻击者可利用默认凭据获取访问权限",
    "open_port": "高危端口直接暴露在公网，可能被暴力破解或利用已知服务漏洞入侵系统",
    "header_xss": "未启用浏览器内置XSS过滤器，降低了XSS攻击的防护层级",
    "header_referrer": "可能通过Referer头泄露包含敏感信息的URL给第三方网站",
    "header_permissions": "未限制浏览器API权限，恶意网页可在用户不知情下调用设备功能",
    "sqli": "攻击者可通过SQL注入获取数据库完整访问权限，窃取全部用户数据和业务数据",
    "xss": "攻击者可注入恶意脚本窃取用户Cookie和会话Token",
    "rce": "攻击者可在服务器上执行任意命令，完全控制系统",
}

_REMEDIATION_BY_TYPE = {
    "env": "1. 在Nginx中阻止.env文件访问：location ~ /\\.env { deny all; }\n2. 将.env移至Web根目录外\n3. 立即重置所有已泄露的密码和密钥",
    "backup": "1. 在Nginx中阻止备份文件：location ~* \\.sql$|\\.bak$ { deny all; }\n2. 将备份文件移至Web根目录外\n3. 删除已暴露的备份文件",
    "git": "在Nginx中阻止.git目录：location ~ /\\.git { deny all; }",
    "svn": "在Nginx中阻止.svn目录：location ~ /\\.svn { deny all; }",
    "admin": "在Nginx中添加IP白名单：location /admin { allow 10.0.0.0/8; deny all; }",
    "phpinfo": "1. 删除info.php\n2. 设置 expose_php = Off",
    "phpmyadmin": "限制phpMyAdmin为内网：location /phpmyadmin { allow 10.0.0.0/8; deny all; }",
    "actuator": "限制Actuator端点：management.endpoints.web.exposure.include=health",
    "debug": "禁用调试模式，在Nginx中阻止：location ~ /debug { deny all; }",
    "cors": "将CORS限制为可信域名，不使用*：add_header Access-Control-Allow-Origin \"https://your-domain.com\";",
    "header_csp": "配置CSP：add_header Content-Security-Policy \"default-src 'self'; script-src 'self'\";",
    "header_frame": "添加：add_header X-Frame-Options \"DENY\";",
    "header_hsts": "添加：add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\";",
    "header_ct": "添加：add_header X-Content-Type-Options \"nosniff\";",
    "header_xss": "添加：add_header X-XSS-Protection \"1; mode=block\";",
    "header_referrer": "添加：add_header Referrer-Policy \"strict-origin-when-cross-origin\";",
    "header_permissions": "添加：add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\";",
    "cookie_secure": "配置Cookie：Set-Cookie: session=xxx; Secure; HttpOnly; SameSite=Lax",
    "cookie_httponly": "添加HttpOnly：Set-Cookie: session=xxx; HttpOnly; Secure",
    "cookie_samesite": "设置SameSite=Lax或SameSite=Strict",
    "tls": "仅启用TLS 1.2+：ssl_protocols TLSv1.2 TLSv1.3;",
    "version_expose": "隐藏版本：server_tokens off;",
    "sensitive_path": "限制敏感路径：location ~ /(wp-admin|xmlrpc) { deny all; }",
    "default_config": "更改默认路径，启用IP白名单，设置强密码",
    "open_port": "通过防火墙限制SSH来源IP，禁用密码登录仅用密钥认证",
    "sqli": "1. 使用参数化查询/ORM替代字符串拼接SQL\n2. 对用户输入进行严格校验和转义\n3. 部署WAF规则拦截SQL注入尝试",
    "xss": "1. 对所有用户输入进行HTML实体编码\n2. 设置Content-Security-Policy限制脚本来源\n3. 设置HttpOnly和Secure Cookie标志",
    "rce": "1. 禁用危险函数（eval, system, exec）\n2. 对用户输入进行严格白名单校验\n3. 最小化权限运行应用服务",
}


def _sev_rank(sev: str) -> int:
    return _SEV_ORDER.get(sev or "info", 1)


def _classify_vuln_type(title: str) -> str:
    title_lower = (title or "").lower()
    for vtype, keywords in _VULN_TYPE_KEYWORDS.items():
        for kw in keywords:
            if kw in title_lower:
                return vtype
    return ""


def _get_business_impact(v: dict) -> str:
    vtype = _classify_vuln_type(v.get("title", ""))
    if vtype and vtype in _BIZ_IMPACT_BY_TYPE:
        return _BIZ_IMPACT_BY_TYPE[vtype]
    return _BIZ_IMPACT.get(v.get("severity", "info"), _BIZ_IMPACT["low"])


def _get_remediation(v: dict) -> str:
    vtype = _classify_vuln_type(v.get("title", ""))
    if vtype and vtype in _REMEDIATION_BY_TYPE:
        return _REMEDIATION_BY_TYPE[vtype]
    return v.get("remediation", "") or "请检查并修复该问题"


def _score_class(score: int) -> str:
    if score >= 80:
        return "excellent"
    if score >= 60:
        return "good"
    if score >= 40:
        return "warning"
    return "danger"


def _overall_risk_label(counts: dict) -> str:
    """根据严重级别计数返回整体风险评级。"""
    if counts.get("critical", 0) > 0:
        return "高风险"
    if counts.get("high", 0) >= 3:
        return "高风险"
    if counts.get("high", 0) > 0 or counts.get("medium", 0) >= 5:
        return "中高风险"
    if counts.get("medium", 0) > 0:
        return "中风险"
    return "低风险"


def _risk_emoji(label: str) -> str:
    if "高" in label and "中" not in label:
        return "🔴"
    if "中高" in label:
        return "⚠️"
    if "中" in label:
        return "🟡"
    return "🟢"


# ---------------------------------------------------------------------------
# Vuln → dict conversion
# ---------------------------------------------------------------------------
def _vuln_to_dict(v) -> dict:
    return {
        "title": v.title or "",
        "cve_id": v.cve_id or "",
        "cvss_score": float(v.cvss_score) if v.cvss_score and v.cvss_score > 0 else _SEV_CVSS_DEFAULT.get(v.severity or "info", 0.0),
        "severity": v.severity or "info",
        "description": v.description or "",
        "remediation": v.remediation or "",
        "affected_asset": v.affected_asset or "",
        "evidence": getattr(v, "evidence", "") or v.reference or "",
    }


def _result_to_dict(r) -> dict:
    return {
        "ip": r.ip or "",
        "port": r.port or 0,
        "protocol": r.protocol or "",
        "service": r.service or "",
        "version": r.version or "",
        "state": r.state or "",
        "script_output": r.script_output or "",
    }


# ---------------------------------------------------------------------------
# Classification helpers: categorize vulnerabilities into security domains
# ---------------------------------------------------------------------------

# 安全响应头关键词映射
_HEADER_PATTERNS = {
    "X-Frame-Options": ["X-Frame-Options", "frame"],
    "X-XSS-Protection": ["X-XSS-Protection", "xss"],
    "Content-Security-Policy": ["Content-Security-Policy", "CSP"],
    "Strict-Transport-Security": ["HSTS", "Strict-Transport-Security"],
    "X-Content-Type-Options": ["X-Content-Type-Options", "nosniff"],
    "Referrer-Policy": ["Referrer-Policy"],
    "Permissions-Policy": ["Permissions-Policy"],
    "Access-Control-Allow-Origin": ["CORS", "Access-Control-Allow-Origin"],
}

# 安全域映射
_SECURITY_DOMAINS = {
    "网络层": ["port", "open", "filtered", "telnet", "ftp", "ssh", "rsh", "smb", "rdp", "mysql", "postgresql", "mongodb", "redis"],
    "传输层": ["tls", "ssl", "https", "downgrade", "hsts", "certificate", "cert", "version", "expir", "valid"],
    "应用层": ["x-frame", "xss", "csp", "cors", "cookie", "method", "exposed", "directory", "redirect", "upload", "lfi", "rfi"],
    "邮件安全": ["spf", "dmarc", "dkim", "mx", "ptr", "email", "mail"],
    "信息泄露": ["version", "exposed", "technology", "powered-by", "server", "swagger", "info.php", "phpinfo", "phpmyadmin", "config.php", "backup", "dump", "dumpfile", "sql", "database", "git", "svn", "env", "debug", "trace", "debug", "log", "error", "exception", "stack", "test", "dev", "staging", "admin", "login", "password", "secret", "key", "token", "api", "doc", "docs", "readme", "license", "changelog", "authors", "contributors", "contributing", "issues", "pull", "wiki", "source", "code", "src"],
}


def _classify_vuln(v: dict) -> str:
    """将漏洞按安全域分类。"""
    title_lower = (v.get("title") or "").lower()
    # 优先匹配 "Exposed:" 类漏洞 → 信息泄露
    if "exposed" in title_lower or "expos" in title_lower:
        return "信息泄露"
    if "missing" in title_lower or "without" in title_lower:
        return "应用层"
    for domain, keywords in _SECURITY_DOMAINS.items():
        for kw in keywords:
            if kw.lower() in title_lower:
                return domain
    return "应用层"


def _classify_headers(vulns: list) -> list:
    """从漏洞中提取安全响应头状态（接收全部漏洞，不局限于 web 类型）。"""
    import re as _re
    header_status = {}
    known_headers = ["X-Frame-Options", "X-XSS-Protection", "Content-Security-Policy",
                     "Strict-Transport-Security", "X-Content-Type-Options",
                     "Referrer-Policy", "Permissions-Policy", "Access-Control-Allow-Origin"]
    for v in vulns:
        title = v.get("title", "")
        title_lower = title.lower()
        matched_header = None
        # 标准模式匹配
        for header_name, patterns in _HEADER_PATTERNS.items():
            if any(p.lower() in title_lower for p in patterns):
                matched_header = header_name
                break
        # 额外匹配：标题中直接包含标准 header 名
        if not matched_header:
            for h in known_headers:
                if h.lower() in title_lower:
                    matched_header = h
                    break
        if matched_header and matched_header not in header_status:
            is_missing = "missing" in title_lower or "缺失" in title
            header_status[matched_header] = {
                "present": not is_missing,
                "value": v.get("evidence", ""),
                "title": title,
                "severity": v.get("severity", "info"),
                "description": v.get("description", ""),
                "remediation": v.get("remediation", ""),
            }
    # 确保所有已知头都在列表中
    result = []
    for name in _HEADER_PATTERNS:
        if name in header_status:
            hs = header_status[name]
            status = "✅" if hs["present"] else "❌ 缺失"
            if name == "Access-Control-Allow-Origin" and hs.get("value", "") == "*":
                status = "⚠️"
            result.append({
                "name": name,
                "status": status,
                "present": hs["present"],
                "value": hs["value"],
                "description": hs["description"],
                "remediation": hs["remediation"],
                "severity": hs["severity"],
            })
        else:
            result.append({
                "name": name,
                "status": "—",
                "present": None,
                "value": "",
                "description": "",
                "remediation": "",
                "severity": "info",
            })
    return result


def _classify_ports(results: list) -> dict:
    """从 ScanResult 中提取端口扫描结论。"""
    from urllib.parse import urlparse as _urlparse
    open_ports = [(r["ip"], r["port"], r["service"], r["state"]) for r in results if r.get("port")]
    open_list = []
    seen = set()
    for ip, port, svc, state in open_ports:
        if state == "open":
            display_ip = ip
            if ip and ("http" in ip or ("." in ip and not ip[0].isdigit())):
                try:
                    display_ip = _urlparse(ip).hostname or ip
                except Exception:
                    pass
            key = (display_ip, port)
            if key not in seen:
                seen.add(key)
                open_list.append((display_ip, port, svc or "—"))
    filtered_count = sum(1 for _, _, _, state in open_ports if state == "filtered")
    closed_count = sum(1 for _, _, _, state in open_ports if state == "closed")
    return {
        "open_ports": open_list,
        "total_open": len(open_list),
        "total_filtered": filtered_count,
        "total_closed": closed_count,
        "summary": f"共发现 {len(open_list)} 个端口开放，{filtered_count} 个被过滤" if open_list else "无端口扫描数据",
    }


def _classify_tls(vulns: list) -> list:
    """从 web type 漏洞中提取 TLS/SSL 信息。"""
    tls_items = []
    seen_titles = set()
    for v in vulns:
        title = v.get("title", "")
        title_lower = title.lower()
        if any(k in title_lower for k in ["tls", "ssl", "certificate", "cert", "expir"]):
            if title not in seen_titles:
                seen_titles.add(title)
                tls_items.append({
                    "title": title,
                    "severity": v.get("severity", "info"),
                    "evidence": v.get("evidence", ""),
                    "description": v.get("description", ""),
                    "remediation": v.get("remediation", ""),
                })
    return tls_items


def _classify_http_methods(vulns: list) -> list:
    return [v for v in vulns if "method" in v.get("title", "").lower()]


def _classify_sensitive_paths(vulns: list) -> list:
    paths = []
    sensitive_patterns = [
        "exposed", "redirect found", "directory accessible", 
        "git", "svn", "backup", "dump", "database", 
        "config", "phpinfo", "admin", "login",
        "swagger", "api-doc", "readme", "license",
        ".env", "wp-config", "myadmin", "info.php",
        "robots.txt", "sitemap.xml", "crossdomain.xml"
    ]
    
    for v in vulns:
        title = v.get("title", "")
        evidence = v.get("evidence", "")
        description = v.get("description", "")
        
        # 检查标题或描述中是否包含敏感路径关键词
        title_lower = title.lower()
        desc_lower = description.lower()
        
        if any(k in title_lower for k in sensitive_patterns) or any(k in desc_lower for k in sensitive_patterns):
            # 提取路径信息
            path = evidence or title
            if not path or "http" in path.lower():
                # 从描述中提取路径
                import re
                url_pattern = r'(/[a-zA-Z0-9\-_./]+)'
                match = re.search(url_pattern, description)
                if match:
                    path = match.group(1)
            
            # 确定状态码（从描述中提取）
            status_code = "200"
            if "404" in description or "not found" in description.lower():
                status_code = "404"
            elif "403" in description or "forbidden" in description.lower():
                status_code = "403"
            elif "500" in description or "error" in description.lower():
                status_code = "500"
            
            paths.append({
                "path": path[:100],  # 限制路径长度
                "status_code": status_code,
                "risk": v.get("severity", "info"),
                "description": description or "存在敏感信息泄露风险",
            })
    
    # 去重
    unique_paths = []
    seen_paths = set()
    for p in paths:
        path_key = p["path"]
        if path_key not in seen_paths:
            seen_paths.add(path_key)
            unique_paths.append(p)
    
    return unique_paths


def _classify_cors(vulns: list) -> list:
    return [v for v in vulns if "cors" in v.get("title", "").lower()]


def _classify_downgrade(vulns: list) -> list:
    return [v for v in vulns if "downgrade" in v.get("title", "").lower()]


def _classify_cookie(vulns: list) -> list:
    return [v for v in vulns if "cookie" in v.get("title", "").lower()]


def _classify_mail(vulns: list) -> list:
    return [v for v in vulns if v.get("type") == "mail" or any(k in v.get("title", "").lower() for k in ["spf", "dmarc", "dkim", "mx record", "ptr"])]


def _build_risk_matrix(vulns: list) -> list:
    """按安全域（网络层/传输层/应用层/邮件安全/信息泄露）5 维评级。"""
    domain_max_sev = {}
    domain_counts = defaultdict(int)
    domain_top_issue = {}
    for v in vulns:
        domain = _classify_vuln(v)
        domain_counts[domain] += 1
        rank = _sev_rank(v.get("severity", "info"))
        if domain not in domain_max_sev or rank > domain_max_sev[domain]:
            domain_max_sev[domain] = rank
            domain_top_issue[domain] = v.get("title", "")
    matrix = []
    for domain in ["网络层", "传输层", "应用层", "邮件安全", "信息泄露"]:
        rank = domain_max_sev.get(domain, 0)
        sev_label = "—"
        for s, r in _SEV_ORDER.items():
            if r == rank:
                sev_label = _SEV_LABELS[s]
                break
        if rank == 0:
            sev_label = "未发现风险"
            rank_display = "🟢"
        elif rank >= 4:
            rank_display = "🔴"
        elif rank >= 3:
            rank_display = "🟡"
        else:
            rank_display = "🟢"
        matrix.append({
            "domain": domain,
            "severity": sev_label,
            "rank": rank,
            "rank_display": rank_display,
            "count": domain_counts.get(domain, 0),
            "top_issue": domain_top_issue.get(domain, ""),
        })
    return matrix


def _build_remediation_plan(target_analyses: list) -> list:
    """从所有目标分析中构建 P0-P3 修复建议。"""
    plan = []
    seen = set()
    priority_map = {"critical": ("P0", "p0"), "high": ("P1", "p1"), "medium": ("P2", "p2"), "low": ("P3", "p3")}
    for ta in target_analyses:
        target_name = ta.get("target_name", "")
        for v in ta.get("all_vulns", []):
            sev = v.get("severity", "info")
            if sev not in priority_map:
                continue
            p, cls = priority_map[sev]
            key = v.get("remediation", v.get("title", ""))
            if key in seen:
                continue
            seen.add(key)
            plan.append({
                "priority": p,
                "priority_class": cls,
                "target": target_name,
                "category": v.get("title", "安全加固"),
                "recommendation": _get_remediation(v),
                "description": v.get("description", ""),
            })
    # 按 P0→P3 排序
    p_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    plan.sort(key=lambda x: p_order.get(x["priority"], 99))
    return plan[:30]


# ---------------------------------------------------------------------------
# Per-target analysis builder
# ---------------------------------------------------------------------------

def _analyze_target(target_name: str, vulns: list, results: list) -> dict:
    """对一个目标构建完整的维度分析。"""
    web_vulns = [v for v in vulns if v.get("type") == "web"]
    mail_vulns = _classify_mail(vulns)

    # 安全响应头
    headers = _classify_headers(vulns)

    # 端口扫描
    port_info = _classify_ports(results)

    # TLS
    tls_info = _classify_tls(web_vulns)

    # HTTP 方法
    http_methods = _classify_http_methods(web_vulns)

    # 敏感路径
    sensitive_paths = _classify_sensitive_paths(web_vulns)

    # CORS
    cors_info = _classify_cors(web_vulns)

    # HTTPS 降级
    downgrade_info = _classify_downgrade(web_vulns)

    # Cookie
    cookie_info = _classify_cookie(web_vulns)

    # 邮件安全
    mail_security = mail_vulns

    # 统计
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in vulns:
        s = v.get("severity", "info")
        if s in sev_counts:
            sev_counts[s] += 1

    # 非 web/mail 类漏洞
    other_vulns = [v for v in vulns if v.get("type") not in ("web", "mail") and not any(
        k in v.get("title", "").lower()
        for k in ["exposed", "redirect", "directory", "cors", "downgrade", "cookie", "method", "tls", "ssl", "hsts", "frame", "xss", "csp"]
    )]

    # 风险矩阵
    risk_matrix = _build_risk_matrix(vulns)

    # 基本信息（从 evidence/描述中提取）
    basic_info = _extract_basic_info(target_name, web_vulns, results, tls_info)

    return {
        "target_name": target_name,
        "all_vulns": vulns,
        "severity_counts": sev_counts,
        "overall_risk": _overall_risk_label(sev_counts),
        "basic_info": basic_info,
        "port_info": port_info,
        "security_headers": headers,
        "tls_info": tls_info,
        "http_methods": http_methods,
        "sensitive_paths": sensitive_paths,
        "cors_info": cors_info,
        "downgrade_info": downgrade_info,
        "cookie_info": cookie_info,
        "mail_security": mail_security,
        "other_vulns": other_vulns,
        "risk_matrix": risk_matrix,
    }


def _extract_basic_info(target_name: str, web_vulns: list, results: list, tls_info: list) -> dict:
    """提取目标基本信息。"""
    info = {"target": target_name, "ip": "", "tls_version": "", "ssl_cert": "", "server": "", "waf": "", "tech": ""}

    # 从 results 获取 IP
    if results:
        info["ip"] = results[0].get("ip", "")

    # 从 vulns 中提取信息（增强版，更精确的提取逻辑）
    server_patterns = ["Nginx", "Apache", "IIS", "Tomcat", "Jetty", "WebLogic", "WebSphere", "lighttpd", "Caddy", "HAProxy"]
    waf_patterns = ["WAF", "TencentWAF", "CloudWAF", "AWS WAF", "ModSecurity", "Safe3", "360WAF", "宝塔WAF", "阿里云WAF", "腾讯云WAF"]
    tech_patterns = ["PHP", "Java", "Node.js", "Python", "Ruby", "ASP.NET", "Django", "Flask", "Spring", "Express", "WordPress", "Drupal", "Joomla"]
    ssl_patterns = ["cert", "certificate", "SSL", "TLS", "expir", "过期", "valid"]

    # 从 vulns 中提取信息
    for v in web_vulns:
        title = v.get("title", "")
        ev = v.get("evidence", "").strip()
        description = v.get("description", "").strip()
        
        # TLS 版本
        if any(pattern in title.lower() for pattern in ["tls version", "tlsv", "ssl version", "sslv"]):
            if ev and "unknown" not in ev.lower() and "not specified" not in ev.lower():
                info["tls_version"] = ev
            else:
                info["tls_version"] = title
        
        # Web 服务器
        elif any(server in title for server in server_patterns):
            if ev and "unknown" not in ev.lower():
                info["server"] = ev
            else:
                server_name = next((s for s in server_patterns if s in title), "")
                if server_name and "exposed" in title.lower():
                    info["server"] = server_name
                else:
                    info["server"] = title.replace("Server: ", "").replace("Server detected: ", "").replace("Server version exposed: ", "")
        
        # WAF
        elif any(waf in title for waf in waf_patterns) or any(waf in ev for waf in waf_patterns):
            info["waf"] = ev or title
        
        # 技术栈
        elif any(tech in title for tech in tech_patterns) or "Detected technologies" in title:
            if ev and "unknown" not in ev.lower():
                # 多个技术用逗号分隔
                current_tech = info["tech"]
                if current_tech and ev != current_tech:
                    info["tech"] = f"{current_tech}, {ev}"
                else:
                    info["tech"] = ev
            else:
                tech_names = [t for t in tech_patterns if t in title]
                if tech_names:
                    info["tech"] = ", ".join(tech_names)
        
        # SSL 证书
        elif any(pattern in title.lower() for pattern in ssl_patterns) or "SSL" in title or "TLS" in title:
            cert_info = ev or description
            if cert_info and "unknown" not in cert_info.lower() and "not specified" not in cert_info.lower():
                if not info["ssl_cert"]:
                    info["ssl_cert"] = cert_info
                else:
                    # 合并多个证书信息
                    if cert_info not in info["ssl_cert"]:
                        info["ssl_cert"] = f"{info['ssl_cert']}; {cert_info}"

    # TLS 证书详情（从 tls_info 中补充）
    for t in tls_info:
        title = t.get("title", "").lower()
        ev = t.get("evidence", "").strip()
        description = t.get("description", "").strip()
        
        if any(pattern in title for pattern in ["cert", "certificate", "expir", "过期", "valid", "ssl", "tls"]):
            cert_info = ev or description
            if cert_info and "unknown" not in cert_info.lower() and "not specified" not in cert_info.lower():
                if not info["ssl_cert"]:
                    info["ssl_cert"] = cert_info
                elif cert_info not in info["ssl_cert"]:
                    info["ssl_cert"] = f"{info['ssl_cert']}; {cert_info}"

    # 清理和标准化字段
    for field in ["server", "waf", "tech"]:
        if info[field]:
            info[field] = info[field].replace("Technology stack exposed: ", "")
            info[field] = info[field].replace("version exposed: " , "")
            info[field] = info[field].replace(" detected", "")
            info[field] = info[field].strip(", ;")

    return info


# ---------------------------------------------------------------------------
# New data preparation functions for professional security reports
# ---------------------------------------------------------------------------


_BIZ_IMPACT = {
    "critical": "可能导致系统被完全控制、核心数据泄露或业务中断",
    "high": "可能导致敏感信息泄露、权限提升或服务中断",
    "medium": "存在安全隐患，可能被利用进行进一步攻击",
    "low": "安全风险较低，但建议修复以提升整体安全水平",
}


def _build_executive_summary(data: dict) -> dict:
    """根据 target_analyses 和 severity_counts 生成执行摘要数据。"""
    target_analyses = data.get("target_analyses", [])
    severity_counts = data.get("severity_counts", {})

    # 收集所有高危漏洞
    all_vulns = []
    for ta in target_analyses:
        for v in ta.get("all_vulns", []):
            all_vulns.append({**v, "target": ta["target_name"]})
    all_vulns.sort(key=lambda v: _sev_rank(v.get("severity", "info")), reverse=True)

    # 整体风险态势
    total = sum(severity_counts.values())
    critical = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    if critical > 0:
        assessment = f"本次评估发现 {critical} 个严重漏洞和 {high} 个高危漏洞，系统整体安全态势为高风险，需立即启动应急响应。"
    elif high >= 3:
        assessment = f"本次评估发现 {high} 个高危漏洞（无严重漏洞），系统整体安全态势为中高风险，建议在 7 天内完成修复。"
    elif high > 0:
        assessment = f"本次评估发现 {high} 个高危漏洞和 {severity_counts.get('medium', 0)} 个中危漏洞，系统存在明显安全隐患，需优先修复高危项。"
    elif severity_counts.get("medium", 0) > 0:
        assessment = f"本次评估未发现高危及以上漏洞，但存在 {severity_counts.get('medium', 0)} 个中危漏洞，建议持续关注并安排修复。"
    elif total > 0:
        assessment = f"本次评估共发现 {total} 个低风险项，系统整体安全态势良好，建议常规修复。"
    else:
        assessment = "本次评估未发现安全漏洞，系统整体安全态势良好。"

    # TOP 5 高危发现
    key_findings = []
    seen_titles = set()
    for v in all_vulns:
        title = v.get("title", "")
        if title in seen_titles:
            continue
        seen_titles.add(title)
        sev = v.get("severity", "info")
        if sev in ("critical", "high", "medium") and len(key_findings) < 5:
            key_findings.append({
                "title": title,
                "severity": sev,
                "severity_label": _SEV_LABELS.get(sev, sev),
                "business_impact": _get_business_impact(v),
                "target": v.get("target", ""),
            })

    # 优先级行动清单
    priority_actions = []
    if critical > 0:
        priority_actions.append({
            "priority": "P0",
            "action": f"立即修复 {critical} 个严重漏洞，阻止潜在的数据泄露或系统接管",
            "deadline": "24 小时内",
        })
    if high > 0:
        priority_actions.append({
            "priority": "P1",
            "action": f"修复 {high} 个高危漏洞，消除权限提升和服务中断风险",
            "deadline": "7 天内",
        })
    medium = severity_counts.get("medium", 0)
    if medium > 0:
        priority_actions.append({
            "priority": "P2",
            "action": f"安排修复 {medium} 个中危漏洞，降低组合攻击风险",
            "deadline": "30 天内",
        })
    low_info = severity_counts.get("low", 0) + severity_counts.get("info", 0)
    if low_info > 0:
        priority_actions.append({
            "priority": "P3",
            "action": f"在下一周期处理 {low_info} 个低危/信息级发现",
            "deadline": "计划修复",
        })

    # 战略建议
    strategic = ""
    if critical > 0:
        strategic = (
            "当前系统面临严重安全威胁，建议立即启动安全应急响应流程："
            "1) 隔离受影响系统，2) 修复严重漏洞，3) 全量排查潜在横向渗透路径，"
            "4) 建立持续监控机制，5) 制定中长期安全加固计划。同时建议引入 DevSecOps 流程，"
            "在 CI/CD 管线中加入自动化安全扫描，防止类似漏洞再次引入生产环境。"
        )
    elif high > 0:
        strategic = (
            "系统存在多个高危安全风险，建议采取以下措施："
            "1) 制定分优先级的修复计划，7 天内完成高危漏洞修复，"
            "2) 部署 WAF 作为临时缓解措施，3) 加强安全监控和日志审计，"
            "4) 建立定期安全评估机制（建议每季度一次），"
            "5) 对开发团队进行安全编码培训，从源头降低漏洞引入率。"
        )
    elif medium > 0:
        strategic = (
            "系统整体安全态势可控，但仍存在需要关注的中危风险项。"
            "建议：1) 将中危漏洞纳入迭代修复计划，"
            "2) 完善安全响应头配置（CSP、HSTS 等），"
            "3) 确保所有数据传输使用 TLS 1.2+，"
            "4) 定期执行自动化扫描，保持安全水位。"
        )
    else:
        strategic = (
            "系统整体安全态势良好。建议保持当前安全运维水平，"
            "持续进行定期扫描和评估，关注新增资产和变更带来的安全风险。"
        )

    return {
        "overall_assessment": assessment,
        "key_findings": key_findings,
        "priority_actions": priority_actions,
        "strategic_recommendation": strategic,
        "risk_summary": {
            "critical": critical,
            "high": high,
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
            "info": severity_counts.get("info", 0),
            "total": total,
        },
    }


# 攻击路径规则定义
_ATTACK_PATH_RULES = [
    {
        "path_name": "信息泄露 → 认证绕过",
        "trigger_categories": ["sensitive_paths", "cors_info", "cookie_info"],
        "enrich_categories": ["cookie_info", "cors_info"],
        "description": "攻击者利用敏感信息泄露获取系统内部结构，结合认证机制缺陷绕过访问控制",
    },
    {
        "path_name": "弱传输加密 → 中间人攻击",
        "trigger_categories": ["tls_info", "downgrade_info"],
        "enrich_categories": ["downgrade_info", "tls_info"],
        "description": "攻击者利用 TLS 配置缺陷或降级攻击，截获和篡改传输中的敏感数据",
    },
    {
        "path_name": "开放端口 → 服务渗透",
        "high_risk_ports": {22: "SSH", 3389: "RDP", 445: "SMB", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"},
        "description": "攻击者通过暴露的高危端口，尝试暴力破解或利用服务漏洞获取系统权限",
    },
    {
        "path_name": "默认配置 → 未授权访问",
        "trigger_severity": "info",
        "trigger_keywords": ["exposed", "default", "info.php", "phpinfo", "phpmyadmin", "admin", "config", "swagger", "api-doc", "git", "env", "backup", "dump"],
        "description": "攻击者利用默认配置或管理界面暴露，获取系统敏感信息或直接访问后台",
    },
]


def _build_attack_paths(target_analyses: list) -> list:
    """基于规则引擎构建攻击路径。"""
    paths = []

    for ta in target_analyses:
        target = ta.get("target_name", "")
        all_vulns = ta.get("all_vulns", [])

        # --- 规则 1: 信息泄露 → 认证绕过 ---
        rule = _ATTACK_PATH_RULES[0]
        has_sensitive = any(
            ta.get(cat)
            for cat in rule["trigger_categories"]
        )
        has_auth = any(
            ta.get(cat)
            for cat in rule["enrich_categories"]
        )
        if has_sensitive and has_auth:
            steps = []
            step_num = 0
            for cat in rule["trigger_categories"]:
                for v in ta.get(cat, [])[:2]:
                    step_num += 1
                    steps.append({
                        "step_num": step_num,
                        "vuln_title": v.get("title", ""),
                        "description": f"发现敏感信息: {v.get('title', '')}, "
                                        f"可能暴露系统内部结构或接口信息",
                    })
            for v in ta.get("cookie_info", [])[:1] or ta.get("cors_info", [])[:1]:
                step_num += 1
                steps.append({
                    "step_num": step_num,
                    "vuln_title": v.get("title", ""),
                    "description": f"利用认证缺陷: {v.get('title', '')}, 结合信息泄露实现认证绕过",
                })
            if steps:
                paths.append({
                    "path_name": rule["path_name"],
                    "target": target,
                    "steps": steps,
                    "impact_description": rule["description"],
                    "severity": "high",
                })

        # --- 规则 2: 弱传输加密 → 中间人攻击 ---
        rule = _ATTACK_PATH_RULES[1]
        has_tls = any(ta.get(cat) for cat in rule["trigger_categories"])
        if has_tls:
            steps = []
            step_num = 0
            for cat in rule["trigger_categories"]:
                for v in ta.get(cat, [])[:2]:
                    step_num += 1
                    steps.append({
                        "step_num": step_num,
                        "vuln_title": v.get("title", ""),
                        "description": f"TLS 配置缺陷: {v.get('title', '')}, "
                                        f"为中间人攻击创造条件",
                    })
            for v in ta.get("downgrade_info", [])[:1]:
                step_num += 1
                steps.append({
                    "step_num": step_num,
                    "vuln_title": v.get("title", ""),
                    "description": f"攻击者可强制降级加密协议，截获明文传输的敏感数据",
                })
            if steps:
                paths.append({
                    "path_name": rule["path_name"],
                    "target": target,
                    "steps": steps,
                    "impact_description": rule["description"],
                    "severity": "high",
                })

        # --- 规则 3: 开放端口 → 服务渗透 ---
        rule = _ATTACK_PATH_RULES[2]
        port_map = rule["high_risk_ports"]
        open_ports = ta.get("port_info", {}).get("open_ports", [])
        risk_ports_found = []
        for p in open_ports:
            port_num = p[1] if isinstance(p, (list, tuple)) else p.get("port", 0)
            if port_num in port_map:
                risk_ports_found.append((port_num, port_map[port_num]))
        if risk_ports_found:
            steps = []
            step_num = 0
            # 查找与端口相关的漏洞
            for port_num, svc_name in risk_ports_found[:3]:
                step_num += 1
                steps.append({
                    "step_num": step_num,
                    "vuln_title": f"{svc_name} 服务端口 {port_num} 对外暴露",
                    "description": f"{svc_name} 服务（端口 {port_num}）直接暴露在公网，"
                                    f"可能被暴力破解或利用已知漏洞入侵",
                })
                # 关联漏洞
                related = [v for v in all_vulns
                           if str(port_num) in v.get("evidence", "") or svc_name.lower() in v.get("title", "").lower()]
                for v in related[:1]:
                    step_num += 1
                    steps.append({
                        "step_num": step_num,
                        "vuln_title": v.get("title", ""),
                        "description": f"利用 {svc_name} 服务漏洞进一步渗透系统",
                    })
            if steps:
                paths.append({
                    "path_name": rule["path_name"],
                    "target": target,
                    "steps": steps,
                    "impact_description": rule["description"],
                    "severity": "critical" if any(p[0] in (22, 3389, 445) for p in risk_ports_found) else "high",
                })

        # --- 规则 4: 默认配置 → 未授权访问 ---
        rule = _ATTACK_PATH_RULES[3]
        config_vulns = []
        for v in all_vulns:
            title_lower = (v.get("title", "") or "").lower()
            if v.get("severity") == rule["trigger_severity"] and \
               any(kw in title_lower for kw in rule["trigger_keywords"]):
                config_vulns.append(v)
        if config_vulns:
            steps = []
            for i, v in enumerate(config_vulns[:3]):
                steps.append({
                    "step_num": i + 1,
                    "vuln_title": v.get("title", ""),
                    "description": f"发现默认配置或管理界面: {v.get('title', '')}, "
                                    f"攻击者可获取系统敏感信息或直接访问后台",
                })
            paths.append({
                "path_name": rule["path_name"],
                "target": target,
                "steps": steps,
                "impact_description": rule["description"],
                "severity": "high",
            })

        # --- 兜底: 高危漏洞单步路径 ---
        high_vulns = [v for v in all_vulns if _sev_rank(v.get("severity", "info")) >= 4]
        used_titles = set()
        for p in paths:
            for s in p.get("steps", []):
                used_titles.add(s.get("vuln_title", ""))
        for v in high_vulns:
            if v.get("title", "") not in used_titles:
                paths.append({
                    "path_name": f"独立风险: {v.get('title', '')}",
                    "target": target,
                    "steps": [{
                        "step_num": 1,
                        "vuln_title": v.get("title", ""),
                        "description": v.get("description", "") or v.get("title", ""),
                    }],
                    "impact_description": _get_business_impact(v),
                    "severity": v.get("severity", "high"),
                })

    return paths


def _build_remediation_timeline(target_analyses: list) -> list:
    """按优先级构建修复时间线。"""
    timeline = []
    seen = set()

    for ta in target_analyses:
        target = ta.get("target_name", "")
        for v in ta.get("all_vulns", []):
            title = v.get("title", "")
            sev = v.get("severity", "info")
            remediation = _get_remediation(v)

            # 去重
            key = f"{target}:{title}"
            if key in seen:
                continue
            seen.add(key)

            # 确定优先级
            title_lower = title.lower()
            if sev == "critical":
                priority = "P0"
                deadline = "立即整改（24h）"
            elif sev == "high":
                # 可被直接利用的 high 归 P0
                if any(kw in title_lower for kw in ["rce", "remote code", "sql injection", "xss", "command injection", "ssrf"]):
                    priority = "P0"
                    deadline = "立即整改（24h）"
                else:
                    priority = "P1"
                    deadline = "7 天内修复"
            elif sev == "medium":
                priority = "P2"
                deadline = "30 天内修复"
            else:
                priority = "P3"
                deadline = "计划修复"

            # 生成验证命令
            if any(kw in title_lower for kw in ["tls", "ssl", "certificate", "cert", "hsts"]):
                verification = f"使用 openssl s_client -connect {target}:443 -tls1_2 验证"
            elif any(kw in title_lower for kw in ["header", "x-frame", "xss", "csp", "content-security", "hsts", "referrer", "cors"]):
                verification = f"curl -I https://{target} 检查响应头"
            elif "port" in title_lower or any(kw in title_lower for kw in ["ssh", "rdp", "smb", "mysql", "postgresql", "redis", "mongodb"]):
                # 提取端口号（如果有）
                import re
                port_match = re.search(r'(\d{2,5})', title)
                port_str = port_match.group(1) if port_match else "<port>"
                verification = f"nmap -p {port_str} {target} 验证端口状态"
            else:
                verification = "重新执行扫描验证"

            timeline.append({
                "vuln_title": title,
                "target": target,
                "severity": sev,
                "priority": priority,
                "deadline": deadline,
                "recommendation": remediation,
                "verification": verification,
            })

    # 按优先级排序
    p_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    timeline.sort(key=lambda x: (p_order.get(x["priority"], 99), _sev_rank(x["severity"])))

    # 按 priority 分组（模板按组遍历，key 避开 dict.items()）
    priority_labels = {
        "P0": ("🔴 P0 立即整改", "立即整改（24h）"),
        "P1": ("🟠 P1 7天内整改", "7 天内修复"),
        "P2": ("🟡 P2 30天内整改", "30 天内修复"),
        "P3": ("🟢 P3 计划内修复", "计划修复"),
    }
    grouped_timeline = []
    for p_key in ["P0", "P1", "P2", "P3"]:
        items = [t for t in timeline if t["priority"] == p_key]
        if items:
            label, deadline = priority_labels.get(p_key, (p_key, ""))
            grouped_timeline.append({
                "priority": label,
                "deadline": deadline,
                "category": None,
                "remediation_items": items,
            })
    return grouped_timeline


def _build_scan_config(data: dict) -> dict:
    """构建扫描配置信息。"""
    task = data.get("task")
    engine_str = task.get("engine", "") if task else ""

    # 构建工具列表
    tools = []
    engines_lower = engine_str.lower()
    if "nmap" in engines_lower:
        tools.append({"name": "Nmap", "version": "N/A", "purpose": "网络端口扫描与服务识别"})
    if "nuclei" in engines_lower:
        tools.append({"name": "Nuclei", "version": "N/A", "purpose": "Web 漏洞扫描（CVE/配置/信息泄露）"})
    if not tools:
        # 默认从 engine 字符串解析
        for eng in engine_str.split(","):
            eng = eng.strip()
            if eng:
                tools.append({"name": eng, "version": "N/A", "purpose": "安全扫描引擎"})
    if not tools:
        tools.append({"name": "自动化扫描引擎", "version": "N/A", "purpose": "安全扫描引擎"})

    # 扫描范围
    scope = task.get("target", "") if task else "未指定"

    return {
        "tools": tools,
        "scope": scope,
        "limitations": [
            "本次测试仅覆盖 Web 应用层安全检查",
            "未包含内网渗透测试",
            "未包含社会工程学测试",
            "未包含物理安全检查",
        ],
        "standards": ["CVSS v3.1 通用漏洞评分系统", "OWASP Top 10 2021"],
    }


# ---------------------------------------------------------------------------
# Main data collector
# ---------------------------------------------------------------------------

def _collect_report_data(db: Session, task, results, vulns, report_id, now):
    """收集报告数据，按目标分组。"""
    from urllib.parse import urlparse as _urlparse

    # 获取实际执行的引擎列表（从 ScanStage）
    actual_engines = list(dict.fromkeys(
        s.engine for s in db.query(ScanStage).filter(ScanStage.task_id == task.id, ScanStage.status == "completed").order_by(ScanStage.order).all() if s.engine
    ))

    # 将 ORM 对象转为 dict
    vuln_dicts = [_vuln_to_dict(v) for v in vulns]
    result_dicts = [_result_to_dict(r) for r in results]
    
    # 漏洞去重：按漏洞标题去重合并，避免同一漏洞在多端口重复出现
    unique_vulns = []
    seen_titles = set()
    for v in vuln_dicts:
        title = v.get("title", "").strip()
        if title and title not in seen_titles:
            seen_titles.add(title)
            unique_vulns.append(v)
        else:
            # 如果已存在相同标题的漏洞，合并证据和描述
            existing_v = next((uv for uv in unique_vulns if uv.get("title", "").strip() == title), None)
            if existing_v and v.get("evidence") and v.get("evidence") not in existing_v.get("evidence", ""):
                if existing_v["evidence"]:
                    existing_v["evidence"] = f"{existing_v['evidence']}; {v['evidence']}"
                else:
                    existing_v["evidence"] = v["evidence"]

    # 构建 Asset UUID -> 可读名称映射（ip_address 可能是多个 URL 空格拼接）
    asset_ids = set(v.get("affected_asset") for v in vuln_dicts if v.get("affected_asset"))
    asset_map = {}
    for aid in asset_ids:
        if not aid:
            continue
        asset = db.query(Asset).filter(Asset.id == aid).first()
        if asset and asset.ip_address:
            first_url = asset.ip_address.strip().split()[0]
            parsed = _urlparse(first_url)
            hostname = parsed.hostname or first_url.split(":")[0].split("/")[0]
            asset_map[aid] = hostname

    # 按目标分组
    targets = defaultdict(lambda: {"vulns": [], "results": []})
    for v in unique_vulns:
        # 优先通过 Asset 映射获取可读域名/IP
        target_key = asset_map.get(v.get("affected_asset", ""), "")
        if not target_key:
            evidence = v.get("evidence", "")
            if evidence:
                parsed = _urlparse(evidence)
                target_key = parsed.hostname or evidence.split(":")[0].split("/")[0]
        if not target_key and task and task.target:
            target_key = task.target.strip().split(",")[0].strip()
        if not target_key:
            target_key = "未知目标"
        targets[target_key]["vulns"].append(v)

    for r in result_dicts:
        target_key = r.get("ip", "") or "未知目标"
        if target_key not in targets:
            targets[target_key] = {"vulns": [], "results": []}
        targets[target_key]["results"].append(r)

    # 也按 task.target 分组
    if task and task.target:
        for t in task.target.split(","):
            t = t.strip()
            if t and t not in targets:
                targets[t] = {"vulns": [], "results": []}

    # 合并同一目标的 IP 和域名（IP 结果归入 task.target 域名下）
    if task and task.target:
        primary_targets = [t.strip() for t in task.target.split(",") if t.strip()]
        # DNS 解析：域名 -> IP 列表
        import socket
        domain_ips = {}
        for domain in primary_targets:
            # 提取纯域名（去掉协议和端口）
            parsed = _urlparse(domain)
            hostname = parsed.hostname or domain.split(":")[0].split("/")[0]
            try:
                ips = set(r[4][0] for r in socket.getaddrinfo(hostname, None))
                domain_ips[hostname] = ips
            except Exception:
                pass
        # 把 IP 目标的数据合并到对应的域名目标
        ip_to_merge = set()
        for target_key in list(targets.keys()):
            if target_key in primary_targets:
                continue
            # 检查这个 IP 是否属于某个域名
            for domain, ips in domain_ips.items():
                if target_key in ips:
                    # 合并
                    targets[domain]["vulns"].extend(targets[target_key]["vulns"])
                    targets[domain]["results"].extend(targets[target_key]["results"])
                    ip_to_merge.add(target_key)
                    break
        for ip in ip_to_merge:
            del targets[ip]

    # 按目标构建分析
    target_analyses = []
    for target_name in sorted(targets.keys()):
        ta = _analyze_target(target_name, targets[target_name]["vulns"], targets[target_name]["results"])
        target_analyses.append(ta)

    # 全局统计
    total_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for ta in target_analyses:
        for sev, cnt in ta["severity_counts"].items():
            total_sev[sev] += cnt

    security_score = max(0, 100 - total_sev["critical"] * 10 - total_sev["high"] * 5 - total_sev["medium"] * 2)

    # 修复建议
    remediation_plan = _build_remediation_plan(target_analyses)

    # 对比表（多目标）
    comparison = _build_comparison_table(target_analyses)

    # 合规数据
    compliance_data = _build_compliance_data(db)

    # 全局指标
    metrics = _build_metrics(db)

    return {
        "title": "",
        "report_id": report_id,
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "generator": "",
        "security_score": security_score,
        "score_class": _score_class(security_score),
        "total_vulns": len(vuln_dicts),
        "severity_counts": total_sev,
        "severity_labels": _SEV_LABELS,
        "sev_order": _SEV_ORDER,
        "task": {
            "name": task.name,
            "target": task.target,
            "engine": ", ".join(actual_engines) if actual_engines else task.engine,
            "scan_type": getattr(task, "mode", None) or task.scan_type,
            "status": task.status,
            "started_at": task.started_at.isoformat() if task.started_at else "",
            "completed_at": task.completed_at.isoformat() if task.completed_at else "",
            "environment_type": getattr(task, "environment_type", ""),
        } if task else None,
        "scan_date": now.strftime("%Y-%m-%d"),
        "checker": "KJ Security 安全团队",
        "auth_scope": "Web 应用层安全检查（已获授权）",
        "classification": "内部机密",
        "total_assets": db.query(Asset).count(),
        "target_analyses": target_analyses,
        "comparison": comparison,
        "remediation_plan": remediation_plan,
        "metrics": metrics,
        "compliance_summary": compliance_data["summary"],
        "compliance_details": compliance_data["details"],
        # 兼容旧模板字段
        "results": result_dicts,
        "vulns_by_severity": {sev: [v for v in vuln_dicts if v["severity"] == sev] for sev in ["critical", "high", "medium", "low", "info"]},
        "scanned_hosts": len(set(r["ip"] for r in result_dicts if r["ip"])),
        "open_ports": len(set((r["ip"], r["port"]) for r in result_dicts if r["ip"] and r["port"])),
        "services_count": len(set((r["service"], r["version"]) for r in result_dicts if r["service"])),
        "analysis": _build_legacy_analysis(total_sev, result_dicts),
    }


def _build_comparison_table(target_analyses: list) -> list:
    """构建多目标对比表。"""
    if len(target_analyses) < 2:
        return []
    items = ["安全响应头（通过数）", "TLS 版本", "开放端口数", "HTTPS 降级", "CORS 配置", "邮件安全", "整体风险"]
    comparison = []
    for item in items:
        row = {"item": item}
        for ta in target_analyses:
            val = "—"
            if "安全响应头" in item:
                passed = sum(1 for h in ta["security_headers"] if h["present"] is True)
                total = sum(1 for h in ta["security_headers"] if h["present"] is not None)
                val = f"{passed}/{total}" if total else "—"
            elif "TLS" in item:
                val = ta["basic_info"].get("tls_version") or "—"
            elif "端口" in item:
                val = str(ta["port_info"]["total_open"])
            elif "降级" in item:
                val = "🔴 存在" if ta["downgrade_info"] else "✅ 无"
            elif "CORS" in item:
                if ta["cors_info"]:
                    val = "⚠️ 需检查"
                else:
                    val = "—"
            elif "邮件" in item:
                if ta["mail_security"]:
                    val = f"⚠️ {len(ta['mail_security'])} 项"
                else:
                    val = "—"
            elif "风险" in item:
                val = f"{_risk_emoji(ta['overall_risk'])} {ta['overall_risk']}"
            row[ta["target_name"]] = val
        comparison.append(row)
    return comparison


# ---------------------------------------------------------------------------
# Legacy compliance / metrics / analysis helpers (kept for backward compat)
# ---------------------------------------------------------------------------

def _build_compliance_data(db: Session) -> dict:
    try:
        from models.compliance import ComplianceMapping
        from sqlalchemy import or_
        from services.init_compliance import STANDARDS

        SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        summary = []
        details = {}

        for key, info in STANDARDS.items():
            reqs = db.query(ComplianceMapping).filter(ComplianceMapping.standard == key).all()
            if not reqs:
                continue
            passed = failed = pending = 0
            domain_items = []
            for req in reqs:
                q = db.query(Vulnerability).filter(Vulnerability.status.in_(["open", "confirmed", "fixing"]))
                sev = req.related_severity
                if sev and sev != "all":
                    min_level = SEVERITY_ORDER.get(sev, 0)
                    conditions = [Vulnerability.severity == s for s, level in SEVERITY_ORDER.items() if level >= min_level]
                    if conditions:
                        q = q.filter(or_(*conditions))
                vuln_count = q.count()
                if vuln_count > 0:
                    failed += 1; status = "fail"; status_label = "不通过"
                elif req.check_type == "manual":
                    pending += 1; status = "pending"; status_label = "待检查"
                else:
                    passed += 1; status = "pass"; status_label = "通过"
                req_id = req.requirement_id
                domain = "通用"
                for prefix, name in {
                    "DJCP-3.1": "安全物理环境", "DJCP-3.2": "安全通信网络",
                    "DJCP-3.3": "安全区域边界", "DJCP-3.4": "安全计算环境",
                    "DJCP-3.5": "安全管理中心", "DJCP-3.6": "安全建设管理",
                    "DJCP-3.7": "安全运维管理",
                }.items():
                    if req_id.startswith(prefix):
                        domain = name; break
                domain_items.append({"requirement_id": req_id, "requirement_name": req.requirement_name,
                                      "check_type": req.check_type, "status": status,
                                      "status_label": status_label, "vuln_count": vuln_count})
            total = len(reqs)
            summary.append({"name": info["name"], "total": total, "passed": passed, "failed": failed,
                            "compliance_rate": round(passed / total * 100, 1) if total else 100})
            details[info["name"]] = domain_items
        return {"summary": summary, "details": details}
    except Exception:
        return {"summary": [], "details": {}}


def _build_metrics(db: Session) -> list:
    metrics = []
    total_vulns = db.query(Vulnerability).count()
    fixed_vulns = db.query(Vulnerability).filter(Vulnerability.status == "fixed").count()
    open_vulns = db.query(Vulnerability).filter(Vulnerability.status.in_(["open", "confirmed", "fixing"])).count()
    total_assets = db.query(Asset).count()
    if total_vulns > 0:
        metrics.append({"name": "漏洞修复率", "value": f"{round(fixed_vulns / total_vulns * 100, 1)}%", "description": "已修复漏洞 / 漏洞总数"})
    else:
        metrics.append({"name": "漏洞修复率", "value": "N/A", "description": "暂无漏洞数据"})
    metrics.append({"name": "漏洞总数", "value": str(total_vulns), "description": "所有已发现的漏洞"})
    metrics.append({"name": "未修复漏洞", "value": str(open_vulns), "description": "状态为 open/confirmed/fixing 的漏洞"})
    metrics.append({"name": "资产总数", "value": str(total_assets), "description": "已登记的资产数量"})
    high_open = db.query(Vulnerability).filter(
        Vulnerability.status.in_(["open", "confirmed", "fixing"]),
        Vulnerability.severity.in_(["critical", "high"]),
    ).count()
    metrics.append({"name": "高危未修复", "value": str(high_open), "description": "严重和高危级别未修复漏洞"})
    return metrics


def _build_legacy_analysis(sev_counts: dict, result_dicts: list) -> dict:
    analysis = {"risk_assessment": [], "port_analysis": [], "summary": ""}
    if sev_counts["critical"] > 0:
        analysis["risk_assessment"].append({"level": "critical", "finding": f"发现 {sev_counts['critical']} 个严重漏洞，需立即修复", "recommendation": "建议在24小时内启动紧急修复流程"})
    if sev_counts["high"] > 0:
        analysis["risk_assessment"].append({"level": "high", "finding": f"发现 {sev_counts['high']} 个高危漏洞", "recommendation": "建议在7天内完成修复"})
    if sev_counts["medium"] > 0:
        analysis["risk_assessment"].append({"level": "medium", "finding": f"发现 {sev_counts['medium']} 个中危漏洞", "recommendation": "建议在30天内安排修复"})
    hosts = set(r["ip"] for r in result_dicts if r["ip"])
    total_open = sum(1 for r in result_dicts if r.get("state") == "open")
    total_filtered = sum(1 for r in result_dicts if r.get("state") == "filtered")
    analysis["port_analysis"].append({"level": "info", "finding": f"共扫描 {len(hosts)} 个主机，{total_open} 个端口开放，{total_filtered} 个端口被过滤", "recommendation": "建议仅保留必要服务端口"})
    if sev_counts["critical"] == 0 and sev_counts["high"] == 0:
        analysis["summary"] = "整体风险可控，未发现严重或高危漏洞。"
    elif sev_counts["critical"] > 0:
        analysis["summary"] = "当前安全态势较差，存在严重漏洞需立即处置。"
    elif sev_counts["high"] > 0:
        analysis["summary"] = "当前存在高危漏洞，安全态势需关注。"
    else:
        analysis["summary"] = "当前未发现严重或高危漏洞，但存在中低风险项。"
    return analysis


# ===========================================================================
# HTML generation
# ===========================================================================

def _generate_html(db, task, results, vulns, title, now, report_id):
    from jinja2 import Environment, FileSystemLoader
    template_dir = os.path.join(os.path.dirname(__file__), "..", "templates", "reports")
    env = Environment(loader=FileSystemLoader(template_dir))
    tpl = env.get_template("security_report.html")

    data = _collect_report_data(db, task, results, vulns, report_id, now)
    data["title"] = title
    data["generator"] = "KJ Security"

    # 补充专业报告数据
    data["executive_summary"] = _build_executive_summary(data)
    data["attack_paths"] = _build_attack_paths(data["target_analyses"])
    data["remediation_timeline"] = _build_remediation_timeline(data["target_analyses"])
    data["scan_config"] = _build_scan_config(data)

    return tpl.render(**data)


# ===========================================================================
# PDF generation
# ===========================================================================

def _generate_pdf(db, task, results, vulns, title, now, report_id, file_path):
    """使用 wkhtmltopdf 将 HTML 渲染为 PDF（支持完整排版）。"""
    # 1. 先用 _generate_html() 生成完整 HTML
    html_content = _generate_html(db, task, results, vulns, title, now, report_id)

    # 2. 写入临时 HTML 文件
    tmp_html = file_path.replace(".pdf", ".tmp.html")
    with open(tmp_html, "w", encoding="utf-8") as f:
        f.write(html_content)

    # 3. 调用 wkhtmltopdf
    import subprocess
    cmd = [
        "wkhtmltopdf",
        "--page-size", "A4",
        "--margin-top", "20mm",
        "--margin-bottom", "20mm",
        "--margin-left", "20mm",
        "--margin-right", "20mm",
        "--encoding", "utf-8",
        "--enable-local-file-access",
        "--no-stop-slow-scripts",
        tmp_html, file_path
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

    # 4. 清理临时文件
    os.unlink(tmp_html)

    if result.returncode != 0:
        raise RuntimeError(f"wkhtmltopdf failed: {result.stderr}")

    return file_path


# ============================================================================
# [LEGACY] 旧版 fpdf2 PDF 生成代码 — 保留用于回退参考
# ============================================================================
# def _generate_pdf(db, task, results, vulns, title, now, report_id, file_path):
#     """使用 fpdf2 + NotoSansCJK 生成 PDF（快速，支持中文）。"""
#     from fpdf import FPDF
#     data = _collect_report_data(db, task, results, vulns, report_id, now)
#
#     FONT_R = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"
#     FONT_B = "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"
#
#     class RptPDF(FPDF):
#         def footer(self):
#             self.set_y(-15)
#             self.set_font("Noto", size=8)
#             self.set_text_color(150, 150, 150)
#             self.cell(0, 10, f"第 {self.page_no()} 页 / 共 {{nb}} 页", align="C")
#
#     pdf = RptPDF()
#     pdf.alias_nb_pages()
#     pdf.add_font("Noto", "", FONT_R)
#     pdf.add_font("Noto", "B", FONT_B)
#     pdf.set_auto_page_break(auto=True, margin=25)

    #     # ===== 封面 =====
    #     pdf.add_page()
    #     pdf.ln(60)
    #     pdf.set_font("Noto", "B", 28)
    #     pdf.set_text_color(26, 115, 232)
    #     pdf.cell(0, 15, title, align="C", new_x="LMARGIN", new_y="NEXT")
    #     pdf.ln(5)
    #     pdf.set_draw_color(26, 115, 232)
    #     pdf.set_line_width(1)
    #     pdf.line(60, pdf.get_y(), pdf.w - 60, pdf.get_y())
    #     pdf.ln(15)
    #     pdf.set_font("Noto", size=16)
    #     pdf.set_text_color(100, 100, 100)
    #     pdf.cell(0, 10, "安全评估报告", align="C", new_x="LMARGIN", new_y="NEXT")
    #     pdf.ln(30)
    #     pdf.set_font("Noto", size=11)
    #     pdf.set_text_color(80, 80, 80)
    #     scan_date = data.get("scan_date", now.strftime("%Y-%m-%d"))
    #     for line in [
    #         f"报告编号：{report_id[:12]}",
    #         f"检查日期：{scan_date}",
    #         "检查人员：KJ Security（自动化扫描）",
    #         "授权范围：Web 应用层安全检查（已获授权）",
    #         "版本：V2.0",
    #     ]:
    #         pdf.cell(0, 8, line, align="C", new_x="LMARGIN", new_y="NEXT")
    #
    #     # ===== 目录 =====
    #     pdf.add_page()
    #     pdf.set_font("Noto", "B", 18)
    #     pdf.set_text_color(26, 115, 232)
    #     pdf.cell(0, 12, "目 录", new_x="LMARGIN", new_y="NEXT")
    #     pdf.ln(5)
    #     pdf.set_draw_color(26, 115, 232)
    #     pdf.set_line_width(0.5)
    #     pdf.line(10, pdf.get_y(), pdf.w - 10, pdf.get_y())
    #     pdf.ln(10)
    #     toc_items = ["一、检查概览"]
    #     target_analyses = data.get("target_analyses", [])
    #     for i, ta in enumerate(target_analyses):
    #         num = _chinese_num(i + 2)
    #         toc_items.append(f"{num}、{ta['target_name']} 详细分析")
    #     if len(target_analyses) > 1:
    #         toc_items.append(f"{_chinese_num(2 + len(target_analyses))}、多目标对比表")
    #     rem_idx = 2 + len(target_analyses) + (1 if len(target_analyses) > 1 else 0)
    #     disc_idx = rem_idx + 1
    #     toc_items.append(f"{_chinese_num(rem_idx)}、修复建议")
    #     toc_items.append(f"{_chinese_num(disc_idx)}、免责声明")
    #
    #     pdf.set_font("Noto", size=12)
    #     pdf.set_text_color(50, 50, 50)
    #     for item in toc_items:
    #         pdf.cell(0, 10, item, new_x="LMARGIN", new_y="NEXT")
    #
    #     # ===== 一、检查概览 =====
    #     pdf.add_page()
    #     pdf.set_font("Noto", "B", 16)
    #     pdf.set_text_color(26, 115, 232)
    #     pdf.cell(0, 12, "一、检查概览", new_x="LMARGIN", new_y="NEXT")
    #     pdf.ln(5)
    #
    #     severity_counts = data.get("severity_counts", {})
    #     security_score = data.get("security_score", 0)
    #     total_vulns = data.get("total_vulns", 0)
    #     pdf.set_font("Noto", "B", 11)
    #     pdf.set_text_color(0, 0, 0)
    #     pdf.multi_cell(0, 8, f"安全评分：{security_score}  |  漏洞总数：{total_vulns}  |  严重：{severity_counts.get('critical', 0)}  |  高危：{severity_counts.get('high', 0)}  |  中危：{severity_counts.get('medium', 0)}  |  低危：{severity_counts.get('low', 0)}")
    #     pdf.ln(8)
    #
    #     task_info = data.get("task")
    #     if task_info:
    #         pdf.set_font("Noto", "B", 12)
    #         pdf.cell(0, 8, "扫描任务信息", new_x="LMARGIN", new_y="NEXT")
    #         pdf.ln(3)
    #         info_rows = [
    #             ("任务名称", task_info.get("name", "")),
    #             ("扫描目标", task_info.get("target", "")),
    #             ("扫描引擎", task_info.get("engine", "")),
    #             ("扫描策略", task_info.get("scan_type", "")),
    #             ("开始时间", task_info.get("started_at", "")),
    #             ("完成时间", task_info.get("completed_at", "")),
    #         ]
    #         for label, val in info_rows:
    #             pdf.set_font("Noto", "B", 10)
    #             pdf.cell(45, 7, label, border=1)
    #             pdf.set_font("Noto", size=10)
    #             pdf.cell(0, 7, str(val), border=1, new_x="LMARGIN", new_y="NEXT")
    #         pdf.ln(8)
    #
    #     if target_analyses:
    #         pdf.set_font("Noto", "B", 12)
    #         pdf.cell(0, 8, "扫描目标汇总", new_x="LMARGIN", new_y="NEXT")
    #         pdf.ln(3)
    #         _pdf_table_header(pdf, ["域名/IP", "漏洞数", "开放端口", "整体风险"])
    #         for ta in target_analyses:
    #             risk = _risk_label(ta.get("overall_risk", ""))
    #             _pdf_table_row(pdf, [ta.get("target_name", ""), str(ta.get("vuln_count", 0)), str(ta.get("port_count", 0)), risk])
    #         pdf.ln(8)
    #
    #     # ===== 各目标详细分析 =====
    #     for idx, ta in enumerate(target_analyses):
    #         pdf.add_page()
    #         ch = _chinese_num(idx + 2)
    #         pdf.set_font("Noto", "B", 16)
    #         pdf.set_text_color(26, 115, 232)
    #         target_name = ta.get("target_name", "")
    #         pdf.cell(0, 12, f"{ch}、{target_name} 详细分析", new_x="LMARGIN", new_y="NEXT")
    #         pdf.ln(5)
    #         pdf.set_text_color(0, 0, 0)
    #
    #         # 基本信息
    #         pdf.set_font("Noto", "B", 12)
    #         pdf.cell(0, 8, f"{ch}.1 基本信息", new_x="LMARGIN", new_y="NEXT")
    #         pdf.ln(3)
    #         basic = ta.get("basic_info", {})
    #         bi_rows = [
    #             ("IP 地址", target_name),
    #             ("整体风险评级", _risk_label(ta.get("overall_risk", ""))),
    #             ("TLS 版本", basic.get("tls_version", "") or "" or "-"),
    #             ("SSL 证书", (basic.get("ssl_cert", "") or "") or "-"),
    #             ("Web 服务器", basic.get("web_server", "") or "-"),
    #             ("WAF", basic.get("waf", "") or "-"),
    #             ("检测到的技术", basic.get("tech", "") or "-"),
    #         ]
    #         for label, val in bi_rows:
    #             pdf.set_font("Noto", "B", 10)
    #             pdf.cell(45, 7, label, border=1)
    #             pdf.set_font("Noto", size=10)
    #             pdf.cell(0, 7, str(val)[:80], border=1, new_x="LMARGIN", new_y="NEXT")
    #         pdf.ln(8)
    #
    #         # 端口扫描
    #         ports = ta.get("port_info", {}).get("open_ports", [])
    #         if ports:
    #             pdf.set_font("Noto", "B", 12)
    #             pdf.cell(0, 8, f"{ch}.2 端口扫描", new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(3)
    #             open_count = len(ports)
    #             filtered_count = ta.get("port_info", {}).get("total_filtered", 0)
    #             pdf.set_font("Noto", size=10)
    #             pdf.set_text_color(56, 142, 60)
    #             pdf.cell(0, 7, f"共发现 {open_count} 个端口开放，{filtered_count} 个被过滤", new_x="LMARGIN", new_y="NEXT")
    #             pdf.set_text_color(0, 0, 0)
    #             pdf.ln(3)
    #             _pdf_table_header(pdf, ["IP", "端口", "服务"])
    #             for p in ports[:50]:
    #                 _pdf_table_row(pdf, [p[0] if isinstance(p, (list,tuple)) else p.get("ip",""), str(p[1] if isinstance(p, (list,tuple)) else p.get("port","")), p[2] if isinstance(p, (list,tuple)) else (p.get("service","") or "-")])
    #             pdf.ln(8)
    #
    #         # 安全响应头
    #         headers = ta.get("security_headers", [])
    #         if headers:
    #             pdf.set_font("Noto", "B", 12)
    #             pdf.cell(0, 8, f"{ch}.3 安全响应头", new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(3)
    #             _pdf_table_header(pdf, ["安全头", "状态", "值", "风险说明"])
    #             for h in headers:
    #                 present = h.get("present", False)
    #                 status_text = "正常" if present else "缺失"
    #                 _pdf_table_row(pdf, [h.get("name", ""), status_text, (h.get("value", "") or "-")[:30], (h.get("description", "") or "-")[:40]], fail=not present)
    #             pdf.ln(8)
    #
    #         # 敏感路径
    #         paths = ta.get("sensitive_paths", [])
    #         if paths:
    #             pdf.set_font("Noto", "B", 12)
    #             pdf.cell(0, 8, f"{ch}.4 敏感路径探测", new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(3)
    #             _pdf_table_header(pdf, ["路径", "状态码", "风险说明"])
    #             for p in paths[:30]:
    #                 _pdf_table_row(pdf, [p.get("path", "")[:30], str(p.get("status_code", "")), (p.get("description", "") or "-")[:40]])
    #             pdf.ln(8)
    #
    #         # CORS 配置
    #         cors = ta.get("cors_info", [])
    #         if cors:
    #             pdf.set_font("Noto", "B", 12)
    #             pdf.cell(0, 8, f"{ch}.5 CORS 配置", new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(3)
    #             _pdf_table_header(pdf, ["检查项", "级别", "状态", "说明"])
    #             for c in cors:
    #                 status = "❌" if c.get("severity", "") in ["critical", "high"] else "⚠️" if c.get("severity", "") == "medium" else "✅"
    #                 _pdf_table_row(pdf, [c.get("title", ""), _sev_label(c.get("severity", "info")), status, (c.get("description", "") or "-")[:50]])
    #             pdf.ln(8)
    #
    #         # HTTPS 降级检查
    #         downgrade = ta.get("downgrade_info", [])
    #         if downgrade:
    #             pdf.set_font("Noto", "B", 12)
    #             pdf.cell(0, 8, f"{ch}.6 HTTPS 降级检查", new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(3)
    #             for d in downgrade:
    #                 pdf.set_font("Noto", "B", 10)
    #                 pdf.cell(0, 7, f"{d.get('title', '')} {_sev_label(d.get('severity', 'info'))}", new_x="LMARGIN", new_y="NEXT")
    #                 pdf.set_font("Noto", size=10)
    #                 pdf.multi_cell(0, 6, d.get("description", ""), new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(8)
    #
    #         # Cookie 安全
    #         cookie = ta.get("cookie_info", [])
    #         if cookie:
    #             pdf.set_font("Noto", "B", 12)
    #             pdf.cell(0, 8, f"{ch}.7 Cookie 安全", new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(3)
    #             for c in cookie:
    #                 pdf.set_font("Noto", "B", 10)
    #                 pdf.cell(0, 7, f"{c.get('title', '')} {_sev_label(c.get('severity', 'info'))}", new_x="LMARGIN", new_y="NEXT")
    #                 pdf.set_font("Noto", size=10)
    #                 pdf.multi_cell(0, 6, c.get("description", ""), new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(8)
    #
    #         # 漏洞详情
    #         vulns_list = ta.get("all_vulns", [])
    #         if vulns_list:
    #             pdf.set_font("Noto", "B", 12)
    #             pdf.cell(0, 8, f"{ch}.8 漏洞发现", new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(3)
    #             _pdf_table_header(pdf, ["标题", "严重级别", "CVE", "描述"])
    #             for v in vulns_list[:30]:
    #                 _pdf_table_row(pdf, [v.get("title", "")[:40], _sev_label(v.get("severity", "info")), v.get("cve_id", "") or "-", (v.get("description", "") or "-")[:50]])
    #             pdf.ln(8)
    #
    #         # 风险矩阵
    #         risk_matrix = ta.get("risk_matrix", [])
    #         if risk_matrix:
    #             pdf.set_font("Noto", "B", 12)
    #             pdf.cell(0, 8, f"{ch}.9 综合风险矩阵", new_x="LMARGIN", new_y="NEXT")
    #             pdf.ln(3)
    #             _pdf_table_header(pdf, ["类别", "风险等级", "关键问题"])
    #             for rm in risk_matrix:
    #                 _pdf_table_row(pdf, [rm.get("category", ""), _risk_label(rm.get("severity", "info")), (rm.get("key_issues", "") or "-")[:50]])
    #             pdf.ln(8)
    #
    #     # ===== 多目标对比 =====
    #     if len(target_analyses) > 1:
    #         pdf.add_page()
    #         ch_num = _chinese_num(2 + len(target_analyses))
    #         pdf.set_font("Noto", "B", 16)
    #         pdf.set_text_color(26, 115, 232)
    #         pdf.cell(0, 12, f"{ch_num}、多目标对比表", new_x="LMARGIN", new_y="NEXT")
    #         pdf.ln(5)
    #         pdf.set_text_color(0, 0, 0)
    #         _pdf_table_header(pdf, ["对比项"] + [ta.get("target_name", "")[:20] for ta in target_analyses])
    #         compare_rows = data.get("comparison", [])
    #         for cr in compare_rows:
    #             vals = [cr.get("label", "")] + [cr.get("targets", {}).get(ta.get("target_name", ""), "-") for ta in target_analyses]
    #             _pdf_table_row(pdf, vals)
    #
    #     # ===== 修复建议 =====
    #     pdf.add_page()
    #     rem_ch = _chinese_num(rem_idx)
    #     pdf.set_font("Noto", "B", 16)
    #     pdf.set_text_color(26, 115, 232)
    #     pdf.cell(0, 12, f"{rem_ch}、修复建议", new_x="LMARGIN", new_y="NEXT")
    #     pdf.ln(5)
    #     pdf.set_text_color(0, 0, 0)
    #     remediation = data.get("remediation_plan", [])
    #     if remediation:
    #         _pdf_table_header(pdf, ["优先级", "类别", "建议", "关联漏洞"])
    #         for r in remediation[:20]:
    #             _pdf_table_row(pdf, [r.get("priority", ""), r.get("category", "")[:25], (r.get("recommendation", "") or "")[:50], (r.get("related_vulns", "") or "")[:35]])
    #     else:
    #         pdf.set_font("Noto", size=10)
    #         pdf.set_text_color(130, 130, 130)
    #         pdf.cell(0, 10, "暂无修复建议", new_x="LMARGIN", new_y="NEXT")
    #
    #     # ===== 免责声明 =====
    #     pdf.add_page()
    #     pdf.set_font("Noto", "B", 16)
    #     pdf.set_text_color(26, 115, 232)
    #     disc_ch = _chinese_num(disc_idx)
    #     pdf.cell(0, 12, f"{disc_ch}、免责声明", new_x="LMARGIN", new_y="NEXT")
    #     pdf.ln(8)
    #     pdf.set_font("Noto", size=10)
    #     pdf.set_text_color(100, 100, 100)
    #     pdf.multi_cell(0, 7, f"本报告基于 {scan_date} 的自动化扫描结果，仅覆盖 Web 应用层安全检查。未包含内网渗透、物理安全、社会工程学等层面。建议结合人工渗透测试和等保测评进行全面评估。")
    #     pdf.ln(20)
    #     pdf.set_font("Noto", size=9)
    #     pdf.cell(0, 10, f"© {scan_date[:4]} KJ Security | 安全运营中心平台自动生成", align="C")
    #
    #     pdf.output(file_path)
    #     return file_path
    #
    #
# [LEGACY] def _chinese_num(n):
# [LEGACY]     """1-10 数字转中文."""
# [LEGACY]     chars = "一二三四五六七八九十"
# [LEGACY]     if 1 <= n <= 10:
# [LEGACY]         return chars[n - 1]
# [LEGACY]     return str(n)
#
#
# [LEGACY] def _pdf_table_header(pdf, cols):
# [LEGACY]     pdf.set_font("Noto", "B", 9)
# [LEGACY]     pdf.set_fill_color(26, 115, 232)
# [LEGACY]     pdf.set_text_color(255, 255, 255)
# [LEGACY]     w = (pdf.w - 20) / len(cols)
# [LEGACY]     for c in cols:
# [LEGACY]         pdf.cell(w, 7, str(c), border=1, fill=True, align="C")
# [LEGACY]     pdf.ln()
# [LEGACY]     pdf.set_text_color(0, 0, 0)
#
#
# [LEGACY] def _pdf_table_row(pdf, vals, fail=False):
# [LEGACY]     pdf.set_font("Noto", size=9)
# [LEGACY]     w = (pdf.w - 20) / len(vals)
# [LEGACY]     if fail:
# [LEGACY]         pdf.set_fill_color(255, 235, 238)
# [LEGACY]         pdf.set_text_color(211, 47, 47)
# [LEGACY]     else:
# [LEGACY]         pdf.set_fill_color(255, 255, 255)
# [LEGACY]         pdf.set_text_color(0, 0, 0)
# [LEGACY]     for v in vals:
# [LEGACY]         pdf.cell(w, 6, str(v)[:50], border=1, fill=True)
# [LEGACY]     pdf.ln()
# [LEGACY]     pdf.set_text_color(0, 0, 0)
#
#
# [LEGACY] def _sev_label(severity):
# [LEGACY]     return {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}.get(severity, severity)
#
#
# [LEGACY] def _risk_label(level):
# [LEGACY]     return {"critical": "[严重]", "high": "[高风险]", "medium": "[中风险]", "low": "[低风险]", "info": "[信息]", "": "-"}.get(level, level)
#
#
# [LEGACY] # ===========================================================================
# [LEGACY] # DOCX generation
# ===========================================================================

def _generate_docx(db, task, results, vulns, title, now, report_id, file_path):
    from docx import Document
    from docx.shared import Pt, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn

    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "SimSun"
    style.font.size = Pt(11)
    style.element.rPr.rFonts.set(qn("w:eastAsia"), "SimSun")

    data = _collect_report_data(db, task, results, vulns, report_id, now)

    # 封面
    for _ in range(6):
        doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(title)
    run.font.size = Pt(28)
    run.font.color.rgb = RGBColor(0x1A, 0x73, 0xE8)
    run.bold = True

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("安全评估报告")
    run.font.size = Pt(18)
    run.font.color.rgb = RGBColor(0x66, 0x66, 0x66)

    doc.add_paragraph()
    for label, value in [("报告编号", report_id), ("生成时间", now.strftime("%Y-%m-%d %H:%M:%S UTC")), ("版本", "V2.0")]:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"{label}：{value}")
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor(0x88, 0x88, 0x88)

    doc.add_page_break()

    # 目录
    doc.add_heading("目录", level=1)
    sections = ["一、检查概览"]
    for i, ta in enumerate(data["target_analyses"]):
        num = _num_cn(i + 2)
        sections.append(f"{num}、{ta['target_name']} 详细分析")
    if len(data["target_analyses"]) > 1:
        n = _num_cn(len(data["target_analyses"]) + 2)
        sections.append(f"{n}、多目标对比表")
    n = _num_cn(len(data["target_analyses"]) + (3 if len(data["target_analyses"]) > 1 else 2))
    sections.append(f"{n}、修复建议")
    n2 = _num_cn(len(data["target_analyses"]) + (4 if len(data["target_analyses"]) > 1 else 3))
    sections.append(f"{n2}、免责声明")

    for s in sections:
        doc.add_paragraph(s, style="List Number")
    doc.add_page_break()

    # 一、检查概览
    doc.add_heading("一、检查概览", level=1)
    if data["task"]:
        t = doc.add_table(rows=5, cols=2)
        t.style = "Table Grid"
        for i, (k, v) in enumerate([
            ("检查日期", data.get("scan_date", "")),
            ("检查人员", data.get("checker", "")),
            ("授权范围", data.get("auth_scope", "")),
            ("扫描目标", data["task"]["target"]),
            ("扫描引擎", data["task"]["engine"]),
        ]):
            t.rows[i].cells[0].text = k
            t.rows[i].cells[1].text = v

    # 目标汇总表
    if data["target_analyses"]:
        doc.add_heading("扫描目标汇总", level=2)
        t = doc.add_table(rows=len(data["target_analyses"]) + 1, cols=4)
        t.style = "Table Grid"
        for j, h in enumerate(["目标", "漏洞数", "环境", "整体风险"]):
            t.rows[0].cells[j].text = h
        for i, ta in enumerate(data["target_analyses"]):
            t.rows[i + 1].cells[0].text = ta["target_name"]
            t.rows[i + 1].cells[1].text = str(ta["severity_counts"]["critical"] + ta["severity_counts"]["high"] + ta["severity_counts"]["medium"])
            env = data["task"]["environment_type"] if data["task"] else ""
            t.rows[i + 1].cells[2].text = env
            t.rows[i + 1].cells[3].text = ta["overall_risk"]

    # 二~N、各目标详细分析
    for idx, ta in enumerate(data["target_analyses"]):
        num = _num_cn(idx + 2)
        doc.add_page_break()
        doc.add_heading(f"{num}、{ta['target_name']} 详细分析", level=1)

        # 基本信息
        doc.add_heading(f"{num}.1 基本信息", level=2)
        bi = ta["basic_info"]
        t = doc.add_table(rows=6, cols=2)
        t.style = "Table Grid"
        info_items = [
            ("IP 地址", bi.get("ip", "")),
            ("整体风险评级", f"{_risk_emoji(ta['overall_risk'])} {ta['overall_risk']}"),
            ("TLS 版本", bi.get("tls_version", "—")),
            ("SSL 证书", bi.get("ssl_cert", "—")),
            ("Web 服务器", bi.get("server", "—")),
            ("检测到的技术", bi.get("tech", "—")),
        ]
        for i, (k, v) in enumerate(info_items):
            t.rows[i].cells[0].text = k
            t.rows[i].cells[1].text = str(v)[:200]

        # 端口扫描
        doc.add_heading(f"{num}.2 端口扫描", level=2)
        pi = ta["port_info"]
        doc.add_paragraph(pi["summary"])
        if pi["open_ports"]:
            t = doc.add_table(rows=min(len(pi["open_ports"]) + 1, 21), cols=3)
            t.style = "Table Grid"
            for j, h in enumerate(["IP", "端口", "服务"]):
                t.rows[0].cells[j].text = h
            for i, (ip, port, svc) in enumerate(pi["open_ports"][:20]):
                t.rows[i + 1].cells[0].text = str(ip)
                t.rows[i + 1].cells[1].text = str(port)
                t.rows[i + 1].cells[2].text = str(svc)

        # 安全响应头
        if ta["security_headers"]:
            doc.add_heading(f"{num}.3 安全响应头", level=2)
            t = doc.add_table(rows=len(ta["security_headers"]) + 1, cols=3)
            t.style = "Table Grid"
            for j, h in enumerate(["安全头", "状态", "值"]):
                t.rows[0].cells[j].text = h
            for i, h in enumerate(ta["security_headers"]):
                t.rows[i + 1].cells[0].text = h["name"]
                t.rows[i + 1].cells[1].text = h["status"]
                t.rows[i + 1].cells[2].text = str(h["value"])[:80]

        # 敏感路径
        if ta["sensitive_paths"]:
            doc.add_heading(f"{num}.4 敏感路径探测", level=2)
            t = doc.add_table(rows=len(ta["sensitive_paths"]) + 1, cols=3)
            t.style = "Table Grid"
            for j, h in enumerate(["路径", "风险", "说明"]):
                t.rows[0].cells[j].text = h
            for i, p in enumerate(ta["sensitive_paths"]):
                t.rows[i + 1].cells[0].text = str(p["path"])[:80]
                t.rows[i + 1].cells[1].text = p["risk"]
                t.rows[i + 1].cells[2].text = str(p["description"])[:80]

        # TLS
        if ta["tls_info"]:
            doc.add_heading(f"{num}.5 TLS/SSL 配置", level=2)
            for item in ta["tls_info"]:
                doc.add_paragraph(f"• {item['title']} [{item['severity']}] — {item['description'][:100]}")

        # HTTP 方法
        if ta["http_methods"]:
            doc.add_heading(f"{num}.6 HTTP 方法测试", level=2)
            for m in ta["http_methods"]:
                doc.add_paragraph(f"• {m['title']} [{m['severity']}] — {m['description'][:100]}")

        # CORS
        if ta["cors_info"]:
            doc.add_heading(f"{num}.7 CORS 配置", level=2)
            for c in ta["cors_info"]:
                doc.add_paragraph(f"• {c['title']} [{c['severity']}] — {c['description'][:100]}")

        # HTTPS 降级
        if ta["downgrade_info"]:
            doc.add_heading("HTTPS 降级检查", level=2)
            for d in ta["downgrade_info"]:
                doc.add_paragraph(f"🔴 {d['title']} — {d['description']}")

        # Cookie
        if ta["cookie_info"]:
            doc.add_heading("Cookie 安全", level=2)
            for c in ta["cookie_info"]:
                doc.add_paragraph(f"• {c['title']} [{c['severity']}]")

        # 邮件安全
        if ta["mail_security"]:
            doc.add_heading(f"{num}.8 邮件安全", level=2)
            for m in ta["mail_security"]:
                doc.add_paragraph(f"• {m['title']} [{m['severity']}] — {m['description'][:100]}")

        # 风险矩阵
        doc.add_heading(f"{num}.9 风险汇总", level=2)
        rm = ta["risk_matrix"]
        t = doc.add_table(rows=len(rm) + 1, cols=4)
        t.style = "Table Grid"
        for j, h in enumerate(["安全域", "风险等级", "问题数", "关键问题"]):
            t.rows[0].cells[j].text = h
        for i, r in enumerate(rm):
            t.rows[i + 1].cells[0].text = r["domain"]
            t.rows[i + 1].cells[1].text = f"{r['rank_display']} {r['severity']}"
            t.rows[i + 1].cells[2].text = str(r["count"])
            t.rows[i + 1].cells[3].text = str(r["top_issue"])[:80]

    # 多目标对比表
    if data["comparison"]:
        doc.add_page_break()
        n = _num_cn(len(data["target_analyses"]) + 2)
        doc.add_heading(f"{n}、多目标对比表", level=1)
        cols = 2 + len(data["target_analyses"])
        t = doc.add_table(rows=len(data["comparison"]) + 1, cols=cols)
        t.style = "Table Grid"
        t.rows[0].cells[0].text = "对比项"
        for j, ta in enumerate(data["target_analyses"]):
            t.rows[0].cells[j + 1].text = ta["target_name"]
        for i, row in enumerate(data["comparison"]):
            t.rows[i + 1].cells[0].text = row["item"]
            for j, ta in enumerate(data["target_analyses"]):
                t.rows[i + 1].cells[j + 1].text = row.get(ta["target_name"], "—")

    # 修复建议
    doc.add_page_break()
    n = _num_cn(len(data["target_analyses"]) + (3 if len(data["target_analyses"]) > 1 else 2))
    doc.add_heading(f"{n}、修复建议", level=1)
    if data["remediation_plan"]:
        t = doc.add_table(rows=len(data["remediation_plan"]) + 1, cols=4)
        t.style = "Table Grid"
        for j, h in enumerate(["优先级", "类别", "建议", "目标"]):
            t.rows[0].cells[j].text = h
        for i, r in enumerate(data["remediation_plan"]):
            t.rows[i + 1].cells[0].text = r["priority"]
            t.rows[i + 1].cells[1].text = r["category"]
            t.rows[i + 1].cells[2].text = r["recommendation"]
            t.rows[i + 1].cells[3].text = r["target"]

    # 免责声明
    doc.add_page_break()
    n2 = _num_cn(len(data["target_analyses"]) + (4 if len(data["target_analyses"]) > 1 else 3))
    doc.add_heading(f"{n2}、免责声明", level=1)
    doc.add_paragraph("本报告基于自动化扫描结果，仅覆盖 Web 应用层安全检查。未包含内网渗透、物理安全、社会工程学等层面。建议结合人工渗透测试和等保测评进行全面评估。")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(f"\n\n本报告由安全评估平台自动生成\n© {now.year} Security Operations Center")
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)

    doc.save(file_path)
    return file_path


def _num_cn(n: int) -> str:
    """数字转中文数字（一到十）。"""
    cn = {1: "一", 2: "二", 3: "三", 4: "四", 5: "五", 6: "六", 7: "七", 8: "八", 9: "九", 10: "十"}
    return cn.get(n, str(n))


# ===========================================================================
# Markdown generation
# ===========================================================================

def _generate_markdown(db, task, results, vulns, title, now, report_id):
    data = _collect_report_data(db, task, results, vulns, report_id, now)
    lines = [
        f"# 🔒 {title}",
        f"**安全评估报告 V2.0**",
        "",
        f"> 报告编号: {report_id} | 生成时间: {now.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "---",
        "",
    ]

    lines.append("## 一、检查概览")
    lines.append("")
    if data["task"]:
        lines.append(f"| 项目 | 详情 |")
        lines.append(f"|------|------|")
        lines.append(f"| 检查日期 | {data.get('scan_date', '')} |")
        lines.append(f"| 检查人员 | {data.get('checker', '')} |")
        lines.append(f"| 扫描目标 | {data['task']['target']} |")
        lines.append(f"| 安全评分 | {data['security_score']}/100 |")
        lines.append("")

    for idx, ta in enumerate(data["target_analyses"]):
        num = _num_cn(idx + 2)
        lines.append(f"## {num}、{ta['target_name']} 详细分析")
        lines.append("")
        lines.append(f"**整体风险**: {_risk_emoji(ta['overall_risk'])} {ta['overall_risk']}")
        lines.append("")

        if ta["security_headers"]:
            lines.append("### 安全响应头")
            lines.append("| 安全头 | 状态 | 值 |")
            lines.append("|--------|------|----|")
            for h in ta["security_headers"]:
                lines.append(f"| {h['name']} | {h['status']} | {h['value'][:40]} |")
            lines.append("")

        if ta["port_info"]["open_ports"]:
            lines.append("### 端口扫描")
            lines.append(ta["port_info"]["summary"])
            lines.append("")

        if ta["downgrade_info"]:
            lines.append("### 🔴 HTTPS 降级")
            for d in ta["downgrade_info"]:
                lines.append(f"- {d['title']}")
            lines.append("")

        if ta["mail_security"]:
            lines.append("### 邮件安全")
            for m in ta["mail_security"]:
                lines.append(f"- [{m['severity']}] {m['title']}: {m['description'][:60]}")
            lines.append("")

    if data["remediation_plan"]:
        lines.append("## 修复建议")
        lines.append("")
        lines.append("| 优先级 | 类别 | 建议 | 目标 |")
        lines.append("|--------|------|------|------|")
        for r in data["remediation_plan"]:
            lines.append(f"| {r['priority']} | {r['category']} | {r['recommendation']} | {r['target']} |")
        lines.append("")

    lines += ["---", "", f"*本报告由安全评估平台自动生成*"]
    return "\n".join(lines)


# ===========================================================================
# generate_report() — public entry (signature unchanged)
# ===========================================================================

def generate_report(db: Session, req):
    os.makedirs(REPORTS_DIR, exist_ok=True)
    report_id = str(uuid.uuid4())
    now = datetime.now(_BJT)

    task = None
    results = []
    vulns = []
    if req.scan_task_id:
        task = db.query(ScanTask).filter(ScanTask.id == req.scan_task_id).first()
        if task:
            results = db.query(ScanResult).filter(ScanResult.task_id == task.id).all()
            vulns = db.query(Vulnerability).filter(Vulnerability.source_task_id == task.id).all()

    fmt = getattr(req, "format", "html") or "html"
    title = getattr(req, "title", "Security Scan Report") or "Security Scan Report"

    if fmt == "pdf":
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.pdf")
        _generate_pdf(db, task, results, vulns, title, now, report_id, file_path)
        file_size = os.path.getsize(file_path)
        return {"id": report_id, "title": title, "format": "pdf", "created_at": now.isoformat(),
                "file_path": file_path, "file_name": f"{title}.pdf", "file_size": file_size, "status": "completed"}

    elif fmt == "docx":
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.docx")
        _generate_docx(db, task, results, vulns, title, now, report_id, file_path)
        file_size = os.path.getsize(file_path)
        return {"id": report_id, "title": title, "format": "docx", "created_at": now.isoformat(),
                "file_path": file_path, "file_name": f"{title}.docx", "file_size": file_size, "status": "completed"}

    elif fmt == "markdown" or fmt == "md":
        content = _generate_markdown(db, task, results, vulns, title, now, report_id)
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.md")
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        file_size = os.path.getsize(file_path)
        return {"id": report_id, "title": title, "format": "markdown", "created_at": now.isoformat(),
                "file_path": file_path, "file_name": f"{title}.md", "file_size": file_size,
                "content": content, "status": "completed"}

    elif fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["IP", "Port", "Protocol", "Service", "Version", "State"])
        for r in results:
            writer.writerow([r.ip, r.port, r.protocol, r.service, r.version, r.state])
        content = output.getvalue()
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.csv")
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        return {"id": report_id, "title": title, "format": "csv", "created_at": now.isoformat(),
                "file_path": file_path, "content": content, "status": "completed"}

    else:  # html
        content = _generate_html(db, task, results, vulns, title, now, report_id)
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.html")
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        return {"id": report_id, "title": title, "format": "html", "created_at": now.isoformat(),
                "file_path": file_path, "content": content, "status": "completed"}
