import os
import uuid
import csv
import io
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from collections import Counter
from sqlalchemy.orm import Session

from core.config import REPORTS_DIR
from models.models import ScanTask, ScanResult, Vulnerability, Asset


# ---------- Scan mode → report template mapping ----------
SCAN_MODE_TEMPLATES = {
    "discovery": "discovery_report.html",
    "assessment": "assessment_report.html",
    "penetration": "penetration_report.html",
    "single": "single_report.html",
}

SENSITIVE_PORTS = {
    22: ('SSH', 'high'),
    23: ('Telnet', 'critical'),
    21: ('FTP', 'high'),
    445: ('SMB', 'critical'),
    1433: ('MSSQL', 'critical'),
    3306: ('MySQL', 'critical'),
    5432: ('PostgreSQL', 'critical'),
    6379: ('Redis', 'critical'),
    27017: ('MongoDB', 'critical'),
    9200: ('Elasticsearch', 'high'),
    8080: ('HTTP-Alt', 'medium'),
    8443: ('HTTPS-Alt', 'medium'),
    3389: ('RDP', 'critical'),
    5900: ('VNC', 'high'),
    11211: ('Memcached', 'high'),
    1521: ('Oracle', 'high'),
    112: ('Oracle-LDAP', 'medium'),
    5984: ('CouchDB', 'high'),
    2375: ('Docker', 'critical'),
    2376: ('Docker-TLS', 'high'),
    6443: ('K8s-API', 'critical'),
    10250: ('Kubelet', 'critical'),
    8500: ('Consul', 'medium'),
    2181: ('Zookeeper', 'medium'),
    9300: ('ES-Transport', 'high'),
    15672: ('RabbitMQ-Admin', 'high'),
    8081: ('HTTP-Alt2', 'medium'),
    8888: ('HTTP-Alt3', 'medium'),
}


REPORT_TEMPLATES = {
    "security_assessment": {
        "id": "security_assessment",
        "name": "安全评估报告",
        "description": "综合安全评估报告，包含漏洞详情和修复建议",
        "icon": "shield",
    },
    "vulnerability_report": {
        "id": "vulnerability_report",
        "name": "漏洞详情报告",
        "description": "聚焦漏洞发现，按严重级别分组展示详细信息",
        "icon": "bug",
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


def _classify_headers(script_output: str) -> list:
    if not script_output:
        return []
    headers = []
    known = {
        'strict-transport-security': '强制HTTPS，防止协议降级攻击',
        'content-security-policy': '防止XSS和数据注入攻击',
        'x-content-type-options': '防止MIME类型嗅探',
        'x-frame-options': '防止点击劫持攻击',
        'x-xss-protection': '浏览器XSS过滤',
        'referrer-policy': '控制Referer信息泄露',
        'permissions-policy': '控制浏览器功能权限',
        'content-security-policy-report-only': 'CSP报告模式（未强制执行）',
    }
    for line in script_output.split('\n'):
        line = line.strip()
        if line.lower().startswith(('x-', 'strict-transport', 'content-security', 'referrer-policy', 'permissions-policy')):
            parts = line.split(':', 1)
            if len(parts) == 2:
                name = parts[0].strip()
                value = parts[1].strip()
                desc = known.get(name.lower(), '')
                headers.append({'name': name, 'present': True, 'value': value, 'description': desc})
    for name, desc in known.items():
        if not any(h['name'].lower() == name for h in headers):
            headers.append({'name': name, 'present': False, 'value': '', 'description': desc})
    return headers


def _extract_paths(vulns: list) -> list:
    paths = []
    for v in vulns:
        ev = getattr(v, 'evidence', '') or v.reference or ''
        if ev and ('/' in ev[:5]) and v.severity in ('info', 'low'):
            paths.append({
                'path': ev.split('\n')[0].strip()[:80],
                'status_code': '200',
                'risk': v.severity,
                'description': v.title or v.description or '发现暴露路径',
            })
    return paths[:30]


def _build_risk_matrix(vulns: list, results: list) -> list:
    cats = Counter()
    issues = {}
    sev_order = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}
    for v in vulns:
        if v.cve_id or v.title:
            cat = v.cve_id.split('-')[0] if v.cve_id and '-' in v.cve_id else '应用安全'
        else:
            cat = '通用漏洞'
        cats[cat] += 1
        current_sev = sev_order.get(v.severity, 0)
        if cat not in issues or current_sev > sev_order.get(issues[cat]['severity'], 0):
            issues[cat] = {'severity': v.severity, 'title': v.title or ''}
    matrix = []
    for cat, count in cats.most_common(10):
        info = issues.get(cat, {'severity': 'info', 'title': ''})
        matrix.append({
            'category': cat,
            'severity': info['severity'],
            'key_issues': info['title'],
            'count': count,
        })
    return matrix


def _build_remediation_plan(vulns: list) -> list:
    plan = []
    by_sev = {'critical': [], 'high': [], 'medium': [], 'low': [], 'info': []}
    for v in vulns:
        by_sev.get(v.severity, by_sev['info']).append(v)
    p_map = {'critical': ('P0', 'p0'), 'high': ('P1', 'p1'), 'medium': ('P2', 'p2'), 'low': ('P3', 'p3')}
    seen = set()
    for sev in ['critical', 'high', 'medium', 'low']:
        for v in by_sev[sev]:
            key = v.remediation or v.title
            if key in seen:
                continue
            seen.add(key)
            p, cls = p_map[sev]
            titles = [x.title for x in by_sev[sev] if (x.remediation or x.title) == key]
            plan.append({
                'priority': p,
                'priority_class': cls,
                'category': v.title or '安全加固',
                'recommendation': v.remediation or v.title or '请检查并修复',
                'related_vulns': ', '.join(titles[:3]) + (f' ...共{len(titles)}个' if len(titles) > 3 else ''),
            })
    return plan[:20]



def _build_metrics(db: Session) -> list:
    total_vulns = db.query(Vulnerability).count()
    fixed_vulns = db.query(Vulnerability).filter(Vulnerability.status == "fixed").count()
    open_vulns = db.query(Vulnerability).filter(Vulnerability.status.in_(["open", "confirmed", "fixing"])).count()
    total_assets = db.query(Asset).count()

    metrics = []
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


def _get_scan_mode(task) -> str:
    """Derive scan mode from task. Returns 'discovery'|'assessment'|'penetration'|'single'|''"""
    if not task:
        return ''
    mode = getattr(task, 'mode', None) or ''
    if mode in SCAN_MODE_TEMPLATES:
        return mode
    # Fallback: detect from scan_type / engine
    scan_type = getattr(task, 'scan_type', '') or ''
    engine = getattr(task, 'engine', '') or ''
    if 'nuclei' in engine or 'vuln' in scan_type.lower():
        return 'assessment'
    if 'metasploit' in engine or 'exploit' in engine.lower():
        return 'penetration'
    # Single target detection
    target = getattr(task, 'target', '') or ''
    if '/' not in target and ',' not in target and '-' not in target:
        return 'single'
    return 'discovery'


def _get_template_for_mode(mode: str, env) -> "Template":
    """Select template by scan mode, fallback to security_report.html."""
    tpl_name = SCAN_MODE_TEMPLATES.get(mode, 'security_report.html')
    try:
        return env.get_template(tpl_name)
    except Exception:
        return env.get_template('security_report.html')


def detect_sensitive_ports(results) -> list:
    """Identify sensitive ports from scan results."""
    findings = []
    seen = set()
    for r in results:
        port = getattr(r, 'port', 0) or 0
        if port in SENSITIVE_PORTS:
            service, severity = SENSITIVE_PORTS[port]
            key = (getattr(r, 'ip', ''), port)
            if key not in seen:
                seen.add(key)
                findings.append({
                    'ip': getattr(r, 'ip', ''),
                    'port': port,
                    'service': service,
                    'actual_service': getattr(r, 'service', '') or service,
                    'severity': severity,
                    'banner': (getattr(r, 'script_output', '') or '')[:200],
                })
    return sorted(findings, key=lambda x: {'critical': 0, 'high': 1, 'medium': 2}.get(x['severity'], 3))


def detect_weak_passwords(results) -> list:
    """Identify weak/default passwords from scan result outputs."""
    findings = []
    weak_keywords = [
        'weak password', 'default credential', 'admin:admin', 'root:root',
        'no password', 'anonymous login', 'empty password', 'password found',
        '弱口令', '默认密码', '空密码', 'default password', 'brute force',
        'login successful', 'authentication succeeded', 'valid credentials',
    ]
    seen = set()
    for r in results:
        output = str(getattr(r, 'script_output', '') or '') + str(getattr(r, 'raw_output', '') or '')
        if not output.strip():
            continue
        for kw in weak_keywords:
            if kw.lower() in output.lower():
                key = (getattr(r, 'ip', ''), getattr(r, 'port', 0))
                if key not in seen:
                    seen.add(key)
                    # Mask passwords in evidence
                    import re
                    masked = re.sub(r'(password|passwd|pwd)\s*[:=]\s*\S+', r'\1: ****', output, flags=re.IGNORECASE)
                    findings.append({
                        'ip': getattr(r, 'ip', ''),
                        'port': getattr(r, 'port', 0),
                        'service': getattr(r, 'service', ''),
                        'evidence': masked[:300],
                        'severity': 'critical',
                    })
                break
    return findings


def _collect_report_data(db: Session, task, results, vulns, report_id, now):
    sev_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for v in vulns:
        if v.severity in sev_counts:
            sev_counts[v.severity] += 1
        else:
            sev_counts['info'] += 1

    vulns_dict = {'critical': [], 'high': [], 'medium': [], 'low': [], 'info': []}
    for v in vulns:
        d = {
            'title': v.title, 'cve_id': v.cve_id, 'severity': v.severity,
            'cvss_score': v.cvss_score, 'description': v.description,
            'remediation': v.remediation, 'affected_asset': v.affected_asset,
            'evidence': getattr(v, 'evidence', '') or v.reference or '',
        }
        vulns_dict.get(v.severity, vulns_dict['info']).append(d)

    security_score = max(0, 100 - sev_counts['critical'] * 10 - sev_counts['high'] * 5 - sev_counts['medium'] * 2)

    hosts = set(r.ip for r in results)
    open_ports_list = [(r.ip, r.port, r.service, r.version, r.state) for r in results]
    open_count = sum(1 for o in open_ports_list if o[4] == 'open')
    high_risk_ports = [p for p in open_ports_list if p[4] == 'open' and p[2] and any(k in p[2].lower() for k in ['telnet','ftp','rsh','rlogin','rexec','echo','chargen','daytime','smb','netbios','dns','snmp','mongodb','redis','mysql','postgresql'])]
    sensitive_services = [p for p in open_ports_list if p[4] == 'open' and p[2] and any(k in p[2].lower() for k in ['redis','mongodb','mysql','postgresql','mssql','oracle','elasticsearch','kibana','minio','docker','kubelet','etcd','consul','zookeeper'])]
    total_open = sum(1 for r in results if r.state == 'open')
    total_filtered = sum(1 for r in results if r.state == 'filtered')

    analysis = {
        'risk_assessment': [],
        'port_analysis': [],
        'policy_findings': [],
        'summary': '',
    }
    if sev_counts['critical'] > 0:
        analysis['risk_assessment'].append({'level': 'critical', 'finding': f'发现 {sev_counts["critical"]} 个严重漏洞，需立即修复', 'recommendation': '建议在24小时内启动紧急修复流程'})
    if sev_counts['high'] > 0:
        analysis['risk_assessment'].append({'level': 'high', 'finding': f'发现 {sev_counts["high"]} 个高危漏洞', 'recommendation': '建议在7天内完成修复'})
    if sev_counts['medium'] > 0:
        analysis['risk_assessment'].append({'level': 'medium', 'finding': f'发现 {sev_counts["medium"]} 个中危漏洞', 'recommendation': '建议在30天内安排修复'})
    if sensitive_services:
        svc_names = list(set(s[2] for s in sensitive_services))
        analysis['port_analysis'].append({'level': 'high', 'finding': f'检测到敏感服务直接暴露: {"、".join(svc_names)}', 'recommendation': '建议通过防火墙限制访问来源，仅允许可信内网IP访问'})
    if high_risk_ports:
        analysis['port_analysis'].append({'level': 'medium', 'finding': f'检测到 {len(high_risk_ports)} 个高风险端口开放（Telnet/FTP/SMB等不安全协议）', 'recommendation': '建议关闭不必要的高风险端口，使用加密替代协议'})
    analysis['port_analysis'].append({'level': 'info', 'finding': f'共扫描 {len(hosts)} 个主机，{total_open} 个端口开放，{total_filtered} 个端口被过滤', 'recommendation': '建议仅保留必要服务端口，关闭其余端口'})
    if sev_counts['critical'] == 0 and sev_counts['high'] == 0:
        analysis['summary'] = '整体风险可控，未发现严重或高危漏洞。建议继续保持安全策略并定期扫描。'
    elif sev_counts['critical'] > 0:
        analysis['summary'] = '当前安全态势较差，存在严重漏洞需立即处置。建议暂停相关服务的外网访问，优先修复严重和高危漏洞。'
    elif sev_counts['high'] > 0:
        analysis['summary'] = '当前存在高危漏洞，安全态势需关注。建议尽快安排修复并加强监控。'
    else:
        analysis['summary'] = '当前未发现严重或高危漏洞，但存在中低风险项。建议按照优先级逐步修复。'
    if security_score >= 80:
        score_class = "excellent"
    elif security_score >= 60:
        score_class = "good"
    elif security_score >= 40:
        score_class = "warning"
    else:
        score_class = "danger"

    services = set((r.service, r.version) for r in results if r.service)
    ports = set((r.ip, r.port) for r in results)

    remediation_plan = _build_remediation_plan(vulns)
    metrics = _build_metrics(db)

    # Mode-specific data
    scan_mode = _get_scan_mode(task)
    sensitive_ports = detect_sensitive_ports(results)
    weak_passwords = detect_weak_passwords(results)

    # Port statistics for discovery
    port_counter = Counter(r.port for r in results if getattr(r, 'state', '') == 'open')
    top_ports = port_counter.most_common(20)
    service_counter = Counter(getattr(r, 'service', '') for r in results if getattr(r, 'service', ''))
    top_services = service_counter.most_common(20)

    # Host grouping by subnet
    host_ports = {}
    for r in results:
        ip = getattr(r, 'ip', '')
        if ip not in host_ports:
            host_ports[ip] = {'ports': [], 'services': set()}
        if getattr(r, 'state', '') == 'open':
            host_ports[ip]['ports'].append(getattr(r, 'port', 0))
            host_ports[ip]['services'].add(getattr(r, 'service', ''))
    # Subnet grouping
    subnet_hosts = {}
    for ip, info in host_ports.items():
        parts = ip.split('.')
        subnet = '.'.join(parts[:3]) + '.0/24' if len(parts) == 4 else ip
        if subnet not in subnet_hosts:
            subnet_hosts[subnet] = []
        subnet_hosts[subnet].append({
            'ip': ip,
            'port_count': len(info['ports']),
            'services': ', '.join(sorted(info['services'])),
        })

    # CVSS distribution for assessment
    cvss_buckets = {'9.0-10.0': 0, '7.0-8.9': 0, '4.0-6.9': 0, '0.1-3.9': 0, 'N/A': 0}
    for v in vulns:
        score = getattr(v, 'cvss_score', None)
        if score is None or score == 0:
            cvss_buckets['N/A'] += 1
        elif score >= 9.0:
            cvss_buckets['9.0-10.0'] += 1
        elif score >= 7.0:
            cvss_buckets['7.0-8.9'] += 1
        elif score >= 4.0:
            cvss_buckets['4.0-6.9'] += 1
        else:
            cvss_buckets['0.1-3.9'] += 1

    # Risk asset Top 10
    vuln_per_asset = Counter()
    for v in vulns:
        asset = getattr(v, 'affected_asset', '') or ''
        if asset:
            vuln_per_asset[asset] += 1
    risk_assets_top10 = vuln_per_asset.most_common(10)

    # Penetration-specific: multi-dimensional security scores
    password_score = max(0, 100 - len(weak_passwords) * 20)
    vuln_mgmt_score = max(0, 100 - sev_counts['critical'] * 10 - sev_counts['high'] * 5)
    network_score = max(0, 100 - len(sensitive_ports) * 5)
    config_score = max(0, 100 - sum(1 for sp in sensitive_ports if sp['severity'] == 'critical') * 10)
    overall_pen_score = int((password_score + vuln_mgmt_score + network_score + config_score) / 4)

    # Attack surface analysis
    external_services = []
    internal_risks = []
    for sp in sensitive_ports:
        entry = {'ip': sp['ip'], 'port': sp['port'], 'service': sp['actual_service'], 'severity': sp['severity']}
        if sp['severity'] in ('critical', 'high'):
            external_services.append(entry)
        else:
            internal_risks.append(entry)

    return {
        "title": "",
        "report_id": report_id,
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "generator": "",
        "security_score": security_score,
        "score_class": score_class,
        "scan_mode": scan_mode,
        "total_vulns": len(vulns),
        "severity_counts": sev_counts,
        "severity_labels": {'critical': '严重', 'high': '高危', 'medium': '中危', 'low': '低危', 'info': '信息'},
        "task": {
            'name': task.name, 'target': task.target, 'engine': task.engine, 'scan_type': task.scan_type,
            'status': task.status,
            'started_at': task.started_at.isoformat() if task.started_at else '',
            'completed_at': task.completed_at.isoformat() if task.completed_at else '',
        } if task else None,
        "total_assets": db.query(Asset).count(),
        "scanned_hosts": len(hosts),
        "open_ports": len(ports),
        "services_count": len(services),
        "asset_type_dist": [],
        "results": [{'ip': r.ip, 'port': r.port, 'protocol': r.protocol, 'service': r.service, 'version': r.version, 'state': r.state} for r in results],
        "vulns_by_severity": vulns_dict,
        "remediation_plan": remediation_plan,
        "metrics": metrics,
        "analysis": analysis,
        # Mode-specific data
        "sensitive_ports": sensitive_ports,
        "weak_passwords": weak_passwords,
        "top_ports": [{'port': p, 'count': c} for p, c in top_ports],
        "top_services": [{'service': s, 'count': c} for s, c in top_services],
        "host_ports": host_ports,
        "subnet_hosts": subnet_hosts,
        "cvss_distribution": cvss_buckets,
        "risk_assets_top10": [{'asset': a, 'count': c} for a, c in risk_assets_top10],
        "pen_scores": {
            'overall': overall_pen_score,
            'password': password_score,
            'vuln_mgmt': vuln_mgmt_score,
            'network': network_score,
            'config': config_score,
        },
        "external_services": external_services,
        "internal_risks": internal_risks,
    }


def _generate_html(db, task, results, vulns, title, now, report_id):
    from jinja2 import Environment, FileSystemLoader
    template_dir = os.path.join(os.path.dirname(__file__), "..", "templates", "reports")
    env = Environment(loader=FileSystemLoader(template_dir))

    scan_mode = _get_scan_mode(task)
    tpl = _get_template_for_mode(scan_mode, env)

    data = _collect_report_data(db, task, results, vulns, report_id, now)
    data["title"] = title
    data["generator"] = "KJ Security"
    all_vulns = []
    for vlist in data["vulns_by_severity"].values():
        all_vulns.extend(vlist)
    data["vulns_list"] = all_vulns
    data["scanned_hosts"] = len(set(r["ip"] for r in data["results"]))
    data["open_ports"] = len(set((r["ip"], r["port"]) for r in data["results"]))
    data["services_count"] = len(set((r["service"], r["version"]) for r in data["results"] if r["service"]))

    return tpl.render(**data)


def _generate_pdf(db, task, results, vulns, title, now, report_id, file_path):
    content = _generate_html(db, task, results, vulns, title, now, report_id)
    try:
        from weasyprint import HTML
        html_path = file_path + ".html"
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(content)
        HTML(filename=html_path).write_pdf(file_path)
        os.remove(html_path)
    except Exception as e:
        raise RuntimeError(f"PDF generation failed: {e}")
    return file_path


def _generate_docx(db, task, results, vulns, title, now, report_id, file_path):
    try:
        from docx import Document as DocxDocument
        doc = DocxDocument()
        data = _collect_report_data(db, task, results, vulns, report_id, now)
        doc.add_heading(title, 0)
        doc.add_paragraph(f"报告ID: {report_id}")
        doc.add_paragraph(f"生成时间: {now.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        doc.add_paragraph(f"安全评分: {data['security_score']}/100")
        if data['task']:
            doc.add_heading('扫描任务', level=1)
            doc.add_paragraph(f"任务: {data['task']['name']}")
            doc.add_paragraph(f"目标: {data['task']['target']}")
        if data['total_vulns'] > 0:
            doc.add_heading('漏洞统计', level=1)
            table = doc.add_table(rows=1, cols=3)
            table.rows[0].cells[0].text = '级别'
            table.rows[0].cells[1].text = '数量'
            table.rows[0].cells[2].text = '占比'
            for sev in ['critical','high','medium','low','info']:
                c = data['severity_counts'][sev]
                if c > 0:
                    row = table.add_row()
                    row.cells[0].text = data['severity_labels'][sev]
                    row.cells[1].text = str(c)
                    row.cells[2].text = f"{c}/{data['total_vulns']}"
        doc.save(file_path)
        return file_path
    except ImportError:
        content = _generate_html(db, task, results, vulns, title, now, report_id)
        with open(file_path.replace('.docx','.html'), 'w', encoding='utf-8') as f:
            f.write(content)
        return file_path.replace('.docx','.html')


def _generate_docx(db, task, results, vulns, title, now, report_id, file_path):
    from docx import Document
    from docx.shared import Inches, Pt, Cm, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml.ns import qn

    doc = Document()

    style = doc.styles['Normal']
    font = style.font
    font.name = 'SimSun'
    font.size = Pt(11)
    style.element.rPr.rFonts.set(qn('w:eastAsia'), 'SimSun')

    data = _collect_report_data(db, task, results, vulns, report_id, now)

    # Cover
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
    for label, value in [("报告编号", report_id), ("生成时间", now.strftime("%Y-%m-%d %H:%M:%S UTC")), ("版　本", "V1.0")]:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"{label}：{value}")
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor(0x88, 0x88, 0x88)

    doc.add_page_break()

    # TOC
    doc.add_heading("目录", level=1)
    for i, name in enumerate(["一、执行摘要", "二、资产概览", "三、漏洞详情", "四、修复建议", "五、附录"], 1):
        doc.add_paragraph(f"{'　' * (i - 1)}{name}", style='List Number')
    doc.add_page_break()

    # Section 1: Executive Summary
    doc.add_heading("一、执行摘要", level=1)
    table = doc.add_table(rows=2, cols=3)
    table.style = 'Table Grid'
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    metrics_cells = [
        ("安全评分", str(data["security_score"])),
        ("漏洞总数", str(data["total_vulns"])),
        ("严重/高危", f"{data['severity_counts']['critical']}/{data['severity_counts']['high']}"),
        ("中危/低危", f"{data['severity_counts']['medium']}/{data['severity_counts']['low']}"),
        ("扫描主机", str(data["scanned_hosts"])),
        ("开放端口", str(data["open_ports"])),
    ]
    for i, (label, val) in enumerate(metrics_cells):
        row = table.rows[i // 3]
        cell = row.cells[i % 3]
        cell.text = f"{label}\n{val}"
        for p in cell.paragraphs:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER

    if data["task"]:
        doc.add_heading("扫描任务信息", level=2)
        t = doc.add_table(rows=7, cols=2)
        t.style = 'Table Grid'
        for i, (k, v) in enumerate([
            ("任务名称", data["task"]["name"]), ("扫描目标", data["task"]["target"]),
            ("扫描引擎", data["task"]["engine"]), ("扫描策略", data["task"]["scan_type"]),
            ("状态", data["task"]["status"]), ("开始时间", data["task"]["started_at"]),
            ("完成时间", data["task"]["completed_at"]),
        ]):
            t.rows[i].cells[0].text = k
            t.rows[i].cells[1].text = v

    # Section 2: Asset Overview
    doc.add_page_break()
    doc.add_heading("二、资产概览", level=1)
    if data["results"]:
        t = doc.add_table(rows=min(len(data["results"]) + 1, 51), cols=6)
        t.style = 'Table Grid'
        headers = ["IP地址", "端口", "协议", "服务", "版本", "状态"]
        for j, h in enumerate(headers):
            t.rows[0].cells[j].text = h
        for i, r in enumerate(data["results"][:50]):
            for j, key in enumerate(["ip", "port", "protocol", "service", "version", "state"]):
                t.rows[i + 1].cells[j].text = str(r.get(key, "-"))

    # Section 3: Vulnerability Details
    doc.add_page_break()
    doc.add_heading("三、漏洞详情", level=1)
    sev_labels = {'critical': '严重', 'high': '高危', 'medium': '中危', 'low': '低危'}
    for sev in ['critical', 'high', 'medium', 'low']:
        vlist = data["vulns_by_severity"].get(sev, [])
        if not vlist:
            continue
        doc.add_heading(f"{sev_labels[sev]} ({len(vlist)})", level=2)
        t = doc.add_table(rows=min(len(vlist) + 1, 21), cols=5)
        t.style = 'Table Grid'
        for j, h in enumerate(["标题", "CVE", "CVSS", "影响资产", "描述"]):
            t.rows[0].cells[j].text = h
        for i, v in enumerate(vlist[:20]):
            for j, key in enumerate(["title", "cve_id", "cvss_score", "affected_asset", "description"]):
                t.rows[i + 1].cells[j].text = str(v.get(key, "-") or "-")

    # Section 4: Remediation
    doc.add_page_break()
    doc.add_heading("四、修复建议", level=1)
    if data["remediation_plan"]:
        t = doc.add_table(rows=len(data["remediation_plan"]) + 1, cols=4)
        t.style = 'Table Grid'
        for j, h in enumerate(["优先级", "类别", "建议", "关联漏洞"]):
            t.rows[0].cells[j].text = h
        for i, r in enumerate(data["remediation_plan"]):
            t.rows[i + 1].cells[0].text = r["priority"]
            t.rows[i + 1].cells[1].text = r["category"]
            t.rows[i + 1].cells[2].text = r["recommendation"]
            t.rows[i + 1].cells[3].text = r["related_vulns"]

    # Section 5: Appendix
    doc.add_page_break()
    doc.add_heading("五、附录", level=1)
    doc.add_heading("安全度量", level=2)
    if data["metrics"]:
        t = doc.add_table(rows=len(data["metrics"]) + 1, cols=3)
        t.style = 'Table Grid'
        for j, h in enumerate(["指标", "数值", "说明"]):
            t.rows[0].cells[j].text = h
        for i, m in enumerate(data["metrics"]):
            t.rows[i + 1].cells[0].text = m["name"]
            t.rows[i + 1].cells[1].text = m["value"]
            t.rows[i + 1].cells[2].text = m["description"]

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run("\n\n本报告由安全运营中心平台自动生成\n© {} Security Operations Center".format(now.strftime("%Y")))
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)

    doc.save(file_path)
    return file_path


def _generate_markdown(db, task, results, vulns, title, now, report_id):
    lines = [
        f'# 🔒 {title}',
        f'**安全评估报告**',
        '',
        f'> 报告编号: {report_id} | 生成时间: {now.strftime("%Y-%m-%d %H:%M:%S UTC")}',
        '',
        '---',
        '',
    ]
    if task:
        lines += [
            '## 一、检查概览',
            '',
            f'| 项目 | 详情 |',
            f'|------|------|',
            f'| 任务名称 | {task.name} |',
            f'| 扫描目标 | {task.target} |',
            f'| 扫描引擎 | {task.engine} |',
            f'| 扫描策略 | {task.scan_type} |',
            f'| 状态 | {task.status} |',
            '',
            '## 二、基本信息',
            '',
            '| IP | 端口 | 协议 | 服务 | 版本 | 状态 |',
            '|----|------|------|------|------|------|',
        ]
        for r in results:
            lines.append(f'| {r.ip} | {r.port} | {r.protocol} | {r.service} | {r.version or "-"} | {r.state} |')
        lines.append('')

    if vulns:
        sev_order = {'critical': '严重', 'high': '高危', 'medium': '中危', 'low': '低危', 'info': '信息'}
        by_sev = {}
        for v in vulns:
            by_sev.setdefault(v.severity, []).append(v)
        lines.append('## 三、漏洞发现汇总')
        lines.append('')
        for sev in ['critical', 'high', 'medium', 'low', 'info']:
            items = by_sev.get(sev, [])
            if not items:
                continue
            lines.append(f'### {sev_order.get(sev, sev)} ({len(items)})')
            lines.append('')
            for v in items:
                lines.append(f'- **{v.title}**' + (f' [{v.cve_id}]' if v.cve_id else '') + (f' CVSS:{v.cvss_score}' if v.cvss_score else ''))
                if v.description:
                    lines.append(f'  - {v.description}')
                if v.remediation:
                    lines.append(f'  - 修复: {v.remediation}')
            lines.append('')

    lines += ['---', '', f'*本报告由安全评估平台自动生成*']
    return '\n'.join(lines)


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

    fmt = getattr(req, 'format', 'html') or 'html'
    title = getattr(req, 'title', 'Security Scan Report') or 'Security Scan Report'

    if fmt == 'pdf':
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.pdf")
        _generate_pdf(db, task, results, vulns, title, now, report_id, file_path)
        file_size = os.path.getsize(file_path)
        return {
            "id": report_id, "title": title, "format": "pdf",
            "created_at": now.isoformat(), "file_path": file_path,
            "file_name": f"{title}.pdf", "file_size": file_size,
            "status": "completed",
        }

    elif fmt == 'docx':
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.docx")
        _generate_docx(db, task, results, vulns, title, now, report_id, file_path)
        file_size = os.path.getsize(file_path)
        return {
            "id": report_id, "title": title, "format": "docx",
            "created_at": now.isoformat(), "file_path": file_path,
            "file_name": f"{title}.docx", "file_size": file_size,
            "status": "completed",
        }

    elif fmt == 'markdown' or fmt == 'md':
        content = _generate_markdown(db, task, results, vulns, title, now, report_id)
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.md")
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        file_size = os.path.getsize(file_path)
        return {
            "id": report_id, "title": title, "format": "markdown",
            "created_at": now.isoformat(), "file_path": file_path,
            "file_name": f"{title}.md", "file_size": file_size,
            "content": content, "status": "completed",
        }

    elif fmt == 'csv':
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["IP", "Port", "Protocol", "Service", "Version", "State"])
        for r in results:
            writer.writerow([r.ip, r.port, r.protocol, r.service, r.version, r.state])
        content = output.getvalue()
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.csv")
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        return {
            "id": report_id, "title": title, "format": "csv",
            "created_at": now.isoformat(), "file_path": file_path,
            "content": content, "status": "completed",
        }

    else:  # html
        content = _generate_html(db, task, results, vulns, title, now, report_id)
        file_path = os.path.join(REPORTS_DIR, f"{report_id}.html")
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        return {
            "id": report_id, "title": title, "format": "html",
            "created_at": now.isoformat(), "file_path": file_path,
            "content": content, "status": "completed",
        }
