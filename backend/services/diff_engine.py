import json
from models.models import ScanResult, Vulnerability, DiffReport
import uuid
from datetime import datetime, timezone


def compare_scans(db, baseline_id: str, compare_id: str) -> dict:
    baseline_results = db.query(ScanResult).filter(ScanResult.task_id == baseline_id).all()
    compare_results = db.query(ScanResult).filter(ScanResult.task_id == compare_id).all()

    baseline_hosts = set(r.ip for r in baseline_results)
    compare_hosts = set(r.ip for r in compare_results)

    new_hosts = sorted(compare_hosts - baseline_hosts)
    gone_hosts = sorted(baseline_hosts - compare_hosts)

    baseline_ports = {(r.ip, r.port): r for r in baseline_results}
    compare_ports = {(r.ip, r.port): r for r in compare_results}

    new_ports = []
    for key, r in compare_ports.items():
        if key not in baseline_ports:
            new_ports.append({"host": r.ip, "port": r.port, "service": r.service})

    closed_ports = []
    for key, r in baseline_ports.items():
        if key not in compare_ports:
            closed_ports.append({"host": r.ip, "port": r.port, "service": r.service})

    baseline_vulns = db.query(Vulnerability).filter(Vulnerability.source_task_id == baseline_id).all()
    compare_vulns = db.query(Vulnerability).filter(Vulnerability.source_task_id == compare_id).all()

    baseline_vuln_map = {(v.cve_id, v.affected_asset): v for v in baseline_vulns}
    compare_vuln_map = {(v.cve_id, v.affected_asset): v for v in compare_vulns}

    new_vulns = []
    for key, v in compare_vuln_map.items():
        if key not in baseline_vuln_map:
            new_vulns.append({"cve_id": v.cve_id, "title": v.title, "severity": v.severity, "cvss_score": v.cvss_score, "affected_asset": v.affected_asset})

    fixed_vulns = []
    for key, v in baseline_vuln_map.items():
        if key not in compare_vuln_map:
            fixed_vulns.append({"cve_id": v.cve_id, "title": v.title, "severity": v.severity})

    severity_changes = []
    for key, cv in compare_vuln_map.items():
        if key in baseline_vuln_map:
            bv = baseline_vuln_map[key]
            if bv.severity != cv.severity:
                severity_changes.append({"cve_id": cv.cve_id, "from": bv.severity, "to": cv.severity})

    return {
        "new_hosts": new_hosts,
        "gone_hosts": gone_hosts,
        "new_ports": new_ports,
        "closed_ports": closed_ports,
        "new_vulns": new_vulns,
        "fixed_vulns": fixed_vulns,
        "severity_changes": severity_changes,
    }
