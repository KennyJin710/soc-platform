import json
import os
import re
from services.engine_base import BaseEngine

SCAN_TYPE_TEMPLATES = {
    "cves": ["cves"],
    "misconfig": ["misconfiguration"],
    "exposed": ["exposures"],
    "panels": ["panels"],
    "tokens": ["tokens"],
    "full": [],
}

SEVERITY_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}


def _get_templates_dir() -> str:
    env_dir = os.environ.get("NUCLEI_TEMPLATES_PATH", "")
    if env_dir and os.path.isdir(env_dir):
        return env_dir
    for candidate in ["/opt/nuclei-templates", os.path.expanduser("~/nuclei-templates")]:
        if os.path.isdir(candidate):
            return candidate
    return ""


def _normalize_target(target: str) -> str:
    """Ensure target is a valid URL for nuclei v3.

    - Bare IP → http://<ip>
    - Bare domain (no scheme) → http://<domain>
    - Already has scheme → pass through
    """
    target = target.strip().rstrip(",")
    if re.match(r"^https?://", target, re.IGNORECASE):
        return target
    return f"http://{target}"


class NucleiEngine(BaseEngine):
    name = "nuclei"
    engine_type = "vulnerability"
    description = "漏洞扫描引擎（ProjectDiscovery Nuclei v3）"

    def _binary(self) -> str:
        return "nuclei"

    def is_available(self) -> bool:
        d = _get_templates_dir()
        return bool(d)

    def _scan(self, target: str, scan_type: str = "full", ports: str = "", **kwargs) -> dict:
        # nuclei v3 supports multiple -u flags for multiple targets
        targets = [t.strip() for t in target.split(",") if t.strip()]
        cmd = ["nuclei"]

        for t in targets:
            cmd.extend(["-u", _normalize_target(t)])

        # nuclei v3 compatible flags (no -no-progress, use -silent)
        cmd.extend(["-j", "-silent", "-no-color"])

        templates_dir = _get_templates_dir()
        if templates_dir:
            cmd.extend(["-t", templates_dir])

        tags = SCAN_TYPE_TEMPLATES.get(scan_type, [])
        if tags:
            for tag in tags:
                tag_dir = os.path.join(templates_dir, "http", tag) if templates_dir else ""
                if os.path.isdir(tag_dir):
                    cmd.extend(["-t", tag_dir])

        ports_val = kwargs.get("ports", ports)
        if ports_val:
            cmd.extend(["-p", ports_val])

        result = self._run_cmd(cmd, timeout=600)
        if result.returncode != 0 and not result.stdout.strip():
            return {"findings": [], "summary": {"total": 0, "by_severity": {}}}

        findings = []
        for line in result.stdout.strip().split("\n"):
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            info = item.get("info", {})
            severity = SEVERITY_MAP.get(str(info.get("severity", "info")).lower(), "info")

            matched = item.get("matched-at", item.get("matched-at", target))
            finding = {
                "host": item.get("host", target),
                "port": item.get("port", ""),
                "protocol": item.get("protocol", "tcp"),
                "type": "vulnerability",
                "severity": severity,
                "title": info.get("name", "Nuclei Finding"),
                "description": info.get("description", ""),
                "remediation": info.get("remediation", ""),
                "cve_id": "",
                "cvss_score": 0.0,
                "reference": ",".join(info.get("reference", [])) if isinstance(info.get("reference"), list) else str(info.get("reference", "")),
                "matched_at": matched,
                "template_id": item.get("template-id", ""),
                "tags": info.get("tags", []),
                "state": "open",
            }

            cls = info.get("classification", {})
            if isinstance(cls, dict):
                finding["cve_id"] = cls.get("cve-id", "") or ""
                cvss = cls.get("cvss-score", 0)
                finding["cvss_score"] = float(cvss) if cvss else 0.0

            findings.append(finding)

        return {"findings": findings, "summary": _build_summary(findings)}

    def scan_by_cve(self, target: str, cve_id: str, ports: str = "", **kwargs) -> dict:
        return self.scan(target, "cves", ports, cve_id=cve_id, **kwargs)


def _build_summary(findings: list) -> dict:
    by_sev = {}
    for f in findings:
        s = f.get("severity", "info")
        by_sev[s] = by_sev.get(s, 0) + 1
    return {"total": len(findings), "by_severity": by_sev}
