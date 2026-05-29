import json
from services.engine_base import BaseEngine

SCAN_TYPE_ARGS = {
    "baseline": [],
    "full": ["-a"],
    "ajax": ["-a", "-j"],
    "passive": [],
}


class ZAPEngine(BaseEngine):
    name = "zap"
    engine_type = "web"
    description = "Web 应用安全扫描（OWASP ZAP）"

    def _binary(self) -> str:
        return "zap-cli"

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        extra = SCAN_TYPE_ARGS.get(scan_type, [])
        cmd = ["zap-cli", "quick-scan"] + extra + ["--self-contained", "-t", target]
        result = self._run_cmd(cmd, timeout=600)
        if result.returncode != 0:
            return {"findings": [], "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}
        findings = []
        alerts = self._parse_zap_output(result.stdout, target)
        findings.extend(alerts)
        return {"findings": findings, "summary": self._build_summary(findings)}

    def _parse_zap_output(self, output: str, target: str) -> list:
        findings = []
        try:
            data = json.loads(output)
            alerts_list = data if isinstance(data, list) else data.get("alerts", data.get("results", []))
        except (json.JSONDecodeError, AttributeError):
            return findings
        for alert in alerts_list:
            sev_map = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}
            riskdesc = alert.get("riskdesc", "")
            severity = "info"
            for k, v in sev_map.items():
                if k in riskdesc:
                    severity = v
                    break
            findings.append({
                "host": target, "port": None, "protocol": None,
                "type": "web", "severity": severity,
                "title": alert.get("alert", "ZAP Finding"),
                "description": alert.get("desc", ""),
                "remediation": alert.get("solution", ""),
                "cve_id": "", "cvss_score": 0.0,
                "evidence": alert.get("instances", ""),
                "state": "open",
            })
        return findings
