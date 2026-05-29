import json
from services.engine_base import BaseEngine

SCAN_TYPE_ARGS = {
    "image": ["image"],
    "fs": ["fs"],
    "repo": ["repo"],
}

SEVERITY_MAP = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


class TrivyEngine(BaseEngine):
    name = "trivy"
    engine_type = "container"
    description = "容器和依赖漏洞扫描"

    def _binary(self) -> str:
        return "trivy"

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        scan_cmd = SCAN_TYPE_ARGS.get(scan_type, ["image"])
        cmd = ["trivy"] + scan_cmd + ["--format", "json", "--quiet", "--skip-db-update", target]
        result = self._run_cmd(cmd, timeout=600)
        if result.returncode != 0:
            return {"findings": [], "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}
        findings = []
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"findings": [], "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}
        results = data if isinstance(data, list) else data.get("Results", data.get("results", [data]))
        if isinstance(results, dict) and "Results" not in results and "Vulnerabilities" in results:
            results = [results]
        if isinstance(results, list) and results and isinstance(results[0], dict) and "Vulnerabilities" in results[0]:
            for item in results:
                target_name = item.get("Target", target)
                for vuln in item.get("Vulnerabilities", []):
                    severity = SEVERITY_MAP.get(vuln.get("Severity", ""), "info")
                    findings.append({
                        "host": target_name, "port": None, "protocol": None,
                        "type": "container", "severity": severity,
                        "title": f"{vuln.get('VulnerabilityID', 'Unknown')} in {vuln.get('PkgName', '')}",
                        "description": vuln.get("Description", ""),
                        "remediation": vuln.get("FixedVersion", ""),
                        "cve_id": vuln.get("VulnerabilityID", ""),
                        "cvss_score": 0.0,
                        "evidence": f"package: {vuln.get('PkgName', '')} {vuln.get('InstalledVersion', '')}",
                        "state": "open",
                    })
        return {"findings": findings, "summary": self._build_summary(findings)}
