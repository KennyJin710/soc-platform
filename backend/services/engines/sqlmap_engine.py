import re
from services.engine_base import BaseEngine

SCAN_TYPE_ARGS = {
    "quick": ["--batch", "--level=1", "--risk=1"],
    "full": ["--batch", "--level=5", "--risk=3"],
    "risk1": ["--batch", "--level=3", "--risk=1"],
    "risk2": ["--batch", "--level=3", "--risk=2"],
    "risk3": ["--batch", "--level=3", "--risk=3"],
}


class SqlmapEngine(BaseEngine):
    name = "sqlmap"
    engine_type = "injection"
    description = "SQL 注入检测"

    def _binary(self) -> str:
        return "sqlmap"

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        args = SCAN_TYPE_ARGS.get(scan_type, SCAN_TYPE_ARGS["quick"])
        cmd = ["sqlmap", "-u", target, "--batch", "--flush-session", "--random-agent", "--output-dir=/tmp/sqlmap_out"] + args
        result = self._run_cmd(cmd, timeout=600)
        output = result.stdout + result.stderr
        findings = self._parse_sqlmap_output(output, target)
        return {"findings": findings, "summary": self._build_summary(findings)}

    def _parse_sqlmap_output(self, output: str, target: str) -> list:
        findings = []
        vuln_pattern = re.compile(r'is vulnerable\.\s*Type:\s*(.+?)\s*Title:', re.DOTALL)
        param_pattern = re.compile(r'Parameter:\s*(\S+)')
        for match in vuln_pattern.finditer(output):
            vuln_type = match.group(1).strip()
            param_match = param_pattern.search(output[match.start():match.start()+500])
            param = param_match.group(1) if param_match else ""
            findings.append({
                "host": target, "port": None, "protocol": None,
                "type": "injection", "severity": "critical",
                "title": f"SQL Injection via {param}",
                "description": f"Parameter '{param}' is vulnerable to {vuln_type}",
                "remediation": "Use parameterized queries/prepared statements. Ensure --batch mode is always used to prevent data modification.",
                "cve_id": "", "cvss_score": 9.8,
                "evidence": f"type: {vuln_type}, param: {param}",
                "state": "open",
            })
        return findings
