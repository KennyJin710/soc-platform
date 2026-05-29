"""Nuclei adapter — vulnerability scanner."""

import json
import logging
import re
import subprocess
import time
from typing import Optional

from adapters.base import ToolAdapter, ToolResult

logger = logging.getLogger(__name__)


class NucleiAdapter(ToolAdapter):
    """Adapter for Nuclei vulnerability scanner."""

    def __init__(self):
        self._version: Optional[str] = None

    @property
    def tool_name(self) -> str:
        return "nuclei"

    @property
    def version(self) -> str:
        if self._version is None:
            self._version = self._detect_version()
        return self._version or "unknown"

    def _detect_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["nuclei", "-version"],
                capture_output=True, text=True, timeout=10,
            )
            match = re.search(r"([\d.]+)", result.stdout.strip())
            return match.group(1) if match else None
        except Exception:
            return None

    def check_available(self) -> bool:
        try:
            result = subprocess.run(
                ["which", "nuclei"],
                capture_output=True, text=True, timeout=5,
            )
            return result.returncode == 0
        except Exception:
            return False

    def execute(self, target: dict, params: dict, timeout: int = 1800) -> ToolResult:
        """Execute nuclei.

        target: {"url": "http://10.0.0.1", "ip": "10.0.0.1"}
        params: {
            "templates": "cves,vulnerabilities",
            "severity": "critical,high",
            "extra_args": [...]
        }
        """
        start = time.time()

        target_url = target.get("url") or target.get("ip", "")
        if not target_url:
            return ToolResult(success=False, raw_output="", error="Missing target URL or IP")

        cmd = ["nuclei", "-u", target_url]

        # Templates
        templates = params.get("templates")
        if templates:
            cmd.extend(["-t", templates])

        # Severity filter
        severity = params.get("severity")
        if severity:
            cmd.extend(["-severity", severity])

        # JSON output
        output_file = f"/tmp/nuclei_{int(start)}.json"
        cmd.extend(["-o", output_file, "-json"])

        cmd.extend(params.get("extra_args", []))

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
            )
            duration = int((time.time() - start) * 1000)

            try:
                with open(output_file, "r") as f:
                    raw = f.read()
            except FileNotFoundError:
                raw = result.stdout

            structured = self.parse_output(raw)
            return ToolResult(
                success=True,
                raw_output=raw,
                structured_data=structured,
                duration_ms=duration,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(success=False, raw_output="", error=f"nuclei timed out after {timeout}s")
        except FileNotFoundError:
            return ToolResult(success=False, raw_output="", error="nuclei binary not found")
        except Exception as e:
            return ToolResult(success=False, raw_output="", error=str(e))

    def parse_output(self, raw_output: str) -> dict:
        """Parse nuclei JSON output (one JSON object per line)."""
        result = {
            "vulnerabilities": [],
            "total": 0,
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        }

        for line in raw_output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                vuln = json.loads(line)
                info = vuln.get("info", {})
                severity = info.get("severity", "info").lower()

                entry = {
                    "template_id": info.get("template-id", ""),
                    "name": info.get("name", ""),
                    "severity": severity,
                    "type": info.get("type", ""),
                    "host": vuln.get("host", ""),
                    "matched_at": vuln.get("matched-at", ""),
                    "extracted_results": vuln.get("extracted-results", []),
                    "description": info.get("description", ""),
                    "reference": info.get("reference", []),
                    "tags": info.get("tags", []),
                    "cve": info.get("classification", {}).get("cve-id", ""),
                    "cwe": info.get("classification", {}).get("cwe-id", []),
                }

                result["vulnerabilities"].append(entry)
                if severity in result["by_severity"]:
                    result["by_severity"][severity] += 1
                result["total"] += 1
            except json.JSONDecodeError:
                continue

        return result
