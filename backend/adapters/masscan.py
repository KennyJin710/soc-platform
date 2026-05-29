"""Masscan adapter — high-speed host discovery and port scanning."""

import json
import logging
import re
import subprocess
import time
from typing import Optional

from adapters.base import ToolAdapter, ToolResult

logger = logging.getLogger(__name__)


class MasscanAdapter(ToolAdapter):
    """Adapter for masscan high-speed port scanner."""

    def __init__(self):
        self._version: Optional[str] = None

    @property
    def tool_name(self) -> str:
        return "masscan"

    @property
    def version(self) -> str:
        if self._version is None:
            self._version = self._detect_version()
        return self._version or "unknown"

    def _detect_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["masscan", "--version"],
                capture_output=True, text=True, timeout=10,
            )
            match = re.search(r"([\d.]+)", result.stdout.split("\n")[0])
            return match.group(1) if match else None
        except Exception:
            return None

    def check_available(self) -> bool:
        try:
            result = subprocess.run(
                ["which", "masscan"],
                capture_output=True, text=True, timeout=5,
            )
            return result.returncode == 0
        except Exception:
            return False

    def execute(self, target: dict, params: dict, timeout: int = 1800) -> ToolResult:
        """Execute masscan.

        target: {"ip": "10.0.0.0/24", "ports": "80,443,22"}
        params: {"rate": "1000", "extra_args": [...]}
        """
        start = time.time()

        ip = target.get("ip", "")
        ports = target.get("ports", "")

        if not ip or not ports:
            return ToolResult(success=False, raw_output="", error="Missing target IP or ports")

        cmd = ["masscan"]
        cmd.append(ip)
        cmd.extend(["-p", ports])
        cmd.extend(["--rate", params.get("rate", "1000")])

        # Output format
        output_file = f"/tmp/masscan_{int(start)}.json"
        cmd.extend(["-oJ", output_file])

        cmd.extend(params.get("extra_args", []))

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
            )
            duration = int((time.time() - start) * 1000)

            # Read JSON output
            try:
                with open(output_file, "r") as f:
                    raw = f.read()
            except FileNotFoundError:
                raw = result.stdout

            structured = self.parse_output(raw)
            return ToolResult(
                success=result.returncode == 0,
                raw_output=raw,
                structured_data=structured,
                duration_ms=duration,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(success=False, raw_output="", error=f"masscan timed out after {timeout}s")
        except Exception as e:
            return ToolResult(success=False, raw_output="", error=str(e))

    def parse_output(self, raw_output: str) -> dict:
        """Parse masscan JSON output."""
        result = {"hosts": [], "total_ports": 0}

        try:
            lines = raw_output.strip().split("\n")
            # masscan JSON: each line is a JSON object, last line is summary
            for line in lines:
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                data = json.loads(line)
                if "ip" in data and "ports" in data:
                    host = {
                        "ip": data["ip"],
                        "ports": [
                            {"port": p.get("port", 0), "protocol": p.get("proto", "tcp"), "status": "open"}
                            for p in data["ports"]
                        ],
                    }
                    result["hosts"].append(host)
                    result["total_ports"] += len(data["ports"])
        except json.JSONDecodeError:
            pass

        return result
