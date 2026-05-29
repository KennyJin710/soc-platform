"""Hydra adapter — password brute-force / weak credential detection."""

import logging
import re
import subprocess
import time
from typing import Optional

from adapters.base import ToolAdapter, ToolResult

logger = logging.getLogger(__name__)


class HydraAdapter(ToolAdapter):
    """Adapter for Hydra password brute-forcer."""

    SUPPORTED_PROTOCOLS = [
        "ssh", "ftp", "http-get", "http-post", "http-form-get", "http-form-post",
        "mysql", "mssql", "postgres", "rdp", "smb", "smtp", "redis", "mongodb",
    ]

    def __init__(self):
        self._version: Optional[str] = None

    @property
    def tool_name(self) -> str:
        return "hydra"

    @property
    def version(self) -> str:
        if self._version is None:
            self._version = self._detect_version()
        return self._version or "unknown"

    def _detect_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["hydra", "-h"],
                capture_output=True, text=True, timeout=10,
            )
            match = re.search(r"v([\d.]+)", result.stdout)
            return match.group(1) if match else None
        except Exception:
            return None

    def check_available(self) -> bool:
        try:
            result = subprocess.run(
                ["which", "hydra"],
                capture_output=True, text=True, timeout=5,
            )
            return result.returncode == 0
        except Exception:
            return False

    def execute(self, target: dict, params: dict, timeout: int = 1800) -> ToolResult:
        """Execute hydra.

        target: {"ip": "10.0.0.1", "port": 22}
        params: {
            "protocol": "ssh",
            "user": "admin" (or "users_file": "/path/to/users.txt"),
            "password": "password123" (or "pass_file": "/path/to/pass.txt"),
            "threads": 4,
            "extra_args": [...]
        }
        """
        start = time.time()

        ip = target.get("ip", "")
        port = target.get("port")
        protocol = params.get("protocol", "ssh")

        if not ip:
            return ToolResult(success=False, raw_output="", error="Missing target IP")

        if protocol not in self.SUPPORTED_PROTOCOLS:
            return ToolResult(success=False, raw_output="", error=f"Unsupported protocol: {protocol}")

        cmd = ["hydra"]

        # Threads
        threads = params.get("threads", 4)
        cmd.extend(["-t", str(threads)])

        # User
        user = params.get("user")
        users_file = params.get("users_file")
        if user:
            cmd.extend(["-l", user])
        elif users_file:
            cmd.extend(["-L", users_file])
        else:
            return ToolResult(success=False, raw_output="", error="Missing user or users_file")

        # Password
        password = params.get("password")
        pass_file = params.get("pass_file")
        if password:
            cmd.extend(["-p", password])
        elif pass_file:
            cmd.extend(["-P", pass_file])
        else:
            return ToolResult(success=False, raw_output="", error="Missing password or pass_file")

        # Port
        if port:
            cmd.extend(["-s", str(port)])

        # Output format
        output_file = f"/tmp/hydra_{int(start)}.txt"
        cmd.extend(["-o", output_file])

        # Target + protocol
        target_str = f"{ip}"
        if port:
            target_str += f":{port}"
        cmd.extend([target_str, protocol])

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
            return ToolResult(success=False, raw_output="", error=f"hydra timed out after {timeout}s")
        except Exception as e:
            return ToolResult(success=False, raw_output="", error=str(e))

    def parse_output(self, raw_output: str) -> dict:
        """Parse hydra text output.

        Format: [22][ssh] host: login: password
        """
        result = {
            "credentials": [],
            "total_attempts": 0,
            "total_found": 0,
        }

        for line in raw_output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue

            # Count total attempts
            if "attempt" in line.lower():
                match = re.search(r"(\d+)\s+of\s+(\d+)", line)
                if match:
                    result["total_attempts"] = int(match.group(2))

            # Parse successful login: [22][ssh] host: login: password
            match = re.match(r"\[(\d+)\]\[(\w+)\]\s+(\S+):\s+login:\s+(\S+)\s+password:\s+(\S+)", line)
            if match:
                entry = {
                    "port": int(match.group(1)),
                    "protocol": match.group(2),
                    "host": match.group(3),
                    "username": match.group(4),
                    "password": match.group(5),
                }
                result["credentials"].append(entry)
                result["total_found"] += 1
            else:
                # Alternative format: host:login:password
                parts = line.split(":")
                if len(parts) >= 3 and parts[-1].strip():
                    entry = {
                        "host": parts[0].strip(),
                        "username": parts[1].strip(),
                        "password": parts[-1].strip(),
                        "protocol": protocol if (protocol := line.split("]")[-2:].count("]") >= 1) else "",
                        "port": 0,
                    }
                    result["credentials"].append(entry)
                    result["total_found"] += 1

        return result
