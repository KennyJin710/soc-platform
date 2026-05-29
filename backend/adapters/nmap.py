"""Nmap adapter — port scanning, service detection, OS fingerprinting."""

import logging
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from typing import Optional

from adapters.base import ToolAdapter, ToolResult

logger = logging.getLogger(__name__)


class NmapAdapter(ToolAdapter):
    """Adapter for nmap network scanner."""

    SCAN_TYPES = {
        "port_scan": {"args": ["-sS", "-sT"]},
        "service_scan": {"args": ["-sV"]},
        "os_detect": {"args": ["-O"]},
        "vuln_scan": {"args": ["--script", "vuln"]},
    }

    def __init__(self):
        self._version: Optional[str] = None

    @property
    def tool_name(self) -> str:
        return "nmap"

    @property
    def version(self) -> str:
        if self._version is None:
            self._version = self._detect_version()
        return self._version or "unknown"

    def _detect_version(self) -> Optional[str]:
        try:
            result = subprocess.run(
                ["nmap", "--version"],
                capture_output=True, text=True, timeout=10,
            )
            match = re.search(r"Nmap version ([\d.]+)", result.stdout)
            return match.group(1) if match else None
        except Exception:
            return None

    def check_available(self) -> bool:
        try:
            result = subprocess.run(
                ["which", "nmap"],
                capture_output=True, text=True, timeout=5,
            )
            return result.returncode == 0
        except Exception:
            return False

    def execute(self, target: dict, params: dict, timeout: int = 1800) -> ToolResult:
        """Execute nmap against a target.

        target: {"ip": "...", "ports": "80,443" (optional)}
        params: {"scan_type": "port_scan", "extra_args": [...]}
        """
        import time
        start = time.time()

        ip = target.get("ip", "")
        ports = target.get("ports", "")
        scan_type = params.get("scan_type", "port_scan")

        if not ip:
            return ToolResult(success=False, raw_output="", error="Missing target IP")

        # Build command
        cmd = ["nmap", "-oX", "-"]  # XML output to stdout

        # Add scan-type flags
        scan_cfg = self.SCAN_TYPES.get(scan_type, {})
        cmd.extend(scan_cfg.get("args", []))

        # Common useful flags
        cmd.extend(["-Pn", "--open"])

        if ports:
            cmd.extend(["-p", ports])

        # Timing template (default T4 for reasonable speed)
        timing = params.get("timing", "T4")
        cmd.extend([f"-{timing}"])

        # Extra args
        cmd.extend(params.get("extra_args", []))

        # Target
        cmd.append(ip)

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
            )
            duration = int((time.time() - start) * 1000)

            if result.returncode != 0 and not result.stdout.strip():
                return ToolResult(
                    success=False,
                    raw_output=result.stderr,
                    error=f"nmap exited with code {result.returncode}",
                    duration_ms=duration,
                )

            structured = self.parse_output(result.stdout)
            return ToolResult(
                success=True,
                raw_output=result.stdout,
                structured_data=structured,
                duration_ms=duration,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                success=False,
                raw_output="",
                error=f"nmap timed out after {timeout}s",
            )
        except FileNotFoundError:
            return ToolResult(success=False, raw_output="", error="nmap binary not found")
        except Exception as e:
            return ToolResult(success=False, raw_output="", error=str(e))

    def parse_output(self, raw_output: str) -> dict:
        """Parse nmap XML output into structured data."""
        result = {
            "hosts": [],
            "scan_summary": {},
        }

        try:
            root = ET.fromstring(raw_output)

            # Scan info
            start = root.find(".//start")
            if start is not None:
                result["scan_summary"]["start_time"] = start.get("stime")

            for host in root.findall("host"):
                host_info = {
                    "ip": "",
                    "hostname": "",
                    "status": "",
                    "ports": [],
                    "os": [],
                }

                # Status
                status = host.find("status")
                if status is not None:
                    host_info["status"] = status.get("state", "")

                # IP
                addr = host.find("address[@addrtype='ipv4']")
                if addr is not None:
                    host_info["ip"] = addr.get("addr", "")

                # Hostnames
                hostnames = host.find("hostnames")
                if hostnames is not None:
                    hn = hostnames.find("hostname[@type='PTR']")
                    if hn is not None:
                        host_info["hostname"] = hn.get("name", "")

                # Ports
                ports_elem = host.find("ports")
                if ports_elem is not None:
                    for port in ports_elem.findall("port"):
                        port_info = {
                            "port": int(port.get("portid", 0)),
                            "protocol": port.get("protocol", "tcp"),
                            "state": "",
                            "service": "",
                            "version": "",
                        }

                        state = port.find("state")
                        if state is not None:
                            port_info["state"] = state.get("state", "")

                        service = port.find("service")
                        if service is not None:
                            port_info["service"] = service.get("name", "")
                            port_info["version"] = service.get("version", "")

                        host_info["ports"].append(port_info)

                # OS detection
                os_elem = host.find("os")
                if os_elem is not None:
                    for osmatch in os_elem.findall("osmatch"):
                        host_info["os"].append(osmatch.get("name", ""))

                result["hosts"].append(host_info)

        except ET.ParseError:
            # Try to extract at least basic info from text output
            result["scan_summary"]["raw"] = raw_output[:1000]

        return result
