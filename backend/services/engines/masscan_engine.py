"""Masscan high-speed port scanner engine.

Designed for Phase 1 — fast host discovery on large subnets.
Target: /24 ≤ 5 minutes, /16 ≤ 30 minutes.
"""
import json
import logging
import subprocess
import tempfile
import os

from services.engine_base import BaseEngine

logger = logging.getLogger(__name__)

# Default ports for discovery mode
DEFAULT_DISCOVERY_PORTS = "1-65535"
# Rate limit (packets per second) — tuned per subnet size
RATE_PRESETS = {
    "store": "500",      # Small subnet, low noise
    "office": "1000",    # Medium subnet
    "idc": "2000",       # Large subnet, faster
    "default": "1000",
}


def _masscan_available() -> bool:
    try:
        r = subprocess.run(["masscan", "--version"], capture_output=True, text=True, timeout=5)
        return r.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


class MasscanEngine(BaseEngine):
    name = "masscan"
    engine_type = "network"
    description = "高速端口扫描（主机发现）"

    def _binary(self) -> str:
        return "masscan"

    def is_available(self) -> bool:
        return _masscan_available()

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        rate = kwargs.get("rate", "")
        env_type = kwargs.get("environment_type", "default")
        effective_ports = ports or DEFAULT_DISCOVERY_PORTS
        effective_rate = rate or RATE_PRESETS.get(env_type, RATE_PRESETS["default"])

        # Masscan requires --excludefirst to avoid scanning host network interfaces
        exclude_args = "--excludefirst /etc/masscan/exclude.conf"
        if not os.path.exists("/etc/masscan/exclude.conf"):
            exclude_args = ""

        # Build output file
        out_file = tempfile.mktemp(suffix=".json")

        try:
            cmd = [
                "masscan", target,
                "-p", effective_ports,
                "--rate", effective_rate,
                "-oJ", out_file,
                "--wait", "3",
            ]
            if exclude_args:
                cmd.extend(exclude_args.split())

            logger.info("masscan scan: target=%s ports=%s rate=%s", target, effective_ports, effective_rate)

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=900)

            if result.returncode != 0 and not os.path.exists(out_file):
                logger.warning("masscan failed: %s", result.stderr[:500])
                return {"findings": [], "summary": {"total": 0}, "raw_data": {}}

            # Parse JSON output
            findings = []
            hosts = set()
            if os.path.exists(out_file):
                with open(out_file, "r") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("[") or line.startswith("]"):
                            continue
                        try:
                            entry = json.loads(line.rstrip(","))
                            ip = entry.get("ip", "")
                            port = entry.get("port", 0)
                            proto = entry.get("proto", "tcp")
                            status = entry.get("status", "")
                            if ip and port:
                                hosts.add(ip)
                                if status == "open":
                                    findings.append({
                                        "host": ip, "port": int(port), "protocol": proto,
                                        "type": "port", "severity": "high" if proto == "tcp" else "info",
                                        "title": f"Port {port}/{proto} open",
                                        "description": f"Discovered by masscan",
                                        "remediation": "", "cve_id": "", "cvss_score": 0.0,
                                        "evidence": f"masscan discovery",
                                        "state": "open",
                                    })
                        except json.JSONDecodeError:
                            continue

            summary = self._build_summary(findings)
            summary["alive_hosts"] = len(hosts)
            summary["alive_host_list"] = sorted(hosts)

            logger.info("masscan complete: %d hosts, %d open ports", len(hosts), len(findings))

            return {
                "findings": findings,
                "summary": summary,
                "raw_data": {"hosts": sorted(hosts), "findings": findings},
            }
        finally:
            if os.path.exists(out_file):
                os.unlink(out_file)
