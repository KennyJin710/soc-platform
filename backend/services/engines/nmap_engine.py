import re
import logging
from services.engine_base import BaseEngine
from services.nmap_wrapper import run_nmap_scan

logger = logging.getLogger(__name__)

# 敏感端口列表：高风险服务端口，用于快速敏感端口扫描
SENSITIVE_PORTS = (
    "21,22,23,25,53,80,110,135,139,161,389,443,445,873,1433,"
    "1521,2049,2181,2375,3306,3389,5432,5672,5900,5984,6379,6443,"
    "7001,7443,8080,8443,8888,9090,9200,9300,11211,15672,27017,28017,"
    "50000,50070"
)

SCAN_TYPE_ARGS = {
    "quick": "-T4 -F",
    "full": "-T4 -p-",
    "service": "-sV -T4",
    "sensitive": f"-T4 -sV -p {SENSITIVE_PORTS}",
    "custom": "-T4",
}


# 已知冲突的参数对: (param_a, param_b, description)
NMAP_CONFLICTS = [
    ("-F", "-p", "You cannot use -F with -p"),
    ("-p-", "-p", "You cannot use -p- with -p"),
    ("-sU", "-F", "-F is not supported with -sU (UDP)"),
    ("-sn", "-p", "-sn (ping scan) does not accept -p"),
    ("-sn", "-sV", "-sn (ping scan) does not accept -sV"),
]


def _validate_ports(ports: str) -> str:
    """校验并规范化端口字符串。返回合法端口字符串或空字符串。"""
    if not ports:
        return ""
    parts = [p.strip() for p in ports.replace(";", ",").split(",") if p.strip()]
    validated = []
    for part in parts:
        # 支持格式: 80, 1-1024, 80,443,8080
        if re.match(r"^\d{1,5}$", part):
            port_num = int(part)
            if 1 <= port_num <= 65535:
                validated.append(part)
        elif re.match(r"^\d{1,5}-\d{1,5}$", part):
            start_s, end_s = part.split("-")
            start, end = int(start_s), int(end_s)
            if 1 <= start <= end <= 65535:
                validated.append(part)
        # 跳过不合法的端口段
    return ",".join(validated) if validated else ""


def _detect_conflicts(args: str) -> list[str]:
    """检测参数字符串中的已知冲突，返回冲突描述列表。"""
    conflicts = []
    for param_a, param_b, desc in NMAP_CONFLICTS:
        if param_a in args and param_b in args:
            conflicts.append(desc)
    return conflicts


def _build_args(scan_type: str, ports: str) -> str:
    """
    构建 nmap 参数。

    规则:
      - 无自定义端口 → 使用 scan_type 默认参数原样
      - 有自定义端口 → 移除所有 -F/-p-/-p xxx 参数，只保留用户指定端口
      - 端口格式自动校验，不合法的端口段会被过滤
      - 构建后自动检测参数冲突并记录警告
    """
    base = SCAN_TYPE_ARGS.get(scan_type, "-T4")
    if ports:
        validated_ports = _validate_ports(ports)
        if not validated_ports:
            logger.warning("No valid ports after validation, using scan_type defaults")
            return base.strip()

        # 移除 -F（与 -p 冲突: "You cannot use -F with -p"）
        base = re.sub(r"\s*-F(?=\s|$)", "", base)
        # 移除 -p-（全端口扫描，用户指定了端口则不需要）
        base = re.sub(r"\s*-p-(?=\s|$)", "", base)
        # 移除 -p <ports>（防止任何其他地方带入的 -p）
        base = re.sub(r"\s*-p(?=\s)\s+\S+", "", base)
        base += f" -p {validated_ports}"

    result = base.strip()
    # 冲突检测
    conflicts = _detect_conflicts(result)
    for c in conflicts:
        logger.warning("nmap arg conflict detected: %s (args=%s)", c, result)
    return result


# High-risk ports that warrant higher severity when open
_HIGH_RISK_PORTS = frozenset({
    21, 22, 23, 25, 53, 110, 135, 139, 161, 389, 445,
    512, 513, 514, 1433, 1521, 2049, 3306, 3389, 4444,
    5432, 5900, 5984, 6379, 8080, 8443, 8888, 9090, 9200, 27017, 11211,
})


def _port_severity(port: int, state: str) -> str:
    """Determine severity based on port number and state."""
    if state != "open":
        return "low"
    if port in _HIGH_RISK_PORTS:
        return "medium"
    return "info"



class NmapEngine(BaseEngine):
    name = "nmap"
    engine_type = "network"
    description = "网络端口和服务扫描"

    def _binary(self) -> str:
        return "nmap"

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        args = _build_args(scan_type, ports)
        # P0-2: 排除端口白名单
        exclude_ports = kwargs.get("exclude_ports", "")
        if exclude_ports:
            args += f" --exclude-ports {exclude_ports.strip()}"
        logger.info("nmap scan: target=%s args=%s", target, args)

        result = run_nmap_scan(target, args)

        # 检测 nmap 是否报错
        scan_hosts = result.get("scan", {})
        scanstats = result.get("nmap", {}).get("scanstats", {})
        exit_msg = scanstats.get("errormsg", "")
        if exit_msg:
            logger.warning("nmap error for %s: %s", target, exit_msg)

        findings = []
        for host, host_data in scan_hosts.items():
            for proto in ("tcp", "udp"):
                ports_data = host_data.get(proto, {})
                if not isinstance(ports_data, dict):
                    continue
                for port, port_info in ports_data.items():
                    if not isinstance(port_info, dict):
                        continue
                    state = port_info.get("state", "unknown")
                    findings.append({
                        "host": host, "port": int(port), "protocol": proto,
                        "type": "port", "severity": _port_severity(int(port), state),
                        "title": f"Port {port}/{proto} {state}",
                        "description": port_info.get("reason", ""),
                        "remediation": "", "cve_id": "", "cvss_score": 0.0,
                        "evidence": f"service: {port_info.get('name', '')} {port_info.get('version', '')}",
                        "state": "open" if state == "open" else "closed",
                    })

        if not findings and not exit_msg:
            logger.warning("nmap scan %s produced 0 findings (args=%s, hosts_scanned=%s)",
                         target, args, scanstats.get("totalhosts", "?"))

        return {"findings": findings, "summary": self._build_summary(findings), "raw_data": result}
