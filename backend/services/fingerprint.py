import hashlib
import re


def update_fingerprint(asset) -> str:
    raw = f"{asset.mac_address}|{asset.os_info}|{asset.vendor}"
    asset.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:32]
    return asset.fingerprint


def identify_device(results: dict) -> dict:
    info = {"os_info": "", "device_type": "", "vendor": "", "mac_address": "", "hostname": ""}

    scan_data = results.get("scan", {})
    for host, host_data in scan_data.items():
        if host_data.get("hostnames", []):
            info["hostname"] = host_data["hostnames"][0].get("name", "")

        addresses = host_data.get("addresses", {})
        if isinstance(addresses, dict):
            mac_addr = addresses.get("mac", {})
            if isinstance(mac_addr, dict):
                info["mac_address"] = mac_addr.get("addr", "")
                info["vendor"] = mac_addr.get("vendor", "")
        elif isinstance(addresses, list):
            for addr in addresses:
                if isinstance(addr, dict) and addr.get("addrtype") == "mac":
                    info["mac_address"] = addr.get("addr", "")
                    info["vendor"] = addr.get("vendor", "")

        osmatch = host_data.get("osmatch", [])
        if osmatch:
            info["os_info"] = osmatch[0].get("name", "")

    if results.get("os_info"):
        info["os_info"] = results["os_info"]
    if results.get("hostname"):
        info["hostname"] = results["hostname"]
    if results.get("mac_address"):
        info["mac_address"] = results["mac_address"]
    if results.get("vendor"):
        info["vendor"] = results["vendor"]

    info["device_type"] = _guess_device_type(info)
    return info


def _guess_device_type(info: dict) -> str:
    os_info = info.get("os_info", "").lower()
    vendor = info.get("vendor", "").lower()
    hostname = info.get("hostname", "").lower()

    network_vendors = ["cisco", "juniper", "huawei", "h3c", "arista", "fortinet", "paloalto", "mikrotik"]
    firewall_vendors = ["fortinet", "paloalto", "checkpoint", "sophos", "sonicwall"]
    db_keywords = ["mysql", "postgresql", "oracle", "mssql", "redis", "mongodb"]
    iot_keywords = ["iot", "camera", "sensor", "printer", "thermostat"]

    if any(v in vendor for v in firewall_vendors) or "firewall" in hostname:
        return "firewall"
    if any(v in vendor for v in network_vendors) or "switch" in hostname or "router" in hostname:
        return "network_device"
    if any(k in hostname or k in os_info for k in db_keywords):
        return "database"
    if any(k in hostname or k in os_info for k in iot_keywords):
        return "iot"
    if "windows" in os_info or "win" in os_info:
        return "workstation"
    if "linux" in os_info or "ubuntu" in os_info or "centos" in os_info or "debian" in os_info:
        return "server"
    return "other"
