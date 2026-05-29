import nmap as _nmap
import xml.etree.ElementTree as ET
import logging

logger = logging.getLogger(__name__)

# 默认扫描超时（秒）
SCAN_TIMEOUT = 600


def run_nmap_scan(target: str, arguments: str, timeout: int = SCAN_TIMEOUT) -> dict:
    nm = _nmap.PortScanner()
    try:
        nm.scan(hosts=target, arguments=arguments, timeout=timeout)
    except Exception as e:
        logger.warning("nmap scan error for %s: %s", target, e)
        return {"scan": {}}
    return nm._scan_result if hasattr(nm, '_scan_result') else nm.analyse_nmap_xml_scan(nm.get_nmap_last_output())
