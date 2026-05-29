import re

_tag_re = re.compile(r"<[^>]*>")
_ipv4_re = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_cidr_re = re.compile(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$")
_domain_re = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$")
_ipv6_re = re.compile(r"^[0-9a-fA-F:]+$")
_url_re = re.compile(r"^https?://")
_host_port_re = re.compile(r"^[a-zA-Z0-9.\-]+:\d{1,5}$")


def sanitize_string(s: str, max_length: int = 200) -> str:
    cleaned = _tag_re.sub("", s)
    return cleaned[:max_length].strip()


def validate_target(t: str) -> bool:
    t = t.strip()
    if not t:
        return False
    dangerous_chars = set(";|&`$(){}[]<>!\\\"'")
    if any(c in t for c in dangerous_chars):
        return False
    for kw in ("DROP ", "DELETE ", "INSERT ", "UPDATE ", "SELECT ", "UNION ", "--", "/*"):
        if kw.lower() in t.lower():
            return False
    if _url_re.match(t):
        return True
    # host:port 格式（如 127.0.0.1:3306、example.com:8080）
    if _host_port_re.match(t):
        host, port = t.rsplit(":", 1)
        if 1 <= int(port) <= 65535:
            return validate_target(host)
    if _cidr_re.match(t):
        parts = t.split("/")[0].split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            return True
        return False
    if _ipv4_re.match(t):
        parts = t.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            return True
        return False
    if _ipv6_re.match(t):
        return True
    if _domain_re.match(t):
        return True
    return False
