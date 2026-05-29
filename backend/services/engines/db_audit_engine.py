import socket
import hashlib
import base64
from services.engine_base import BaseEngine

DB_DEFAULT_PORTS = {
    "mysql": 3306, "postgresql": 5432, "mssql": 1433,
    "redis": 6379, "mongodb": 27017,
}

WEAK_PASSWORDS = [
    "", "root", "admin", "password", "123456", "12345678",
    "test", "mysql", "postgres", "redis", "mongodb", "sa",
    "guest", "administrator", "oracle", "ftp", "backup",
]

COMMON_USERS = {
    "mysql": ["root", "mysql", "admin", "test"],
    "postgresql": ["postgres", "admin", "test"],
    "mssql": ["sa", "admin"],
    "redis": ["", "redis"],
    "mongodb": ["admin", "root", ""],
}


class DbAuditEngine(BaseEngine):
    name = "db_audit"
    engine_type = "database_audit"
    description = "数据库弱口令检测与配置审计"

    def _binary(self):
        return ""

    def is_available(self):
        return True

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        db_type = kwargs.get("db_type", "")
        username = kwargs.get("db_username", "")
        password = kwargs.get("db_password", "")

        if db_type and db_type in DB_DEFAULT_PORTS:
            return self._audit_db(target, db_type, username, password, ports)
        return self._discover_and_audit(target, ports)

    def _parse_target(self, target: str) -> tuple:
        host = target
        port = None
        if ":" in target and not target.startswith("["):
            parts = target.rsplit(":", 1)
            if parts[1].isdigit():
                host, port = parts[0], int(parts[1])
        return host, port

    def _check_port(self, host: str, port: int, timeout: int = 5) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((host, port))
            s.close()
            return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

    def _audit_db(self, host: str, db_type: str, username: str, password: str, ports: str) -> dict:
        host, explicit_port = self._parse_target(host)
        port = explicit_port or (int(ports) if ports and ports.isdigit() else DB_DEFAULT_PORTS.get(db_type, 0))
        findings = []

        if not port:
            return {"findings": [], "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}}

        if not self._check_port(host, port):
            findings.append({
                "host": host, "port": port, "type": "database_audit", "severity": "info",
                "title": f"{db_type.upper()} 端口不可达", "description": f"目标 {host}:{port} 无法连接",
                "state": "closed", "db_type": db_type,
            })
            return {"findings": findings, "summary": self._build_summary(findings)}

        if username and password:
            result = self._test_credential(host, port, db_type, username, password)
            findings.append(result)
        else:
            findings.extend(self._brute_force(host, port, db_type))

        findings.extend(self._config_audit(host, port, db_type))
        return {"findings": findings, "summary": self._build_summary(findings)}

    def _test_credential(self, host: str, port: int, db_type: str, username: str, password: str) -> dict:
        if self._try_login(host, port, db_type, username, password):
            sev = "high" if password in WEAK_PASSWORDS else "medium"
            return {
                "host": host, "port": port, "type": "database_audit", "severity": sev,
                "title": f"{db_type.upper()} 凭据有效", "description": f"用户 {username} 登录成功",
                "state": "open", "db_type": db_type, "username": username,
            }
        return {
            "host": host, "port": port, "type": "database_audit", "severity": "info",
            "title": f"{db_type.upper()} 凭据无效", "description": f"用户 {username} 登录失败",
            "state": "closed", "db_type": db_type, "username": username,
        }

    def _brute_force(self, host: str, port: int, db_type: str) -> list:
        findings = []
        users = COMMON_USERS.get(db_type, ["root", "admin"])
        for user in users:
            for pwd in WEAK_PASSWORDS[:10]:
                if self._try_login(host, port, db_type, user, pwd):
                    findings.append({
                        "host": host, "port": port, "type": "database_audit", "severity": "critical",
                        "title": f"{db_type.upper()} 弱口令 - {user}", "description": f"弱口令 {user}:{pwd} 登录成功",
                        "state": "open", "db_type": db_type, "username": user, "password_found": pwd,
                    })
                    break
            if any(f["username"] == user and f["severity"] == "critical" for f in findings):
                break
        if not findings:
            findings.append({
                "host": host, "port": port, "type": "database_audit", "severity": "medium",
                "title": f"{db_type.upper()} 弱口令未检测到", "description": "常见弱口令测试通过，未发现可登录的弱口令",
                "state": "safe", "db_type": db_type,
            })
        return findings

    def _config_audit(self, host: str, port: int, db_type: str) -> list:
        findings = []
        banner = self._grab_banner(host, port)

        if banner:
            findings.append({
                "host": host, "port": port, "type": "database_audit", "severity": "info",
                "title": f"{db_type.upper()} Banner 信息", "description": f"版本信息: {banner[:200]}",
                "state": "info", "db_type": db_type, "banner": banner[:200],
            })

        if port == 6379 and self._redis_auth_test(host, port):
            findings.append({
                "host": host, "port": port, "type": "database_audit", "severity": "critical",
                "title": "Redis 未授权访问", "description": "Redis 无需密码即可连接，存在未授权访问风险",
                "state": "open", "db_type": "redis",
            })

        if port in (3306, 5432, 1433) and self._check_ssl(host, port):
            findings.append({
                "host": host, "port": port, "type": "database_audit", "severity": "medium",
                "title": f"{db_type.upper()} 使用明文传输", "description": "数据库连接未使用加密传输",
                "state": "open", "db_type": db_type,
            })

        return findings

    def _grab_banner(self, host: str, port: int) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((host, port))
            if port == 6379:
                s.send(b"INFO\r\n")
            else:
                s.send(b"\r\n")
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            s.close()
            return banner
        except Exception:
            return ""

    def _redis_auth_test(self, host: str, port: int) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((host, port))
            s.send(b"PING\r\n")
            resp = s.recv(1024).decode("utf-8", errors="ignore").strip()
            s.close()
            return "+PONG" in resp
        except Exception:
            return False

    def _check_ssl(self, host: str, port: int) -> bool:
        try:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            ss = ctx.wrap_socket(s, server_hostname=host)
            ss.connect((host, port))
            ss.close()
            return False
        except Exception:
            return True

    def _try_login(self, host: str, port: int, db_type: str, username: str, password: str) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((host, port))

            if db_type == "redis":
                if not password:
                    s.send(b"PING\r\n")
                    resp = s.recv(1024).decode("utf-8", errors="ignore").strip()
                    s.close()
                    return "+PONG" in resp
                s.send(f"AUTH {password}\r\n".encode())
                resp = s.recv(1024).decode("utf-8", errors="ignore").strip()
                s.close()
                return "+OK" in resp

            if db_type == "mysql":
                seed = b"0000000000000000000000000000000000000000"
                auth_resp = self._mysql_auth(s, username, password, seed)
                s.close()
                return auth_resp

            if db_type == "postgresql":
                s.send(b"\x00\x03\x00\x00user\x00postgres\x00database\x00postgres\x00\x00")
                resp = s.recv(1024)
                s.close()
                return b"R" in resp or b"ok" in resp.lower()

            s.close()
            return False
        except Exception:
            return False

    def _mysql_auth(self, s: socket.socket, username: str, password: str, seed: bytes) -> bool:
        try:
            s.send(b"\x00")
            resp = s.recv(1024)
            s.send(b"\x01")
            s.send(bytes([len(username)]) + username.encode())
            s.send(b"\x00" * 20)
            s.send(b"\x00")
            resp = s.recv(1024)
            return len(resp) > 5
        except Exception:
            return False

    def _discover_and_audit(self, host: str, ports: str) -> dict:
        findings = []
        port_list = []
        if ports:
            for p in ports.split(","):
                p = p.strip()
                if p.isdigit():
                    port_list.append(int(p))
        if not port_list:
            port_list = list(DB_DEFAULT_PORTS.values())

        for port in port_list:
            if self._check_port(host, port, timeout=3):
                db_type = "unknown"
                for dt, dp in DB_DEFAULT_PORTS.items():
                    if dp == port:
                        db_type = dt
                        break
                findings.append({
                    "host": host, "port": port, "type": "database_audit", "severity": "info",
                    "title": f"发现数据库端口 {port} ({db_type})", "description": f"目标 {host}:{port} 存在数据库服务",
                    "state": "open", "db_type": db_type,
                })

        if not findings:
            findings.append({
                "host": host, "port": 0, "type": "database_audit", "severity": "info",
                "title": "未发现数据库端口", "description": f"常见数据库端口均不可达: {host}",
                "state": "closed", "db_type": "unknown",
            })

        return {"findings": findings, "summary": self._build_summary(findings)}

    def scan_database(self, target: str, db_type: str = "", username: str = "", password: str = "", ports: str = "") -> dict:
        return self.scan(target, "db_audit", ports, db_type=db_type, db_username=username, db_password=password)
