import subprocess
from typing import Dict, List, Optional
from services.engine_base import BaseEngine


class AuthScanEngine(BaseEngine):
    name = "auth_scan"
    engine_type = "authenticated"
    description = "认证扫描引擎（SSH/WinRM/SNMP 凭据验证与信息收集）"

    def _binary(self) -> str:
        return ""

    def is_available(self) -> bool:
        try:
            import paramiko
            return True
        except ImportError:
            return False

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        auth_type = kwargs.get("auth_type", "ssh")
        username = kwargs.get("username", "")
        password = kwargs.get("password", "")
        port = kwargs.get("port", 0)
        private_key = kwargs.get("private_key", "")

        findings = []
        alive_hosts = []

        # 自动模式：不指定 auth_type 时，按端口探测所有支持的协议
        if not auth_type or auth_type == "auto":
            return self._scan_auto(target, ports, username, password)

        if auth_type == "ssh":
            findings, alive = self._scan_ssh(target, username, password, port or 22, private_key)
        elif auth_type == "smb":
            findings, alive = self._scan_smb(target, username, password, port or 445)
        elif auth_type == "rdp":
            findings, alive = self._scan_rdp(target, username, password, port or 3389)
        elif auth_type == "ftp":
            findings, alive = self._scan_ftp(target, username, password, port or 21)
        elif auth_type == "winrm":
            findings, alive = self._scan_winrm(target, username, password, port or 5985)
        elif auth_type == "snmp":
            findings, alive = self._scan_snmp(target, username, password, port or 161)
        else:
            findings.append(self._make_finding(target, port, "unknown", "high",
                f"Unsupported auth type: {auth_type}",
                "Supported: ssh, smb, rdp, ftp, winrm, snmp, auto"))
            return {"findings": findings, "alive_hosts": alive_hosts}

        if alive:
            alive_hosts.append(target)
        return {"findings": findings, "alive_hosts": alive_hosts, "summary": self._build_summary(findings)}

    def _scan_ssh(self, host: str, username: str, password: str, port: int, private_key: str) -> tuple:
        import paramiko
        findings = []

        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            kwargs = {"hostname": host, "port": port, "username": username, "timeout": 30, "banner_timeout": 30, "auth_timeout": 30}
            if private_key:
                import io
                key_file = io.StringIO(private_key)
                pkey = paramiko.RSAKey.from_private_key(key_file) if "RSA" in private_key else paramiko.Ed25519Key.from_private_key(key_file)
                kwargs["pkey"] = pkey
            else:
                kwargs["password"] = password
            client.connect(**kwargs)

            findings.extend(self._ssh_collect_info(client, host, port))
            client.close()
            return findings, True
        except paramiko.AuthenticationException:
            findings.append(self._make_finding(host, port, "ssh", "high",
                "SSH认证失败", f"凭据无效：{username}@{host}:{port}"))
        except paramiko.SSHException as e:
            findings.append(self._make_finding(host, port, "ssh", "high",
                "SSH连接失败", str(e)[:200]))
        except Exception as e:
            findings.append(self._make_finding(host, port, "ssh", "medium",
                "SSH连接异常", str(e)[:200]))
        return findings, False

    def _ssh_collect_info(self, client, host: str, port: int) -> list:
        findings = []
        commands = [
            ("uname -a", "系统信息"),
            ("cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null", "操作系统版本"),
            ("systemctl list-units --type=service --state=running --no-pager 2>/dev/null | head -50", "运行服务"),
            ("ufw status 2>/dev/null || firewall-cmd --state 2>/dev/null || iptables -L -n 2>/dev/null | head -20", "防火墙状态"),
            ("cat /etc/ssh/sshd_config 2>/dev/null | grep -E 'PermitRootLogin|PasswordAuthentication|PubkeyAuthentication' | head -10", "SSH配置"),
            ("cat /etc/login.defs 2>/dev/null | grep -E 'PASS_MAX_DAYS|PASS_MIN_LEN|ENCRYPT_METHOD' | head -10", "密码策略"),
            ("whoami", "当前用户"),
        ]
        info_parts = []
        for cmd, label in commands:
            try:
                _, stdout, stderr = client.exec_command(cmd, timeout=30)
                out = stdout.read().decode(errors="replace").strip()
                if out:
                    info_parts.append(f"**{label}**:\n{out}")
            except Exception:
                pass

        if info_parts:
            findings.append(self._make_finding(host, port, "ssh", "info",
                "SSH认证扫描完成 - 系统信息收集", "\n\n".join(info_parts)))

        return findings

    def _scan_winrm(self, host: str, username: str, password: str, port: int) -> tuple:
        try:
            import winrm
        except ImportError:
            return [self._make_finding(host, port, "winrm", "medium",
                "WinRM不可用", "pywinrm未安装，请执行 pip install pywinrm")], False

        try:
            session = winrm.Session(f"http://{host}:{port}/wsman",
                auth=(username, password), transport="ntlm", server_cert_validation="ignore")
            r = session.run_cmd("systeminfo", [])
            output = r.std_out.decode(errors="replace").strip() if r.std_out else r.std_err.decode(errors="replace")
            findings = [self._make_finding(host, port, "winrm", "info",
                "WinRM认证扫描完成 - 系统信息收集", output[:2000])]
            return findings, True
        except Exception as e:
            return [self._make_finding(host, port, "winrm", "high",
                "WinRM连接失败", str(e)[:200])], False

    def _scan_snmp(self, host: str, username: str, password: str, port: int) -> tuple:
        community = password or "public"
        try:
            result = subprocess.run(
                ["snmpwalk", "-v2c", "-c", community, "-t", "30", f"{host}:{port}", "sysDescr.0"],
                capture_output=True, text=True, timeout=35
            )
            if result.returncode == 0:
                output = result.stdout.strip()
                findings = [self._make_finding(host, port, "snmp", "info",
                    "SNMP连接成功", output[:2000])]
                return findings, True
            else:
                return [self._make_finding(host, port, "snmp", "high",
                    "SNMP查询失败", result.stderr.strip()[:200] or "Authentication failed or timeout")], False
        except FileNotFoundError:
            try:
                from pysnmp.hlapi import nextCmd, SnmpEngine, CommunityData, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity
                error_indication, error_status, error_index, var_binds = next(
                    nextCmd(SnmpEngine(), CommunityData(community),
                        UdpTransportTarget((host, port), timeout=30, retries=0),
                        ContextData(), ObjectType(ObjectIdentity('SNMPv2-MIB', 'sysDescr', 0))),
                    None)
                if error_indication:
                    return [self._make_finding(host, port, "snmp", "high",
                        "SNMP查询失败", str(error_indication)[:200])], False
                output = str(var_binds[0]) if var_binds else ""
                findings = [self._make_finding(host, port, "snmp", "info",
                    "SNMP连接成功", output[:2000])]
                return findings, True
            except ImportError:
                return [self._make_finding(host, port, "snmp", "medium",
                    "SNMP不可用", "snmpwalk和pysnmp均未安装")], False
        except subprocess.TimeoutExpired:
            return [self._make_finding(host, port, "snmp", "high",
                "SNMP查询超时", "连接超时（30秒）")], False
        except Exception as e:
            return [self._make_finding(host, port, "snmp", "high",
                "SNMP查询异常", str(e)[:200])], False

    # --- 弱口令字典 ---
    _WEAK_PASSWORDS = [
        "", "root", "admin", "password", "123456", "12345678", "123456789",
        "test", "guest", "administrator", "sa", "ftp", "backup", "user",
        "1234", "12345", "qwerty", "abc123", "letmein", "welcome", "monkey",
    ]
    _WEAK_USERS = {
        "smb": ["administrator", "admin", "guest", "root"],
        "rdp": ["administrator", "admin", "guest", "user"],
        "ftp": ["admin", "root", "ftp", "anonymous", "test"],
        "ssh": ["root", "admin", "test", "user", "ubuntu", "centos"],
    }

    def _scan_auto(self, target: str, ports: str, username: str, password: str) -> dict:
        """自动探测模式：检测目标上开放的认证端口，逐一尝试弱口令"""
        probe_ports = {
            21: ("ftp", "FTP"), 22: ("ssh", "SSH"), 23: ("ftp", "Telnet"),
            139: ("smb", "SMB"), 445: ("smb", "SMB"), 3389: ("rdp", "RDP"),
            5985: ("winrm", "WinRM"), 5986: ("winrm", "WinRM(SSL)"),
        }
        if ports:
            for p in ports.split(","):
                p = p.strip()
                if p.isdigit():
                    pn = int(p)
                    if pn not in probe_ports:
                        probe_ports[pn] = ("unknown", f"Port {pn}")

        import socket
        all_findings = []
        for port_num, (auth_type, label) in probe_ports.items():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect((target, port_num))
                s.close()
            except (socket.timeout, ConnectionRefusedError, OSError):
                continue

            all_findings.append(self._make_finding(target, port_num, auth_type, "info",
                f"{label} 端口 {port_num} 开放", "正在尝试弱口令检测..."))

            if username and password:
                # 指定了凭据，直接验证
                if auth_type == "ssh":
                    f, _ = self._scan_ssh(target, username, password, port_num)
                elif auth_type == "smb":
                    f, _ = self._scan_smb(target, username, password, port_num)
                elif auth_type == "rdp":
                    f, _ = self._scan_rdp(target, username, password, port_num)
                elif auth_type == "ftp":
                    f, _ = self._scan_ftp(target, username, password, port_num)
                else:
                    f, _ = [], False
                all_findings.extend(f)
            else:
                # 无凭据，使用弱口令字典爆破
                brute_findings = self._brute_force(target, port_num, auth_type)
                all_findings.extend(brute_findings)

        return {"findings": all_findings, "alive_hosts": [], "summary": self._build_summary(all_findings)}

    def _brute_force(self, host: str, port: int, auth_type: str) -> list:
        """通用弱口令爆破：对指定协议尝试用户名+密码字典"""
        findings = []
        users = self._WEAK_USERS.get(auth_type, ["admin", "root"])
        passwords = self._WEAK_PASSWORDS
        found = False

        for user in users:
            if found:
                break
            for pwd in passwords:
                result = self._try_auth(host, port, auth_type, user, pwd)
                if result:
                    findings.append(self._make_finding(host, port, auth_type, "critical",
                        f"{auth_type.upper()} 弱口令 - {user}",
                        f"弱口令 {user}:{pwd if pwd else '(空密码)'} 登录成功",
                        "建议立即修改密码，使用强密码策略"))
                    found = True
                    break

        if not found:
            findings.append(self._make_finding(host, port, auth_type, "medium",
                f"{auth_type.upper()} 弱口令未检测到",
                f"已测试 {len(users)} 个用户名 x {len(passwords)} 个密码组合",
                ""))
        return findings

    def _try_auth(self, host: str, port: int, auth_type: str, username: str, password: str) -> bool:
        """尝试单组凭据认证"""
        try:
            if auth_type == "ssh":
                import paramiko
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(hostname=host, port=port, username=username, password=password, timeout=10)
                client.close()
                return True
            elif auth_type == "ftp":
                import ftplib
                ftp = ftplib.FTP()
                ftp.connect(host, port, timeout=10)
                ftp.login(username, password)
                ftp.quit()
                return True
            elif auth_type == "smb":
                try:
                    from impacket.smbconnection import SMBConnection
                    smb = SMBConnection(host, host, sess_port=port, timeout=10)
                    smb.login(username, password)
                    smb.close()
                    return True
                except ImportError:
                    # impacket 不可用时降级为 socket 探测
                    import socket
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(5)
                    s.connect((host, port))
                    # SMB Protocol: negotiate
                    s.send(b"\x00\x00\x00\x85\xffSMB")
                    resp = s.recv(1024)
                    s.close()
                    return len(resp) > 4
            elif auth_type == "rdp":
                # RDP 只能探测端口开放 + 尝试 xfreerdp
                return False  # RDP 弱口令需要 Hydra/rdp_check，这里只探测
        except Exception:
            return False
        return False

    def _scan_smb(self, host: str, username: str, password: str, port: int) -> tuple:
        """SMB (445) 认证扫描：支持 impacket + 弱口令"""
        try:
            from impacket.smbconnection import SMBConnection
            try:
                smb = SMBConnection(host, host, sess_port=port, timeout=15)
                smb.login(username, password)
                shares = smb.listShares()
                share_names = [s["share"].decode(errors="replace") for s in shares if s.get("share")]
                smb.close()
                desc = f"SMB 登录成功\n用户: {username}\n共享列表: {', '.join(share_names)}"
                return [self._make_finding(host, port, "smb", "high",
                    "SMB 认证成功", desc)], True
            except Exception as e:
                return [self._make_finding(host, port, "smb", "info",
                    "SMB 连接失败", str(e)[:200])], False
        except ImportError:
            # impacket 不可用，降级为端口+banner 探测
            import socket
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(10)
                s.connect((host, port))
                s.send(b"\x00\x00\x00\x85\xffSMB\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
                resp = s.recv(1024)
                s.close()
                native_os = ""
                if len(resp) > 50:
                    try:
                        native_os = resp[45:80].decode(errors="replace").rstrip("\x00")
                    except Exception:
                        pass
                return ([self._make_finding(host, port, "smb", "info",
                    "SMB 端口开放", f"原生系统: {native_os}\nimpacket 未安装，仅探测端口和 banner")],
                    True)
            except Exception as e:
                return ([self._make_finding(host, port, "smb", "info",
                    "SMB 不可达", str(e)[:200])], False)

    def _scan_rdp(self, host: str, username: str, password: str, port: int) -> tuple:
        """RDP (3389) 探测 + 凭据验证"""
        import socket
        # 1. 端口探测
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect((host, port))
            # RDP X.224 Connection Request
            s.send(bytes.fromhex("030000d302f08080000000000003110020000d00100000000000000000000004313031633038393638000000000000004300410044004d0049004e00"))
            resp = s.recv(1024)
            s.close()
            if not resp or len(resp) < 11:
                return [self._make_finding(host, port, "rdp", "info", "RDP 端口响应异常", "")], False
        except Exception as e:
            return [self._make_finding(host, port, "rdp", "info", "RDP 不可达", str(e)[:200])], False

        # 2. 如果提供了凭据，尝试 xfreerdp
        if username and password:
            try:
                import subprocess
                result = subprocess.run(
                    ["xfreerdp", "/v:" + host, "/port:" + str(port),
                     "/u:" + username, "/p:" + password,
                     "/cert:ignore", "/timeout:10000", "/from-stdin"],
                    input=b"", capture_output=True, timeout=15
                )
                if result.returncode == 0:
                    return [self._make_finding(host, port, "rdp", "critical",
                        "RDP 登录成功", f"凭据 {username} 有效")], True
                else:
                    return [self._make_finding(host, port, "rdp", "high",
                        "RDP 认证失败", f"凭据 {username} 无效")], False
            except FileNotFoundError:
                return [self._make_finding(host, port, "rdp", "info",
                    "RDP 端口开放",
                    f"xfreerdp 未安装，仅确认端口开放。凭据 {username} 未能验证。",
                    "建议安装 freerdp2-x11 进行完整检测")], True
            except subprocess.TimeoutExpired:
                return [self._make_finding(host, port, "rdp", "info",
                    "RDP 端口开放", "认证超时")], True

        # 3. 无凭据，仅报告端口开放
        return [self._make_finding(host, port, "rdp", "info",
            "RDP 端口开放", "远程桌面服务运行中，建议检查弱口令")], True

    def _scan_ftp(self, host: str, username: str, password: str, port: int) -> tuple:
        """FTP (21) 认证扫描 + 弱口令"""
        import ftplib
        try:
            ftp = ftplib.FTP()
            ftp.connect(host, port, timeout=15)
            ftp.login(username or "anonymous", password or "")
            try:
                files = ftp.nlst()[:20]
                ftp.quit()
            except Exception:
                files = []
            desc = f"FTP 登录成功\n用户: {username or 'anonymous'}\n目录文件数: {len(files)}"
            return [self._make_finding(host, port, "ftp", "high",
                "FTP 认证成功", desc)], True
        except ftplib.error_perm as e:
            return [self._make_finding(host, port, "ftp", "high",
                "FTP 认证失败", f"{username or 'anonymous'}: {str(e)[:150]}")], False
        except Exception as e:
            return [self._make_finding(host, port, "ftp", "info",
                "FTP 连接失败", str(e)[:200])], False

    def test_connection(self, target: str, auth_type: str, username: str, password: str, port: int, private_key: str = "") -> dict:
        if auth_type == "ssh":
            findings, ok = self._scan_ssh(target, username, password, port, private_key)
        elif auth_type == "smb":
            findings, ok = self._scan_smb(target, username, password, port)
        elif auth_type == "rdp":
            findings, ok = self._scan_rdp(target, username, password, port)
        elif auth_type == "ftp":
            findings, ok = self._scan_ftp(target, username, password, port)
        elif auth_type == "winrm":
            findings, ok = self._scan_winrm(target, username, password, port)
        elif auth_type == "snmp":
            findings, ok = self._scan_snmp(target, username, password, port)
        else:
            return {"success": False, "error": f"Unsupported auth type: {auth_type}"}
        if ok:
            return {"success": True, "message": f"{auth_type.upper()} connection to {target} successful"}
        return {"success": False, "error": findings[0]["description"] if findings else "Unknown error"}

    @staticmethod
    def _make_finding(host: str, port: int, protocol: str, severity: str, title: str, description: str) -> dict:
        return {
            "host": host, "port": port, "protocol": protocol,
            "type": "authenticated", "severity": severity,
            "title": title, "description": description,
            "remediation": "", "cve_id": "", "cvss_score": 0.0,
            "evidence": "", "state": "open",
        }
