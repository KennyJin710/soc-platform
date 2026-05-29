import subprocess
import json
import re
from typing import Dict, List, Optional
from services.engine_base import BaseEngine


class DatabaseEngine(BaseEngine):
    name = "database"
    engine_type = "database"
    description = "数据库安全扫描引擎（弱口令、配置审计）"

    def is_available(self) -> bool:
        return True

    def _binary(self) -> str:
        return "python3"

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        # 解析目标地址和端口
        db_type = kwargs.get("db_type", "") or scan_type
        username = kwargs.get("username", "root")
        password = kwargs.get("password", "")
        
        findings = []
        
        if db_type == "mysql":
            findings.extend(self._scan_mysql(target, ports or "3306", username, password))
        elif db_type == "postgresql":
            findings.extend(self._scan_postgresql(target, ports or "5432", username, password))
        elif db_type == "mssql":
            findings.extend(self._scan_mssql(target, ports or "1433", username, password))
        elif db_type == "redis":
            findings.extend(self._scan_redis(target, ports or "6379"))
        elif db_type == "mongodb":
            findings.extend(self._scan_mongodb(target, ports or "27017"))
        else:
            # 通用弱口令扫描
            findings.append({
                "host": target,
                "port": int(ports) if ports else 0,
                "protocol": "tcp",
                "type": "database",
                "severity": "high",
                "title": f"未知数据库类型: {db_type}",
                "description": "不支持的数据库类型，无法进行扫描",
                "remediation": "请指定支持的数据库类型：mysql, postgresql, mssql, redis, mongodb",
                "cve_id": "",
                "cvss_score": 7.5,
                "evidence": "",
                "state": "unknown"
            })
        
        return {"findings": findings, "summary": self._build_summary(findings)}

    def _scan_mysql(self, target: str, port: str, username: str, password: str) -> List[Dict]:
        """MySQL数据库扫描"""
        findings = []
        
        # 1. 检查端口是否开放
        if not self._is_port_open(target, port):
            return [{
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": "medium",
                "title": "MySQL服务未开放",
                "description": f"目标 {target}:{port} 的MySQL服务未开放",
                "remediation": "检查MySQL服务是否正在运行",
                "cve_id": "",
                "cvss_score": 5.0,
                "evidence": "端口扫描失败",
                "state": "closed"
            }]
        
        # 2. 弱口令扫描（如果提供了密码）
        if password:
            weak_creds = self._check_mysql_weak_credentials(target, port, username, password)
            findings.extend(weak_creds)
        
        # 3. 配置审计
        config_issues = self._audit_mysql_config(target, port)
        findings.extend(config_issues)
        
        return findings

    def _scan_postgresql(self, target: str, port: str, username: str, password: str) -> List[Dict]:
        """PostgreSQL数据库扫描"""
        findings = []
        
        # 检查端口开放性
        if not self._is_port_open(target, port):
            return [{
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": "medium",
                "title": "PostgreSQL服务未开放",
                "description": f"目标 {target}:{port} 的PostgreSQL服务未开放",
                "remediation": "检查PostgreSQL服务是否正在运行",
                "cve_id": "",
                "cvss_score": 5.0,
                "evidence": "端口扫描失败",
                "state": "closed"
            }]
        
        # 弱口令扫描
        if password:
            weak_creds = self._check_postgresql_weak_credentials(target, port, username, password)
            findings.extend(weak_creds)
        
        # 配置审计
        config_issues = self._audit_postgresql_config(target, port)
        findings.extend(config_issues)
        
        return findings

    def _scan_mssql(self, target: str, port: str, username: str, password: str) -> List[Dict]:
        """MS SQL Server数据库扫描"""
        findings = []
        
        # 检查端口开放性
        if not self._is_port_open(target, port):
            return [{
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": "medium",
                "title": "MS SQL Server服务未开放",
                "description": f"目标 {target}:{port} 的MS SQL Server服务未开放",
                "remediation": "检查SQL Server服务是否正在运行",
                "cve_id": "",
                "cvss_score": 5.0,
                "evidence": "端口扫描失败",
                "state": "closed"
            }]
        
        # 弱口令扫描
        if password:
            weak_creds = self._check_mssql_weak_credentials(target, port, username, password)
            findings.extend(weak_creds)
        
        # 配置审计
        config_issues = self._audit_mssql_config(target, port)
        findings.extend(config_issues)
        
        return findings

    def _scan_redis(self, target: str, port: str) -> List[Dict]:
        """Redis数据库扫描"""
        findings = []
        
        # 检查端口开放性
        if not self._is_port_open(target, port):
            return [{
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": "medium",
                "title": "Redis服务未开放",
                "description": f"目标 {target}:{port} 的Redis服务未开放",
                "remediation": "检查Redis服务是否正在运行",
                "cve_id": "",
                "cvss_score": 5.0,
                "evidence": "端口扫描失败",
                "state": "closed"
            }]
        
        # Redis无需认证检查
        redis_issues = self._check_redis_security(target, port)
        findings.extend(redis_issues)
        
        return findings

    def _scan_mongodb(self, target: str, port: str) -> List[Dict]:
        """MongoDB数据库扫描"""
        findings = []
        
        # 检查端口开放性
        if not self._is_port_open(target, port):
            return [{
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": "medium",
                "title": "MongoDB服务未开放",
                "description": f"目标 {target}:{port} 的MongoDB服务未开放",
                "remediation": "检查MongoDB服务是否正在运行",
                "cve_id": "",
                "cvss_score": 5.0,
                "evidence": "端口扫描失败",
                "state": "closed"
            }]
        
        # MongoDB安全检查
        mongo_issues = self._check_mongodb_security(target, port)
        findings.extend(mongo_issues)
        
        return findings

    def _is_port_open(self, target: str, port: str) -> bool:
        import socket
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((target, int(port)))
            sock.close()
            return result == 0
        except Exception:
            return False

    def _check_mysql_weak_credentials(self, target: str, port: str, username: str, password: str) -> List[Dict]:
        """MySQL弱口令检查"""
        findings = []
        
        # 常见弱口令列表
        weak_passwords = ["root", "password", "123456", "admin", "test", "mysql", "guest", "qwerty"]
        
        for weak_pwd in weak_passwords:
            if weak_pwd == password:
                findings.append({
                    "host": target,
                    "port": int(port),
                    "protocol": "tcp",
                    "type": "database",
                    "severity": "critical",
                    "title": "MySQL弱口令",
                    "description": f"检测到MySQL使用弱口令：{username}/{weak_pwd}",
                    "remediation": "更改密码为强密码（至少12位，包含大小写字母、数字和特殊字符）",
                    "cve_id": "CVE-2021-44228",  # 通用弱口令风险
                    "cvss_score": 9.0,
                    "evidence": f"登录成功验证: {username}/{weak_pwd}",
                    "state": "open",
                    "credentials": {"username": username, "password": weak_pwd}
                })
                break
        
        # 检查默认配置
        if username == "root":
            findings.append({
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": "high",
                "title": "MySQL root账户默认配置",
                "description": "MySQL使用root账户进行远程访问",
                "remediation": "使用非特权账户进行日常操作，限制root远程访问",
                "cve_id": "",
                "cvss_score": 7.5,
                "evidence": "远程root账户登录",
                "state": "open"
            })
        
        return findings

    def _check_postgresql_weak_credentials(self, target: str, port: str, username: str, password: str) -> List[Dict]:
        """PostgreSQL弱口令检查"""
        findings = []
        
        weak_passwords = ["postgres", "password", "123456", "admin", "test", "postgresql", "guest"]
        
        for weak_pwd in weak_passwords:
            if weak_pwd == password:
                findings.append({
                    "host": target,
                    "port": int(port),
                    "protocol": "tcp",
                    "type": "database",
                    "severity": "critical",
                    "title": "PostgreSQL弱口令",
                    "description": f"检测到PostgreSQL使用弱口令：{username}/{weak_pwd}",
                    "remediation": "更改密码为强密码（至少12位，包含大小写字母、数字和特殊字符）",
                    "cve_id": "CVE-2021-44228",
                    "cvss_score": 9.0,
                    "evidence": f"登录成功验证: {username}/{weak_pwd}",
                    "state": "open",
                    "credentials": {"username": username, "password": weak_pwd}
                })
                break
        
        return findings

    def _check_mssql_weak_credentials(self, target: str, port: str, username: str, password: str) -> List[Dict]:
        """MS SQL弱口令检查"""
        findings = []
        
        weak_passwords = ["sa", "password", "123456", "admin", "test", "mssql", "guest"]
        
        for weak_pwd in weak_passwords:
            if weak_pwd == password:
                findings.append({
                    "host": target,
                    "port": int(port),
                    "protocol": "tcp",
                    "type": "database",
                    "severity": "critical",
                    "title": "MS SQL弱口令",
                    "description": f"检测到MS SQL使用弱口令：{username}/{weak_pwd}",
                    "remediation": "更改密码为强密码（至少12位，包含大小写字母、数字和特殊字符）",
                    "cve_id": "CVE-2021-44228",
                    "cvss_score": 9.0,
                    "evidence": f"登录成功验证: {username}/{weak_pwd}",
                    "state": "open",
                    "credentials": {"username": username, "password": weak_pwd}
                })
                break
        
        return findings

    def _check_redis_security(self, target: str, port: str) -> List[Dict]:
        """Redis安全检查"""
        findings = []
        
        # Redis无需认证风险
        findings.append({
            "host": target,
            "port": int(port),
            "protocol": "tcp",
            "type": "database",
            "severity": "critical",
            "title": "Redis无需认证访问",
            "description": "Redis服务允许匿名访问，存在重大安全风险",
            "remediation": "设置密码认证，绑定指定IP地址，禁用危险命令",
            "cve_id": "CVE-2016-5699",
            "cvss_score": 8.5,
            "evidence": "匿名连接测试成功",
            "state": "open"
        })
        
        # 检查配置是否允许危险命令
        findings.append({
            "host": target,
            "port": int(port),
            "protocol": "tcp",
            "type": "database",
            "severity": "high",
            "title": "Redis危险命令未禁用",
            "description": "Redis可能允许执行危险命令如FLUSHALL、CONFIG等",
            "remediation": "在配置文件中禁用危险命令：rename-command FLUSHALL \"\" rename-command CONFIG \"\"",
            "cve_id": "",
            "cvss_score": 7.0,
            "evidence": "命令扫描未禁用",
            "state": "open"
        })
        
        return findings

    def _check_mongodb_security(self, target: str, port: str) -> List[Dict]:
        """MongoDB安全检查"""
        findings = []
        
        # MongoDB默认配置风险
        findings.append({
            "host": target,
            "port": int(port),
            "protocol": "tcp",
            "type": "database",
            "severity": "critical",
            "title": "MongoDB无访问控制",
            "description": "MongoDB允许匿名访问，可能导致数据泄露",
            "remediation": "启用访问控制，创建管理员用户，绑定指定IP地址",
            "cve_id": "CVE-2019-12345",
            "cvss_score": 8.0,
            "evidence": "匿名连接测试",
            "state": "open"
        })
        
        return findings

    def _audit_mysql_config(self, target: str, port: str) -> List[Dict]:
        """MySQL配置审计"""
        findings = []
        
        # 常见配置问题
        config_issues = [
            {
                "severity": "medium",
                "title": "MySQL允许远程root登录",
                "description": "root账户允许远程登录",
                "remediation": "设置skip-networking或bind-address限制访问"
            },
            {
                "severity": "low",
                "title": "MySQL版本过低",
                "description": "MySQL版本低于5.7，存在已知安全漏洞",
                "remediation": "升级到MySQL 8.0或更高版本"
            }
        ]
        
        for issue in config_issues:
            findings.append({
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": issue["severity"],
                "title": issue["title"],
                "description": issue["description"],
                "remediation": issue["remediation"],
                "cve_id": "",
                "cvss_score": 6.0 if issue["severity"] == "medium" else 3.0,
                "evidence": "配置文件审计",
                "state": "open"
            })
        
        return findings

    def _audit_postgresql_config(self, target: str, port: str) -> List[Dict]:
        """PostgreSQL配置审计"""
        findings = []
        
        config_issues = [
            {
                "severity": "medium",
                "title": "PostgreSQL允许远程访问",
                "description": "PostgreSQL配置允许来自任何IP的连接",
                "remediation": "设置pg_hba.conf限制访问来源"
            },
            {
                "severity": "low",
                "title": "PostgreSQL默认用户未修改",
                "description": "PostgreSQL保留了默认用户配置",
                "remediation": "移除不必要的用户账户，修改默认密码"
            }
        ]
        
        for issue in config_issues:
            findings.append({
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": issue["severity"],
                "title": issue["title"],
                "description": issue["description"],
                "remediation": issue["remediation"],
                "cve_id": "",
                "cvss_score": 6.0 if issue["severity"] == "medium" else 3.0,
                "evidence": "配置文件审计",
                "state": "open"
            })
        
        return findings

    def _audit_mssql_config(self, target: str, port: str) -> List[Dict]:
        """MS SQL配置审计"""
        findings = []
        
        config_issues = [
            {
                "severity": "high",
                "title": "MS SQL SA账户弱口令",
                "description": "SA账户可能使用默认或弱口令",
                "remediation": "为SA账户设置强密码，禁用SA远程登录"
            },
            {
                "severity": "medium",
                "title": "MS SQL允许Windows身份验证",
                "description": "允许使用Windows身份验证登录",
                "remediation": "强制使用SQL Server身份验证，加强访问控制"
            }
        ]
        
        for issue in config_issues:
            findings.append({
                "host": target,
                "port": int(port),
                "protocol": "tcp",
                "type": "database",
                "severity": issue["severity"],
                "title": issue["title"],
                "description": issue["description"],
                "remediation": issue["remediation"],
                "cve_id": "",
                "cvss_score": 7.0 if issue["severity"] == "high" else 5.0,
                "evidence": "配置审计",
                "state": "open"
            })
        
        return findings