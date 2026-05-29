import re
import json
import socket
import ssl
import urllib.request
import urllib.error
from urllib.parse import urlparse
from services.engine_base import BaseEngine


class WebSecurityEngine(BaseEngine):
    name = "web"
    engine_type = "web"
    description = "Web 应用安全扫描（HTTP安全头/CORS/Cookie/信息泄露/目录枚举）"

    def _binary(self) -> str:
        return ""

    def is_available(self) -> bool:
        return True

    def scan(self, target: str, scan_type: str = "full", ports: str = "", **kwargs) -> dict:
        return self._scan(target, scan_type, ports, **kwargs)

    def _scan(self, target: str, scan_type: str = "full", ports: str = "", **kwargs) -> dict:
        target = target.strip()
        if not target.startswith(("http://", "https://")):
            proto = "https" if ports in ("", "443") else "http"
            port = ports.split(",")[0] if ports else ("443" if proto == "https" else "80")
            target = f"{proto}://{target}:{port}" if port not in ("80", "443") else f"{proto}://{target}"
        else:
            parsed = urlparse(target)
            if not parsed.port and ports:
                target = f"{parsed.scheme}://{parsed.hostname}:{ports.split(',')[0]}{parsed.path}"

        parsed = urlparse(target)
        effective_port = parsed.port or (443 if parsed.scheme == "https" else 80)

        findings = []
        findings.extend(self._check_security_headers(target, effective_port))
        findings.extend(self._check_cookie_security(target, effective_port))
        findings.extend(self._check_cors(target, effective_port))
        findings.extend(self._check_info_disclosure(target, effective_port))
        findings.extend(self._check_https_downgrade(target, effective_port))
        findings.extend(self._check_tls_version(target, effective_port))
        findings.extend(self._check_http_methods(target, effective_port))
        if scan_type in ("full", "dir"):
            findings.extend(self._check_common_dirs(target, effective_port))
        if scan_type in ("full", "tech"):
            findings.extend(self._detect_technology(target, effective_port))
        return {"findings": findings, "summary": self._build_summary(findings)}

    def _request(self, url, timeout=10):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})
        try:
            resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            return resp.status, dict(resp.headers), resp.read(4096).decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), ""
        except Exception:
            return 0, {}, ""

    def _check_security_headers(self, target, port):
        findings = []
        _, headers, _ = self._request(target)
        checks = {
            "X-Content-Type-Options": ("Missing X-Content-Type-Options header", "medium",
                                       "浏览器可能对上传文件进行MIME类型嗅探，导致XSS攻击。建议设置: X-Content-Type-Options: nosniff"),
            "X-Frame-Options": ("Missing X-Frame-Options header", "medium",
                                "页面可被嵌入iframe，存在点击劫持风险。建议设置: X-Frame-Options: DENY"),
            "Strict-Transport-Security": ("Missing HSTS header", "medium",
                                           "未启用HSTS，降级攻击可能劫持会话。建议设置: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
            "Content-Security-Policy": ("Missing Content-Security-Policy header", "high",
                                        "未设置CSP策略，无法防御XSS和数据注入攻击。建议配置合适的CSP策略"),
            "X-XSS-Protection": ("Missing X-XSS-Protection header", "low",
                                  "未启用浏览器内置XSS过滤器。建议设置: X-XSS-Protection: 1; mode=block"),
            "Referrer-Policy": ("Missing Referrer-Policy header", "low",
                                "可能泄露引用页面URL中的敏感信息。建议设置: Referrer-Policy: strict-origin-when-cross-origin"),
            "Permissions-Policy": ("Missing Permissions-Policy header", "low",
                                   "未限制浏览器API权限。建议设置: Permissions-Policy: camera=(), microphone=(), geolocation=()"),
        }
        for header, (title, severity, desc) in checks.items():
            found = any(h.lower() == header.lower() for h in headers)
            if not found:
                findings.append({"host": target, "port": port, "protocol": "https",
                                 "type": "web", "severity": severity, "title": title,
                                 "description": desc, "remediation": desc,
                                 "cve_id": "", "cvss_score": 0.0, "evidence": "", "state": "open"})
        if headers.get("Server") and "nginx" in headers["Server"].lower():
            ver = re.search(r"nginx/([\d.]+)", headers["Server"], re.I)
            if ver:
                findings.append({"host": target, "port": port, "protocol": "https",
                                 "type": "web", "severity": "info", "title": f"Nginx version exposed: {headers['Server']}",
                                 "description": f"Web服务器版本信息泄露: {headers['Server']}",
                                 "remediation": "在nginx配置中添加 server_tokens off;",
                                 "cve_id": "", "cvss_score": 0.0, "evidence": headers["Server"], "state": "open"})
        powered_by = headers.get("X-Powered-By", "")
        if powered_by:
            findings.append({"host": target, "port": port, "protocol": "https",
                             "type": "web", "severity": "info", "title": f"Technology stack exposed: {powered_by}",
                             "description": f"X-Powered-By头暴露技术栈: {powered_by}",
                             "remediation": "移除X-Powered-By响应头",
                             "cve_id": "", "cvss_score": 0.0, "evidence": powered_by, "state": "open"})
        return findings

    def _check_cookie_security(self, target, port):
        findings = []
        _, headers, _ = self._request(target)
        set_cookie = headers.get("Set-Cookie", "")
        if set_cookie:
            if "Secure" not in set_cookie:
                findings.append({"host": target, "port": port, "protocol": "https",
                                 "type": "web", "severity": "medium", "title": "Cookie without Secure flag",
                                 "description": "Cookie未设置Secure标志，可能在HTTP连接中以明文传输",
                                 "remediation": "为所有敏感Cookie添加Secure标志",
                                 "cve_id": "", "cvss_score": 0.0, "evidence": set_cookie[:100], "state": "open"})
            if "HttpOnly" not in set_cookie:
                findings.append({"host": target, "port": port, "protocol": "https",
                                 "type": "web", "severity": "medium", "title": "Cookie without HttpOnly flag",
                                 "description": "Cookie未设置HttpOnly标志，可能被JavaScript访问导致XSS窃取",
                                 "remediation": "为所有敏感Cookie添加HttpOnly标志",
                                 "cve_id": "", "cvss_score": 0.0, "evidence": set_cookie[:100], "state": "open"})
            if "SameSite" not in set_cookie:
                findings.append({"host": target, "port": port, "protocol": "https",
                                 "type": "web", "severity": "low", "title": "Cookie without SameSite attribute",
                                 "description": "Cookie未设置SameSite属性，存在CSRF攻击风险",
                                 "remediation": "设置SameSite=Lax或SameSite=Strict",
                                 "cve_id": "", "cvss_score": 0.0, "evidence": set_cookie[:100], "state": "open"})
        return findings

    def _check_cors(self, target, port):
        findings = []
        _, headers, _ = self._request(target)
        acao = headers.get("Access-Control-Allow-Origin", "")
        acac = headers.get("Access-Control-Allow-Credentials", "")
        if acao == "*":
            findings.append({"host": target, "port": port, "protocol": "https",
                             "type": "web", "severity": "high", "title": "CORS wildcard origin with credentials",
                             "description": "Access-Control-Allow-Origin: * 允许任意域名的跨域请求，结合Access-Control-Allow-Credentials可能导致数据泄露",
                             "remediation": "将CORS策略限制为可信域名，不要使用通配符*",
                             "cve_id": "", "cvss_score": 0.0, "evidence": f"ACAO: {acao}, ACAC: {acac}", "state": "open"})
        elif acao and acac.lower() == "true":
            findings.append({"host": target, "port": port, "protocol": "https",
                             "type": "web", "severity": "medium", "title": "CORS allows credentials with specific origin",
                             "description": f"CORS配置允许携带凭证的跨域请求，目标域名: {acao}",
                             "remediation": "评估是否真的需要允许跨域携带凭证",
                             "cve_id": "", "cvss_score": 0.0, "evidence": f"ACAO: {acao}", "state": "open"})
        return findings

    def _check_info_disclosure(self, target, port):
        findings = []
        endpoints = [
            ("/robots.txt", "robots.txt"),
            ("/sitemap.xml", "Sitemap file"),
            ("/.env", "Environment file"),
            ("/.git/HEAD", "Git repository"),
            ("/.svn/entries", "SVN repository"),
            ("/backup.sql", "Database backup"),
            ("/wp-admin/", "WordPress admin"),
            ("/phpmyadmin/", "phpMyAdmin"),
            ("/admin/", "Admin panel"),
            ("/api/swagger.json", "Swagger API docs"),
            ("/actuator", "Spring Boot Actuator"),
            ("/debug/", "Debug endpoint"),
            ("/server-status", "Apache status"),
            ("/info.php", "PHP info page"),
        ]
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        for path, label in endpoints:
            url = f"{base}{path}"
            status, headers, body = self._request(url)
            if status == 200:
                if ".git" in path or ".svn" in path or ".env" in path or "backup" in path:
                    sev = "high"
                elif "admin" in path.lower() or "debug" in path.lower() or "actuator" in path.lower():
                    sev = "medium"
                elif "swagger" in path or "info.php" in path:
                    sev = "medium"
                else:
                    sev = "info"
                findings.append({"host": target, "port": port, "protocol": "https",
                                 "type": "web", "severity": sev, "title": f"Exposed: {label}",
                                 "description": f"发现可访问的 {label}: {url} (HTTP {status})",
                                 "remediation": f"限制 {path} 的访问权限",
                                 "cve_id": "", "cvss_score": 0.0, "evidence": f"HTTP {status}", "state": "open"})
            elif status in (301, 302) and "Location" in headers:
                findings.append({"host": target, "port": port, "protocol": "https",
                                 "type": "web", "severity": "info", "title": f"Redirect found: {label}",
                                 "description": f"{path} 存在重定向至 {headers['Location']}",
                                 "remediation": "确认重定向目标是否安全",
                                 "cve_id": "", "cvss_score": 0.0, "evidence": headers["Location"], "state": "open"})
        return findings

    def _check_common_dirs(self, target, port):
        findings = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}"
        dirs = ["/uploads/", "/upload/", "/files/", "/images/", "/static/", "/assets/",
                "/config/", "/tmp/", "/log/", "/logs/", "/data/", "/download/",
                "/console/", "/manager/", "/monitor/", "/trace/", "/health",
                "/api/v1/", "/api/v2/", "/graphql"]
        for d in dirs:
            url = f"{base}{d}"
            status, headers, body = self._request(url)
            if status == 200 and "text/html" in headers.get("Content-Type", ""):
                if len(body) > 100 and "404" not in body[:500].lower():
                    findings.append({"host": target, "port": port, "protocol": "https",
                                     "type": "web", "severity": "info", "title": f"Directory accessible: {d}",
                                     "description": f"发现可访问的目录: {url}",
                                     "remediation": "确认该目录是否需要公开访问",
                                     "cve_id": "", "cvss_score": 0.0, "evidence": f"HTTP {status}, size={len(body)}", "state": "open"})
        return findings

    def _detect_technology(self, target, port):
        findings = []
        _, headers, body = self._request(target)
        techs = []
        indicators = {
            "PHP": ["PHP/", "X-Powered-By: PHP", ".php"],
            "ASP.NET": ["ASP.NET", "X-AspNet", ".aspx"],
            "Java/Spring": ["X-Application-Context", "JSESSIONID", "Spring"],
            "Python/Django": ["csrfmiddlewaretoken", "django", "X-Frame-Options: DENY"],
            "Python/Flask": ["flask", "Werkzeug"],
            "React": ["react", "__NEXT_DATA__", "_reactRoot"],
            "Vue.js": ["vue", "__VUE_APP", "v-cloak"],
            "Angular": ["ng-version", "angular", "NgModule"],
            "jQuery": ["jquery", "jQuery"],
            "Bootstrap": ["bootstrap", "Bootstrap"],
            "Nginx": ["nginx"],
            "Apache": ["Apache", "mod_"],
            "MySQL": ["mysql"],
            "Redis": ["redis"],
            "MongoDB": ["MongoDB", "mongo"],
        }
        all_text = str(headers) + body[:5000]
        for tech, patterns in indicators.items():
            for p in patterns:
                if p.lower() in all_text.lower():
                    techs.append(tech)
                    break
        if techs:
            findings.append({"host": target, "port": port, "protocol": "https",
                             "type": "web", "severity": "info", "title": f"Detected technologies: {', '.join(techs)}",
                             "description": f"通过响应头和页面内容检测到以下技术栈: {', '.join(techs)}",
                             "remediation": "确认所有检测到的组件均为最新版本",
                             "cve_id": "", "cvss_score": 0.0, "evidence": ", ".join(techs), "state": "open"})
        return findings

    def _check_https_downgrade(self, target, port):
        findings = []
        parsed = urlparse(target)
        if parsed.scheme == "https":
            http_url = f"http://{parsed.netloc}{parsed.path}"
            status, headers, _ = self._request(http_url)
            if status in (301, 302, 303, 307, 308):
                location = headers.get("Location", "")
                if location and location.startswith("http://"):
                    findings.append({"host": target, "port": port, "protocol": "https",
                                     "type": "web", "severity": "critical",
                                     "title": "HTTPS to HTTP downgrade redirect",
                                     "description": f"HTTPS重定向到HTTP: {http_url} -> {location}，凭证明文传输风险",
                                     "remediation": "确保所有重定向使用HTTPS，启用HSTS",
                                     "cve_id": "", "cvss_score": 9.0, "evidence": f"{http_url} -> {location}", "state": "open"})
        return findings

    def _check_tls_version(self, target, port):
        findings = []
        parsed = urlparse(target)
        hostname = parsed.hostname
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    tls_ver = ssock.version() or ""
                    cert_der = ssock.getpeercert(binary_form=True)
                    try:
                        from cryptography import x509
                        c = x509.load_der_x509_certificate(cert_der)
                        key_size = c.public_key().key_size
                        expiry = c.not_valid_after.strftime("%Y-%m-%d")
                    except ImportError:
                        findings.append({"host": target, "port": port, "protocol": "tls",
                                         "type": "web", "severity": "info",
                                         "title": "TLS certificate details unavailable",
                                         "description": "cryptography library not installed, cannot parse certificate",
                                         "remediation": "pip install cryptography",
                                         "cve_id": "", "cvss_score": 0.0, "evidence": tls_ver, "state": "open"})
                        return findings
                    if key_size < 2048:
                        findings.append({"host": target, "port": port, "protocol": "tls",
                                         "type": "web", "severity": "medium",
                                         "title": f"Weak TLS key: {key_size} bits",
                                         "description": f"SSL证书使用{key_size}位密钥，建议升级到4096位",
                                         "remediation": "证书续期时使用4096位RSA密钥",
                                         "cve_id": "", "cvss_score": 0.0, "evidence": f"{key_size}bit, expires={expiry}", "state": "open"})
                    if "1.2" in tls_ver and "1.3" not in tls_ver:
                        findings.append({"host": target, "port": port, "protocol": "tls",
                                         "type": "web", "severity": "low",
                                         "title": f"TLS version: {tls_ver} (no TLS 1.3)",
                                         "description": f"仅支持{tls_ver}，建议启用TLS 1.3",
                                         "remediation": "联系CDN/WAF供应商启用TLS 1.3",
                                         "cve_id": "", "cvss_score": 0.0, "evidence": tls_ver, "state": "open"})
                    days_left = (c.not_valid_after - __import__("datetime").datetime.now(_BJT)).days
                    if days_left < 30:
                        sev = "high" if days_left < 7 else "medium"
                        findings.append({"host": target, "port": port, "protocol": "tls",
                                         "type": "web", "severity": sev,
                                         "title": f"SSL cert expiring: {expiry} ({days_left}d)",
                                         "description": f"SSL证书将在{days_left}天后过期",
                                         "remediation": "尽快续期SSL证书",
                                         "cve_id": "", "cvss_score": 0.0, "evidence": expiry, "state": "open"})
        except Exception:
            pass
        return findings

    def _check_http_methods(self, target, port):
        findings = []
        parsed = urlparse(target)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        for method in ("PUT", "DELETE", "PATCH", "TRACE"):
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                req = urllib.request.Request(base, method=method, headers={"User-Agent": "Mozilla/5.0"})
                class NoRedirect(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, req, fp, code, msg, headers, newurl):
                        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)
                opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedirect)
                resp = opener.open(req, timeout=5)
                if method == "TRACE":
                    findings.append({"host": target, "port": port, "protocol": "https",
                                     "type": "web", "severity": "high",
                                     "title": "TRACE method enabled",
                                     "description": "HTTP TRACE方法可用，可能被用于XST攻击窃取Cookie",
                                     "remediation": "在Web服务器配置中禁用TRACE方法",
                                     "cve_id": "", "cvss_score": 0.0, "evidence": f"{method} {resp.status}", "state": "open"})
                elif resp.status < 400:
                    findings.append({"host": target, "port": port, "protocol": "https",
                                     "type": "web", "severity": "medium",
                                     "title": f"{method} method allowed ({resp.status})",
                                     "description": f"HTTP {method}方法未被禁用，可能存在未授权修改风险",
                                     "remediation": "禁用不必要的HTTP方法",
                                     "cve_id": "", "cvss_score": 0.0, "evidence": f"{method} {resp.status}", "state": "open"})
            except urllib.error.HTTPError as e:
                if e.code in (405, 403):
                    continue
                if method == "TRACE" and e.code in (301, 302, 303, 307, 308):
                    findings.append({"host": target, "port": port, "protocol": "https",
                                     "type": "web", "severity": "high",
                                     "title": "TRACE method enabled",
                                     "description": "HTTP TRACE方法返回重定向而非405，可能未被正确禁用",
                                     "remediation": "确认TRACE方法已被禁用",
                                     "cve_id": "", "cvss_score": 0.0, "evidence": f"{method} {e.code}", "state": "open"})
            except Exception:
                continue
        return findings
