"""邮件安全检查引擎：SPF / DMARC / DKIM / MX / PTR 记录检查。"""

import dns.resolver
from services.engine_base import BaseEngine


class MailSecurityEngine(BaseEngine):
    name = "mail"
    engine_type = "mail"
    description = "邮件安全检查（SPF/DMARC/DKIM/MX/PTR 记录）"

    def _binary(self) -> str:
        return ""

    def is_available(self) -> bool:
        try:
            dns.resolver.resolve("google.com", "A")
            return True
        except Exception:
            return False

    def scan(self, target: str, scan_type: str = "full", ports: str = "", **kwargs) -> dict:
        return self._scan(target, scan_type, ports, **kwargs)

    def _scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        target = target.strip()
        # 提取域名（去掉协议、路径等）
        domain = self._extract_domain(target)
        findings = []
        findings.extend(self._check_spf(domain))
        findings.extend(self._check_dmarc(domain))
        findings.extend(self._check_mx(domain))
        findings.extend(self._check_ptr(domain))
        findings.extend(self._check_dkim(domain))
        return {"findings": findings, "summary": self._build_summary(findings)}

    @staticmethod
    def _extract_domain(target: str) -> str:
        """从 URL/IP/域名中提取纯域名。"""
        t = target.strip()
        if t.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            t = urlparse(t).hostname or t
        # 去除端口和路径
        t = t.split("/")[0].split(":")[0]
        # 如果是 IP 地址则不做邮件检查
        import re
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", t):
            return t
        return t

    def _check_spf(self, domain: str) -> list:
        findings = []
        try:
            answers = dns.resolver.resolve(domain, "TXT")
            spf_records = [r for r in answers if r.strings and b"v=spf1" in b"".join(r.strings)]
            if spf_records:
                spf_value = b"".join(spf_records[0].strings).decode("utf-8", errors="ignore")
                has_all = "all" in spf_value.lower()
                has_softfail = "?all" in spf_value.lower()
                has_neutral = "~all" in spf_value.lower()
                has_fail = "-all" in spf_value.lower()
                if has_fail:
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "info", "title": "SPF record present (hardfail)",
                        "description": f"域名 {domain} 已配置 SPF 记录，且使用 -all 硬失败策略",
                        "remediation": "SPF 配置良好，建议配合 DMARC 使用",
                        "cve_id": "", "cvss_score": 0.0, "evidence": spf_value[:200], "state": "open",
                    })
                elif has_softfail:
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "low", "title": "SPF record present (softfail)",
                        "description": f"域名 {domain} 已配置 SPF 记录，但使用 ?all 软失败策略，邮件可被接收但标记为可疑",
                        "remediation": "建议将 ?all 改为 ~all 或 -all 以增强防护",
                        "cve_id": "", "cvss_score": 0.0, "evidence": spf_value[:200], "state": "open",
                    })
                elif has_neutral:
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "medium", "title": "SPF record present (neutral ~all)",
                        "description": f"域名 {domain} 已配置 SPF 记录，但使用 ~all 中性策略，接收方可能接受伪造邮件",
                        "remediation": "建议将 ~all 改为 -all 以拒绝未授权发件人",
                        "cve_id": "", "cvss_score": 0.0, "evidence": spf_value[:200], "state": "open",
                    })
                else:
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "medium", "title": "SPF record without all mechanism",
                        "description": f"域名 {domain} 已配置 SPF 记录但缺少 all 机制，无法有效防御邮件伪造",
                        "remediation": "在 SPF 记录末尾添加 -all",
                        "cve_id": "", "cvss_score": 0.0, "evidence": spf_value[:200], "state": "open",
                    })
            else:
                findings.append({
                    "host": domain, "port": 0, "protocol": "dns",
                    "type": "mail", "severity": "high", "title": "SPF record missing",
                    "description": f"域名 {domain} 未配置 SPF 记录，任何人都可以伪造该域名的发件人地址发送邮件",
                    "remediation": f"添加 SPF TXT 记录，例如: v=spf1 include:spf.your-provider.com ~all",
                    "cve_id": "", "cvss_score": 0.0, "evidence": "No SPF record found", "state": "open",
                })
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "high", "title": "SPF record missing",
                "description": f"域名 {domain} 无 SPF TXT 记录，无法验证发件人合法性",
                "remediation": f"添加 SPF TXT 记录: v=spf1 include:spf.your-provider.com ~all",
                "cve_id": "", "cvss_score": 0.0, "evidence": "NXDOMAIN / No TXT records", "state": "open",
            })
        except Exception as e:
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "info", "title": "SPF check failed",
                "description": f"SPF 记录查询失败: {str(e)[:100]}",
                "remediation": "请检查 DNS 配置和网络连接",
                "cve_id": "", "cvss_score": 0.0, "evidence": str(e)[:100], "state": "open",
            })
        return findings

    def _check_dmarc(self, domain: str) -> list:
        findings = []
        dmarc_domain = f"_dmarc.{domain}"
        try:
            answers = dns.resolver.resolve(dmarc_domain, "TXT")
            dmarc_records = [r for r in answers if r.strings and b"v=DMARC1" in b"".join(r.strings)]
            if dmarc_records:
                dmarc_value = b"".join(dmarc_records[0].strings).decode("utf-8", errors="ignore")
                p_match = [s for s in dmarc_value.split(";") if s.strip().startswith("p=")]
                policy = p_match[0].strip() if p_match else ""
                if "p=reject" in dmarc_value.lower():
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "info", "title": "DMARC policy: reject",
                        "description": f"域名 {domain} 已配置 DMARC 且策略为 reject（拒绝未通过验证的邮件）",
                        "remediation": "DMARC 配置良好，建议定期查看 rua 报告",
                        "cve_id": "", "cvss_score": 0.0, "evidence": dmarc_value[:200], "state": "open",
                    })
                elif "p=quarantine" in dmarc_value.lower():
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "low", "title": "DMARC policy: quarantine",
                        "description": f"域名 {domain} 已配置 DMARC 且策略为 quarantine（隔离未通过验证的邮件）",
                        "remediation": "建议在测试稳定后将策略升级为 p=reject",
                        "cve_id": "", "cvss_score": 0.0, "evidence": dmarc_value[:200], "state": "open",
                    })
                elif "p=none" in dmarc_value.lower():
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "medium", "title": "DMARC policy: none (monitoring only)",
                        "description": f"域名 {domain} 已配置 DMARC 但策略为 none（仅监控不拦截）",
                        "remediation": "在确认 rua 报告正常后，将策略升级为 p=quarantine 或 p=reject",
                        "cve_id": "", "cvss_score": 0.0, "evidence": dmarc_value[:200], "state": "open",
                    })
                else:
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "medium", "title": "DMARC record without policy",
                        "description": f"域名 {domain} 已配置 DMARC 记录但未指定 p= 策略",
                        "remediation": "添加 p=reject 或 p=quarantine 策略",
                        "cve_id": "", "cvss_score": 0.0, "evidence": dmarc_value[:200], "state": "open",
                    })
            else:
                findings.append({
                    "host": domain, "port": 0, "protocol": "dns",
                    "type": "mail", "severity": "high", "title": "DMARC record missing",
                    "description": f"域名 {domain} 未配置 DMARC 记录，无法防范域名伪造和钓鱼攻击",
                    "remediation": f"添加 DMARC TXT 记录: v=DMARC1; p=reject; rua=mailto:dmarc@{domain}",
                    "cve_id": "", "cvss_score": 0.0, "evidence": "No DMARC record found", "state": "open",
                })
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "high", "title": "DMARC record missing",
                "description": f"域名 {domain} 无 DMARC TXT 记录，无法防范邮件伪造",
                "remediation": f"添加 DMARC TXT 记录: v=DMARC1; p=reject; rua=mailto:dmarc@{domain}",
                "cve_id": "", "cvss_score": 0.0, "evidence": "NXDOMAIN / No TXT records", "state": "open",
            })
        except Exception as e:
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "info", "title": "DMARC check failed",
                "description": f"DMARC 记录查询失败: {str(e)[:100]}",
                "remediation": "请检查 DNS 配置和网络连接",
                "cve_id": "", "cvss_score": 0.0, "evidence": str(e)[:100], "state": "open",
            })
        return findings

    def _check_mx(self, domain: str) -> list:
        findings = []
        try:
            answers = dns.resolver.resolve(domain, "MX")
            mx_records = [(r.preference, str(r.exchange).rstrip(".")) for r in answers]
            mx_str = "; ".join(f"{pref} {ex}" for pref, ex in mx_records)
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "info", "title": "MX records found",
                "description": f"域名 {domain} 配置了 {len(mx_records)} 条 MX 记录: {mx_str}",
                "remediation": "MX 记录配置正常",
                "cve_id": "", "cvss_score": 0.0, "evidence": mx_str, "state": "open",
            })
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "low", "title": "No MX records",
                "description": f"域名 {domain} 未配置 MX 记录，无法接收邮件（可能使用第三方邮件服务）",
                "remediation": "如果不需要接收邮件则可忽略；如果需要请配置 MX 记录",
                "cve_id": "", "cvss_score": 0.0, "evidence": "No MX records found", "state": "open",
            })
        except Exception as e:
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "info", "title": "MX check failed",
                "description": f"MX 记录查询失败: {str(e)[:100]}",
                "remediation": "请检查 DNS 配置",
                "cve_id": "", "cvss_score": 0.0, "evidence": str(e)[:100], "state": "open",
            })
        return findings

    def _check_ptr(self, domain: str) -> list:
        """检查域名的 A 记录是否有对应的 PTR 反向解析。"""
        findings = []
        try:
            answers = dns.resolver.resolve(domain, "A")
            ip_list = [str(r) for r in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "info", "title": "No A record for PTR check",
                "description": f"域名 {domain} 无 A 记录，跳过 PTR 反向解析检查",
                "remediation": "请检查域名 DNS 配置",
                "cve_id": "", "cvss_score": 0.0, "evidence": "No A record", "state": "open",
            })
            return findings
        except Exception as e:
            return []

        for ip in ip_list[:3]:
            try:
                ptr_answers = dns.resolver.resolve(
                    ".".join(reversed(ip.split("."))) + ".in-addr.arpa", "PTR"
                )
                ptr_name = str(ptr_answers[0]).rstrip(".")
                findings.append({
                    "host": domain, "port": 0, "protocol": "dns",
                    "type": "mail", "severity": "info", "title": f"PTR record exists for {ip}",
                    "description": f"IP {ip} 的 PTR 记录为 {ptr_name}",
                    "remediation": "PTR 反向解析配置正常",
                    "cve_id": "", "cvss_score": 0.0, "evidence": ptr_name, "state": "open",
                })
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                findings.append({
                    "host": domain, "port": 0, "protocol": "dns",
                    "type": "mail", "severity": "low", "title": f"PTR record missing for {ip}",
                    "description": f"IP {ip} 无 PTR 反向解析记录，可能影响邮件发送信誉",
                    "remediation": "联系 IP 提供商或网管添加 PTR 反向解析记录",
                    "cve_id": "", "cvss_score": 0.0, "evidence": f"No PTR for {ip}", "state": "open",
                })
            except Exception:
                continue
        return findings

    def _check_dkim(self, domain: str) -> list:
        """检查常见 DKIM selector 的 TXT 记录。"""
        findings = []
        selectors = ["default", "selector1", "selector2", "google", "k1", "mail"]
        found = False
        for sel in selectors:
            dkim_domain = f"{sel}._domainkey.{domain}"
            try:
                answers = dns.resolver.resolve(dkim_domain, "TXT")
                if answers:
                    dkim_value = b"".join(answers[0].strings).decode("utf-8", errors="ignore")[:100]
                    findings.append({
                        "host": domain, "port": 0, "protocol": "dns",
                        "type": "mail", "severity": "info", "title": f"DKIM record found (selector: {sel})",
                        "description": f"域名 {domain} 已配置 DKIM 签名记录（selector: {sel}）",
                        "remediation": "DKIM 签名配置正常",
                        "cve_id": "", "cvss_score": 0.0, "evidence": f"selector={sel}, v={dkim_value[:80]}", "state": "open",
                    })
                    found = True
                    break
            except Exception:
                continue
        if not found:
            findings.append({
                "host": domain, "port": 0, "protocol": "dns",
                "type": "mail", "severity": "medium", "title": "DKIM record not found",
                "description": f"域名 {domain} 未找到 DKIM 签名记录（检查了常见 selector: {', '.join(selectors)}）",
                "remediation": "配置 DKIM 签名以提升邮件交付可靠性和防止篡改",
                "cve_id": "", "cvss_score": 0.0, "evidence": f"Checked selectors: {', '.join(selectors)}", "state": "open",
            })
        return findings
