import json
import uuid
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from models.models import Remediation

_BUILTIN = [
    {
        "cve_id": "", "vuln_type": "sql_injection", "fix_type": "upgrade",
        "title": "SQL注入修复 - 参数化查询",
        "description": "使用参数化查询（Prepared Statements）替代字符串拼接，从根本上防止SQL注入攻击。",
        "steps": json.dumps(["排查所有SQL拼接位置", "将字符串拼接改为参数化查询", "对ORM使用安全查询接口", "验证修复效果"], ensure_ascii=False),
        "severity": "all",
    },
    {
        "cve_id": "", "vuln_type": "xss", "fix_type": "mitigation",
        "title": "XSS修复 - 输入输出编码与CSP策略",
        "description": "对所有用户输入进行编码转义，配置Content-Security-Policy头部限制脚本执行。",
        "steps": json.dumps(["对输出进行HTML实体编码", "配置CSP头部（script-src限制）", "启用HttpOnly和Secure Cookie", "引入DOMPurify等库过滤富文本"], ensure_ascii=False),
        "severity": "all",
    },
    {
        "cve_id": "", "vuln_type": "csrf", "fix_type": "config_change",
        "title": "CSRF修复 - Token验证与SameSite Cookie",
        "description": "为所有状态变更请求添加CSRF Token验证，设置Cookie的SameSite属性。",
        "steps": json.dumps(["为所有表单和AJAX请求添加CSRF Token", "Cookie设置SameSite=Strict/Lax", "验证Referer/Origin头部", "关键操作添加二次确认"], ensure_ascii=False),
        "severity": "all",
    },
    {
        "cve_id": "", "vuln_type": "outdated", "fix_type": "upgrade",
        "title": "过期组件升级",
        "description": "将存在已知漏洞的组件升级到最新安全版本，消除已知CVE风险。",
        "steps": json.dumps(["识别存在漏洞的组件及版本", "确认最新安全版本兼容性", "在测试环境升级验证", "生产环境滚动升级并回归测试"], ensure_ascii=False),
        "severity": "all",
    },
    {
        "cve_id": "", "vuln_type": "misconfig", "fix_type": "config_change",
        "title": "配置错误加固 - 安全基线",
        "description": "按照安全基线标准加固系统配置，关闭不必要的端口和服务。",
        "steps": json.dumps(["执行安全基线检查", "关闭不必要的服务和端口", "配置访问控制和认证策略", "开启安全审计日志"], ensure_ascii=False),
        "severity": "all",
    },
]


def init_remediations(db):
    if db.query(Remediation).first():
        return
    now = datetime.now(_BJT)
    for item in _BUILTIN:
        db.add(Remediation(
            id=str(uuid.uuid4()),
            created_by="system",
            created_at=now,
            updated_at=now,
            **item,
        ))
    db.commit()
