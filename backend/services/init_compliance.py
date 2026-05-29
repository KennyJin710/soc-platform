from sqlalchemy.orm import Session
from models.compliance import ComplianceMapping

DIP_LEVEL2 = [
    {"requirement_id": "等保2.0-8.1.3.1", "requirement_name": "身份鉴别",
     "description": "应对登录的用户进行身份标识和鉴别，身份标识具有唯一性，鉴别信息具有复杂度要求并定期更换",
     "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "等保2.0-8.1.4.1", "requirement_name": "访问控制",
     "description": "应对登录的用户分配账户和权限，实现用户的访问控制",
     "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "等保2.0-8.1.5.1", "requirement_name": "安全审计",
     "description": "应对网络中的用户行为、安全事件等进行审计记录保存",
     "check_type": "automated", "related_severity": "medium"},
    {"requirement_id": "等保2.0-8.1.3.2", "requirement_name": "入侵防范",
     "description": "应在关键网络节点处检测、防止或限制从外部发起的网络攻击行为",
     "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "等保2.0-8.1.5.2", "requirement_name": "恶意代码防范",
     "description": "应采取恶意代码防范措施，支持恶意代码的统一检测和清除",
     "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "等保2.0-8.1.3.3", "requirement_name": "可信路径",
     "description": "应采用口令、密码技术、生物技术等两种或两种以上组合的鉴别技术对用户进行身份鉴别",
     "check_type": "manual", "related_severity": "high"},
    {"requirement_id": "等保2.0-8.1.5.3", "requirement_name": "数据完整性",
     "description": "应采用校验码技术或密码技术保证重要数据在传输和存储过程中的完整性",
     "check_type": "automated", "related_severity": "medium"},
    {"requirement_id": "等保2.0-8.1.5.4", "requirement_name": "数据保密性",
     "description": "应采用密码技术保证重要数据在传输和存储过程中的保密性",
     "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "等保2.0-8.1.4.2", "requirement_name": "个人信息保护",
     "description": "应仅采集和保存业务必需的用户个人信息，并禁止未授权访问和非法使用",
     "check_type": "manual", "related_severity": "high"},
    {"requirement_id": "等保2.0-8.1.5.5", "requirement_name": "备份恢复",
     "description": "应提供重要数据的本地数据备份与恢复功能，备份策略应满足业务需求",
     "check_type": "manual", "related_severity": "medium"},
]

DJCP_LEVEL3 = [
    # 安全物理环境 (5项)
    {"requirement_id": "DJCP-3.1.1", "requirement_name": "物理位置选择",
     "description": "机房和办公场地应选择在具有防震、防风、防雨能力的建筑内", "check_type": "manual", "related_severity": "low"},
    {"requirement_id": "DJCP-3.1.2", "requirement_name": "物理访问控制",
     "description": "机房出入口应安排专人值守，控制、鉴别和记录进入的人员", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.1.3", "requirement_name": "防盗窃和防破坏",
     "description": "主要设备应放置在机房内，并采取必要的防盗窃和防破坏措施", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.1.4", "requirement_name": "防雷击",
     "description": "机房建筑应设置避雷装置，并配备防雷保安器防止感应雷", "check_type": "manual", "related_severity": "low"},
    {"requirement_id": "DJCP-3.1.5", "requirement_name": "防火",
     "description": "机房应设置灭火设备和自动火灾报警系统", "check_type": "manual", "related_severity": "medium"},

    # 安全通信网络 (5项)
    {"requirement_id": "DJCP-3.2.1", "requirement_name": "网络架构",
     "description": "应划分安全域，各安全域之间应采取技术手段进行隔离", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.2.2", "requirement_name": "通信传输加密",
     "description": "应采用密码技术保证通信过程中数据的完整性，使用HTTPS/TLS等加密传输", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.2.3", "requirement_name": "可信接入",
     "description": "应对通信过程中的网络接入进行身份鉴别，确保接入设备的合法性", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.2.4", "requirement_name": "网络边界防护",
     "description": "应在网络边界部署访问控制设备，并配置访问控制策略", "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "DJCP-3.2.5", "requirement_name": "拨号/VPN安全",
     "description": "应限制远程管理的终端接入，远程管理应采用加密隧道技术", "check_type": "automated", "related_severity": "high"},

    # 安全区域边界 (8项)
    {"requirement_id": "DJCP-3.3.1", "requirement_name": "边界访问控制",
     "description": "应在网络边界根据访问控制策略对进出网络的信息流进行控制", "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "DJCP-3.3.2", "requirement_name": "入侵防范",
     "description": "应在网络边界处对恶意代码、网络攻击等进行检测和防范", "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "DJCP-3.3.3", "requirement_name": "恶意代码防范",
     "description": "应在网络边界处对恶意代码进行检测和清除，并维护恶意代码防护机制的升级和更新", "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "DJCP-3.3.4", "requirement_name": "安全审计",
     "description": "应在网络边界、重要网络节点进行安全审计，审计记录应保存至少6个月", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.3.5", "requirement_name": "可信验证",
     "description": "可基于可信根对边界设备的系统引导程序、系统程序等进行可信验证", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.3.6", "requirement_name": "边界协议过滤",
     "description": "应对进出网络的信息流进行协议类型和端口过滤", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.3.7", "requirement_name": "边界入侵检测",
     "description": "应在关键网络节点处部署入侵检测系统，对网络攻击行为进行实时检测", "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "DJCP-3.3.8", "requirement_name": "边界安全管控",
     "description": "应对非授权设备私自联到内部网络的行为进行限制和检查", "check_type": "automated", "related_severity": "high"},

    # 安全计算环境 (10项)
    {"requirement_id": "DJCP-3.4.1", "requirement_name": "身份鉴别",
     "description": "应对登录的用户进行身份标识和鉴别，身份标识具有唯一性，鉴别信息具有复杂度要求", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.4.2", "requirement_name": "访问控制",
     "description": "应授予管理用户所需的最小权限，实现管理用户的权限分离", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.4.3", "requirement_name": "安全审计",
     "description": "应启用安全审计功能，对重要用户行为和重要安全事件进行审计", "check_type": "automated", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.4.4", "requirement_name": "入侵防范",
     "description": "应遵循最小安装原则，仅安装需要的组件和应用程序，关闭不需要的服务和端口", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.4.5", "requirement_name": "恶意代码防范",
     "description": "应安装防恶意代码软件，并定期更新防恶意代码软件版本和恶意代码库", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.4.6", "requirement_name": "数据完整性",
     "description": "应采用校验码技术或密码技术保证重要数据在传输和存储过程中的完整性", "check_type": "automated", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.4.7", "requirement_name": "数据保密性",
     "description": "应采用密码技术保证重要数据在传输和存储过程中的保密性", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.4.8", "requirement_name": "个人信息保护",
     "description": "应仅采集和保存业务必需的用户个人信息，禁止未授权的访问和泄漏", "check_type": "manual", "related_severity": "high"},
    {"requirement_id": "DJCP-3.4.9", "requirement_name": "剩余信息保护",
     "description": "应保证鉴别信息所在的存储空间被释放或重新分配前得到完全清除", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.4.10", "requirement_name": "资源控制",
     "description": "应限制单个用户对系统资源的最大使用限度，当系统服务水平降低到 predetermined 阈值时报警", "check_type": "automated", "related_severity": "medium"},

    # 安全管理中心 (5项)
    {"requirement_id": "DJCP-3.5.1", "requirement_name": "系统管理",
     "description": "应对系统管理员进行身份鉴别，只允许其通过特定的命令或操作界面进行系统管理", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.5.2", "requirement_name": "审计管理",
     "description": "应对审计管理员进行身份鉴别，只允许其通过特定的命令或操作界面进行安全管理", "check_type": "automated", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.5.3", "requirement_name": "安全管理",
     "description": "应对安全管理员进行身份鉴别，只允许其通过特定的命令或操作界面进行安全管理", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.5.4", "requirement_name": "集中管控",
     "description": "应对网络中的安全事件、日志等进行集中收集和分析，实现对网络中安全事件的统一管理", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.5.5", "requirement_name": "集中审计",
     "description": "应对安全策略、恶意代码、补丁升级等安全相关事项进行集中管理", "check_type": "automated", "related_severity": "medium"},

    # 安全建设管理 (5项)
    {"requirement_id": "DJCP-3.6.1", "requirement_name": "安全方案设计",
     "description": "应根据安全保护等级选择基本安全措施，形成安全建设方案", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.6.2", "requirement_name": "产品采购和使用",
     "description": "应确保网络安全产品采购和使用符合国家有关规定", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.6.3", "requirement_name": "自行软件开发",
     "description": "应确保软件开发符合安全开发规范要求，对代码进行安全审查", "check_type": "manual", "related_severity": "high"},
    {"requirement_id": "DJCP-3.6.4", "requirement_name": "工程实施",
     "description": "应指定或授权专门的部门或人员对工程实施过程进行质量控制", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.6.5", "requirement_name": "系统交付和验收",
     "description": "应根据交付清单对所交接的设备、软件等进行清点，并对运行环境进行检查", "check_type": "manual", "related_severity": "medium"},

    # 安全运维管理 (8项)
    {"requirement_id": "DJCP-3.7.1", "requirement_name": "环境管理",
     "description": "应指定专门的部门或人员负责机房环境和资产的安全管理", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.7.2", "requirement_name": "资产管理",
     "description": "应编制并保存与信息系统相关的资产清单，对资产进行分类和标识", "check_type": "automated", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.7.3", "requirement_name": "介质管理",
     "description": "应确保介质存放在安全的环境中，对介质的使用和传输进行严格控制", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.7.4", "requirement_name": "设备维护管理",
     "description": "应对各种设备（包括备份和冗余设备）、线路进行定期维护", "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "DJCP-3.7.5", "requirement_name": "漏洞和风险管理",
     "description": "应建立漏洞和风险管理机制，主动发现和及时修补安全漏洞", "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "DJCP-3.7.6", "requirement_name": "网络和系统安全管理",
     "description": "应对网络和系统的安全配置进行定期审查和变更控制", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.7.7", "requirement_name": "恶意代码防范管理",
     "description": "应提高所有用户的防恶意代码意识，对恶意代码防范软件的更新和检测进行管理", "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "DJCP-3.7.8", "requirement_name": "应急响应管理",
     "description": "应建立应急预案，定期进行应急演练，对安全事件进行及时响应和处置", "check_type": "manual", "related_severity": "high"},
]

OWASP_TOP10 = [
    {"requirement_id": "OWASP-A01", "requirement_name": "A01:2021 – Broken Access Control",
     "description": "限制未经授权的用户访问系统资源和功能",
     "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "OWASP-A02", "requirement_name": "A02:2021 – Cryptographic Failures",
     "description": "确保敏感数据使用强加密算法保护，传输和存储均需加密",
     "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "OWASP-A03", "requirement_name": "A03:2021 – Injection",
     "description": "防止SQL注入、命令注入、LDAP注入等注入攻击",
     "check_type": "automated", "related_severity": "critical"},
    {"requirement_id": "OWASP-A04", "requirement_name": "A04:2021 – Insecure Design",
     "description": "建立安全开发生命周期，采用威胁建模等安全设计方法",
     "check_type": "manual", "related_severity": "high"},
    {"requirement_id": "OWASP-A05", "requirement_name": "A05:2021 – Security Misconfiguration",
     "description": "确保系统、框架、应用服务器的安全配置正确",
     "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "OWASP-A06", "requirement_name": "A06:2021 – Vulnerable and Outdated Components",
     "description": "持续更新和修复系统中使用的组件和依赖库",
     "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "OWASP-A07", "requirement_name": "A07:2021 – Identification and Authentication Failures",
     "description": "实施强身份认证机制，防止身份冒充和会话劫持",
     "check_type": "automated", "related_severity": "high"},
    {"requirement_id": "OWASP-A08", "requirement_name": "A08:2021 – Software and Data Integrity Failures",
     "description": "验证软件和数据的完整性，防止未授权的代码和数据修改",
     "check_type": "automated", "related_severity": "medium"},
    {"requirement_id": "OWASP-A09", "requirement_name": "A09:2021 – Security Logging and Monitoring Failures",
     "description": "建立全面的安全日志记录和实时监控机制",
     "check_type": "manual", "related_severity": "medium"},
    {"requirement_id": "OWASP-A10", "requirement_name": "A10:2021 – Server-Side Request Forgery",
     "description": "防范SSRF攻击，限制服务端请求的目标地址范围",
     "check_type": "automated", "related_severity": "high"},
]

STANDARDS = {
    "dip_level2": {"name": "等保二级", "description": "信息安全等级保护二级基本要求"},
    "dip_level3": {"name": "等保三级（DJCP 2.0）", "description": "信息安全等级保护三级基本要求（等保 2.0）", "domains": [
        "安全物理环境", "安全通信网络", "安全区域边界",
        "安全计算环境", "安全管理中心", "安全建设管理", "安全运维管理",
    ]},
    "owasp_top10": {"name": "OWASP Top 10 (2021)", "description": "开放式Web应用安全项目十大安全风险"},
    "iso27001": {"name": "ISO/IEC 27001", "description": "信息安全管理体系要求标准"},
    "pci_dss": {"name": "PCI DSS", "description": "支付卡行业数据安全标准"},
    "cdc_it_policy_v23": {"name": "CDC IT Policy", "version": "v2.3", "description": "Café De Coral IT Policy v2.3"},
}

COMPLIANCE_DATA = {
    "dip_level2": DIP_LEVEL2,
    "dip_level3": DJCP_LEVEL3,
    "owasp_top10": OWASP_TOP10,
}


def init_compliance(db: Session):
    if db.query(ComplianceMapping).first():
        return
    for standard, items in COMPLIANCE_DATA.items():
        for item in items:
            db.add(ComplianceMapping(standard=standard, **item))
    db.commit()
