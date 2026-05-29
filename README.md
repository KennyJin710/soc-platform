# CDC China SOC Platform v3.1.0

## 安全运营平台离线安装包

---

### 一、系统要求

| 项目 | 最低要求 |
|------|---------|
| 操作系统 | Ubuntu 20.04+ / CentOS 7+ / Debian 11+ |
| Python | 3.10+ |
| 内存 | ≥ 2GB |
| 磁盘 | ≥ 1GB |
| 网络 | 无需联网（离线安装） |

### 二、扫描引擎（可选，非必须）

| 引擎 | 用途 | 安装方式 |
|------|------|---------|
| nmap | 端口/服务扫描 | `apt install nmap` |
| nuclei | 漏洞扫描 | 下载二进制: https://github.com/projectdiscovery/nuclei |
| sqlmap | SQL注入检测 | `apt install sqlmap` 或下载 |

### 三、安装步骤

```bash
# 1. 上传安装包到目标服务器
scp -r soc-platform-3.1.0.tar.gz root@target:/tmp/

# 2. 解压
cd /tmp
tar xzf soc-platform-3.1.0.tar.gz
cd soc-platform-3.1.0

# 3. 执行安装
chmod +x install.sh
./install.sh
```

### 四、安装后验证

| 检查项 | 方法 |
|--------|------|
| 前端页面 | 浏览器访问 `https://<IP>:9090/` |
| 登录接口 | 返回 JWT token |
| 仪表盘 | 登录后查看仪表盘数据 |
| 大屏展示 | 访问 `https://<IP>:9090/bigscreen` |
| 端口扫描 | 新建 nmap 扫描任务 |
| Web扫描 | 新建 web 扫描任务 |
| 报告生成 | 报告中心 → 生成报告 |

### 五、默认账号

```
用户名: admin
密码:   Admin@2026
```

⚠️ **首次登录后请立即修改密码**

### 六、目录结构

```
/opt/soc-platform/
├── backend/
│   ├── main.py           # 主入口
│   ├── core/             # 核心模块（数据库、认证、审计）
│   ├── models/           # 数据模型
│   ├── routers/          # API 路由（13个模块）
│   ├── services/         # 业务服务（扫描、SLA、报告）
│   ├── engines/          # 扫描引擎适配
│   ├── data/             # SQLite 数据库
│   ├── ssl/              # SSL 证书
│   ├── reports/          # 生成的报告
│   └── templates/        # 报告模板
├── frontend/
│   └── dist/             # 前端构建产物（Vue3）
├── install.sh            # 安装脚本
└── requirements.txt      # Python 依赖
```

### 七、常用运维命令

```bash
# 服务管理
systemctl status soc-platform    # 查看状态
systemctl restart soc-platform   # 重启
systemctl stop soc-platform      # 停止

# 日志查看
tail -f /var/log/soc-platform/error.log   # 错误日志
tail -f /var/log/soc-platform/access.log  # 访问日志
journalctl -u soc-platform -f             # 系统日志

# 数据备份
cp /opt/soc-platform/backend/data/soc.db /backup/soc-$(date +%Y%m%d).db

# 数据恢复
systemctl stop soc-platform
cp /backup/soc-20260511.db /opt/soc-platform/backend/data/soc.db
systemctl start soc-platform
```

### 八、功能模块（7大面板）

1. **仪表盘** — 态势总览、漏洞趋势、风险分布、安全评分
2. **资产管理** — CRUD、批量导入、自动发现、导出
3. **扫描任务** — nmap/nuclei/web/sqlmap 多引擎扫描
4. **漏洞管理** — CVE/端口/Web/DB漏洞，SLA跟踪
5. **告警管理** — 告警列表 + 规则管理 + SLA自动告警
6. **报告中心** — 等保/OWASP/ISO27001模板报告
7. **系统管理** — 用户管理、审计日志、健康检查

### 九、API 接口

基础路径: `https://<IP>:9090/api/v1/`

| 模块 | 路径 |
|------|------|
| 认证 | /auth/login, /auth/refresh |
| 仪表盘 | /dashboard/overview, /dashboard/vuln-trend |
| 资产 | /assets, /assets/{id} |
| 扫描 | /scans, /scans/{id}, /scans/engines |
| 漏洞 | /vulnerabilities, /vulnerabilities/stats |
| 告警 | /alerts, /alert-rules |
| 报告 | /reports, /reports/generate |
| 工单 | /workorders |
| 凭据 | /credentials |
| 合规 | /compliance |
| 系统 | /system/users, /system/audit-logs |

### 十、版本历史

- **v3.1.0** (2026-05-11): SLA自动告警、安全评分优化、日志轮转、systemd服务
- **v3.0.0** (2026-04-29): 全功能上线，16个页面，6种扫描引擎

---

🛡️ CDC China Security Operations Center
