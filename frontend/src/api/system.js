import api from './index'

// --- Mock data ---
const mockUsers = [
  { id: 1, username: 'admin', email: 'admin@soc.com', role: 'admin', department: '安全运维部', status: true, lastLogin: '2026-05-25 16:30' },
  { id: 2, username: 'zhangsan', email: 'zhangsan@soc.com', role: 'analyst', department: '安全运维部', status: true, lastLogin: '2026-05-25 15:10' },
  { id: 3, username: 'lisi', email: 'lisi@soc.com', role: 'analyst', department: '应急响应组', status: true, lastLogin: '2026-05-25 14:05' },
  { id: 4, username: 'wangwu', email: 'wangwu@soc.com', role: 'viewer', department: '管理层', status: true, lastLogin: '2026-05-24 18:00' },
  { id: 5, username: 'zhaoliu', email: 'zhaoliu@soc.com', role: 'analyst', department: '安全运维部', status: false, lastLogin: '2026-05-20 09:00' },
  { id: 6, username: 'sunqi', email: 'sunqi@soc.com', role: 'viewer', department: '开发部', status: true, lastLogin: '2026-05-25 11:20' },
  { id: 7, username: 'zhouba', email: 'zhouba@soc.com', role: 'analyst', department: '应急响应组', status: true, lastLogin: '2026-05-25 10:00' },
]

const mockConfigs = [
  { id: 1, key: 'scan_concurrency', label: '扫描默认并发数', value: '10', type: 'number', description: '同时执行的扫描任务最大数量' },
  { id: 2, key: 'scan_timeout', label: '扫描超时时间(秒)', value: '3600', type: 'number', description: '单个扫描任务最大执行时间' },
  { id: 3, key: 'sla_critical_hours', label: 'SLA - 严重漏洞响应(h)', value: '24', type: 'number', description: '严重漏洞必须在指定时间内确认' },
  { id: 4, key: 'sla_high_hours', label: 'SLA - 高危漏洞响应(h)', value: '72', type: 'number', description: '高危漏洞必须在指定时间内确认' },
  { id: 5, key: 'notify_email', label: '通知邮箱', value: 'soc-alerts@company.com', type: 'text', description: '告警通知接收邮箱' },
  { id: 6, key: 'smtp_server', label: 'SMTP 服务器', value: 'smtp.company.com:465', type: 'text', description: '邮件发送服务器地址' },
  { id: 7, key: 'auto_discover_enabled', label: '资产自动发现', value: 'true', type: 'boolean', description: '是否启用网络资产自动发现' },
  { id: 8, key: 'retention_days', label: '日志保留天数', value: '90', type: 'number', description: '审计日志自动清理周期' },
]

const mockAuditLogs = [
  { id: 1, time: '2026-05-25 16:30:22', user: 'admin', action: 'login', resource: '系统登录', ip: '192.168.1.10' },
  { id: 2, time: '2026-05-25 16:15:10', user: 'admin', action: 'update', resource: '系统配置 / scan_concurrency', ip: '192.168.1.10' },
  { id: 3, time: '2026-05-25 15:10:05', user: 'zhangsan', action: 'login', resource: '系统登录', ip: '192.168.1.22' },
  { id: 4, time: '2026-05-25 14:30:00', user: 'zhangsan', action: 'create', resource: '扫描任务 #158', ip: '192.168.1.22' },
  { id: 5, time: '2026-05-25 14:05:33', user: 'lisi', action: 'login', resource: '系统登录', ip: '10.0.0.55' },
  { id: 6, time: '2026-05-25 13:45:12', user: 'lisi', action: 'delete', resource: '工单 WO-2026-0042', ip: '10.0.0.55' },
  { id: 7, time: '2026-05-25 12:20:00', user: 'admin', action: 'export', resource: '漏洞报告', ip: '192.168.1.10' },
  { id: 8, time: '2026-05-25 11:00:15', user: 'wangwu', action: 'view', resource: '仪表盘', ip: '172.16.0.5' },
  { id: 9, time: '2026-05-25 10:30:00', user: 'admin', action: 'update', resource: '用户 zhaoliu (禁用)', ip: '192.168.1.10' },
  { id: 10, time: '2026-05-25 09:15:00', user: 'zhangsan', action: 'create', resource: '告警规则 "异常流量检测"', ip: '192.168.1.22' },
]

const mockSystemInfo = {
  version: 'v5.0.2',
  buildTime: '2026-05-20 10:30:00',
  uptime: '4d 23h 15m',
  components: [
    { name: 'MySQL', status: 'healthy', version: '8.0.35', uptime: '4d 23h 15m' },
    { name: 'Redis', status: 'healthy', version: '7.2.4', uptime: '4d 23h 15m' },
    { name: 'Celery', status: 'healthy', version: '5.3.6', workers: 4, uptime: '4d 23h 10m' },
    { name: 'Nginx', status: 'healthy', version: '1.25.5', uptime: '4d 23h 15m' },
    { name: 'RabbitMQ', status: 'warning', version: '3.13.3', uptime: '2d 5h 30m', message: '内存使用率 85%' },
  ],
}

// --- API ---
export const systemApi = {
  // Users
  getUsers: (params) => api.get('/system/users', { params }).catch(() => mockUsers),
  createUser: (data) => api.post('/system/users', data).catch(() => ({ id: Date.now(), ...data, status: true, lastLogin: '-' })),
  updateUser: (id, data) => api.put(`/system/users/${id}`, data).catch(() => data),
  deleteUser: (id) => api.delete(`/system/users/${id}`).catch(() => ({ success: true })),
  toggleUserStatus: (id, status) => api.patch(`/system/users/${id}/status`, { status }).catch(() => ({ success: true })),

  // Configs
  getConfigs: () => api.get('/system/configs').catch(() => mockConfigs),
  updateConfig: (id, data) => api.put(`/system/configs/${id}`, data).catch(() => ({ success: true })),

  // Audit Logs
  getAuditLogs: (params) => api.get('/system/audit-logs', { params }).catch(() => mockAuditLogs),
  exportAuditLogs: (params) => api.get('/system/audit-logs/export', { params, responseType: 'blob' }).catch(() => null),

  // System Info
  getSystemInfo: () => api.get('/system/info').catch(() => mockSystemInfo),
}

export default systemApi
