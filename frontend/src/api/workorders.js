import api from './index'

// --- Mock data ---
const mockWorkorders = [
  { id: 1, number: 'WO-2026-0045', title: '修复 CVE-2024-1234 OpenSSH RCE 漏洞', vulnId: 'CVE-2024-1234', vulnTitle: 'OpenSSH 远程代码执行', assignee: 'zhangsan', priority: 'critical', status: 'pending', createdAt: '2026-05-25 15:00', dueDate: '2026-05-26' },
  { id: 2, number: 'WO-2026-0044', title: '加固 Redis 未授权访问漏洞', vulnId: 'CVE-2022-0543', vulnTitle: 'Redis 未授权访问', assignee: 'lisi', priority: 'high', status: 'in_progress', createdAt: '2026-05-25 13:30', dueDate: '2026-05-27' },
  { id: 3, number: 'WO-2026-0043', title: '升级 Nginx 版本修复 CVE-2023-4444', vulnId: 'CVE-2023-4444', vulnTitle: 'Nginx HTTP/2 拒绝服务', assignee: 'zhangsan', priority: 'high', status: 'resolved', createdAt: '2026-05-25 11:00', dueDate: '2026-05-26' },
  { id: 4, number: 'WO-2026-0042', title: '配置 Web 应用防火墙规则', vulnId: '-', vulnTitle: 'SQL 注入防护', assignee: 'lisi', priority: 'medium', status: 'resolved', createdAt: '2026-05-25 09:15', dueDate: '2026-05-28' },
  { id: 5, number: 'WO-2026-0041', title: '修复 Tomcat 文件包含漏洞', vulnId: 'CVE-2020-1938', vulnTitle: 'Tomcat AJP 文件包含', assignee: 'zhaoliu', priority: 'critical', status: 'closed', createdAt: '2026-05-24 16:00', dueDate: '2026-05-25' },
  { id: 6, number: 'WO-2026-0040', title: '禁用不安全的 SSH 协议版本', vulnId: 'SSH-CONFIG-001', vulnTitle: 'SSH 协议配置不当', assignee: 'zhangsan', priority: 'medium', status: 'in_progress', createdAt: '2026-05-24 14:00', dueDate: '2026-05-26' },
  { id: 7, number: 'WO-2026-0039', title: '更新 Apache Struts 到最新版本', vulnId: 'CVE-2023-46604', vulnTitle: 'Struts2 远程代码执行', assignee: 'lisi', priority: 'critical', status: 'pending', createdAt: '2026-05-24 10:00', dueDate: '2026-05-27' },
  { id: 8, number: 'WO-2026-0038', title: '配置数据库访问白名单', vulnId: 'DB-WHITELIST-001', vulnTitle: '数据库未配置访问控制', assignee: 'sunqi', priority: 'low', status: 'closed', createdAt: '2026-05-23 18:00', dueDate: '2026-05-28' },
]

const mockWorkorderDetail = {
  id: 1,
  number: 'WO-2026-0045',
  title: '修复 CVE-2024-1234 OpenSSH RCE 漏洞',
  vulnId: 'CVE-2024-1234',
  vulnTitle: 'OpenSSH 远程代码执行',
  assignee: 'zhangsan',
  priority: 'critical',
  status: 'pending',
  createdAt: '2026-05-25 15:00',
  dueDate: '2026-05-26',
  description: '修复 web-prod-01 和 api-gateway 服务器上的 OpenSSH 远程代码执行漏洞',
  affectedAssets: ['web-prod-01 (192.168.1.100)', 'api-gateway (10.0.1.100)'],
  logs: [
    { time: '2026-05-25 15:00', user: 'admin', action: '创建工单', detail: '工单创建，分配给 zhangsan' },
    { time: '2026-05-25 15:30', user: 'zhangsan', action: '查看工单', detail: '已查看工单详情' },
  ],
}

// --- API ---
export const workordersApi = {
  getWorkorders: (params) => api.get('/workorders', { params }).catch(() => mockWorkorders),
  getWorkorder: (id) => api.get(`/workorders/${id}`).catch(() => mockWorkorderDetail),
  createWorkorder: (data) => api.post('/workorders', data).catch(() => ({ id: Date.now(), number: `WO-2026-${Math.floor(Math.random() * 10000).toString().padStart(4, '0')}`, ...data, createdAt: new Date().toISOString().slice(0, 16).replace('T', ' ') })),
  updateWorkorder: (id, data) => api.put(`/workorders/${id}`, data).catch(() => data),
  updateStatus: (id, status) => api.patch(`/workorders/${id}/status`, { status }).catch(() => ({ success: true })),
  deleteWorkorder: (id) => api.delete(`/workorders/${id}`).catch(() => ({ success: true })),
}

export default workordersApi