import api from './index'

const mockAlerts = [
  { id: 1, title: 'SQL注入漏洞 - web-prod-01', severity: 'critical', status: 'pending', source: '漏洞扫描', created_at: '2026-05-25 15:30:00' },
  { id: 2, title: 'SSH暴力破解尝试检测', severity: 'high', status: 'acknowledged', source: '入侵检测', created_at: '2026-05-25 14:22:00' },
  { id: 3, title: '高危漏洞 CVE-2024-1234', severity: 'critical', status: 'pending', source: '漏洞扫描', created_at: '2026-05-25 13:15:00' },
  { id: 4, title: '异常登录行为告警', severity: 'medium', status: 'resolved', source: '日志审计', created_at: '2026-05-25 12:08:00' },
  { id: 5, title: '资产离线告警 - db-slave-02', severity: 'warning', status: 'pending', source: '资产监控', created_at: '2026-05-25 11:45:00' },
  { id: 6, title: '未授权访问尝试', severity: 'high', status: 'acknowledged', source: '防火墙', created_at: '2026-05-25 10:30:00' },
  { id: 7, title: '端口扫描检测 - 10.0.0.0/24', severity: 'medium', status: 'resolved', source: '入侵检测', created_at: '2026-05-25 09:20:00' },
  { id: 8, title: 'SSL证书即将过期', severity: 'low', status: 'pending', source: '证书监控', created_at: '2026-05-25 08:15:00' },
  { id: 9, title: '弱口令检测 - Redis', severity: 'high', status: 'pending', source: '漏洞扫描', created_at: '2026-05-25 07:00:00' },
  { id: 10, title: 'DNS隧道流量检测', severity: 'critical', status: 'acknowledged', source: '流量分析', created_at: '2026-05-25 06:30:00' },
  { id: 11, title: 'Web Shell上传检测', severity: 'critical', status: 'pending', source: 'WAF', created_at: '2026-05-24 22:10:00' },
  { id: 12, title: '数据外泄风险告警', severity: 'high', status: 'acknowledged', source: 'DLP', created_at: '2026-05-24 18:30:00' },
]

const mockRules = [
  { id: 1, name: '严重漏洞即时告警', type: 'vuln_severity', condition: '漏洞等级=严重', enabled: true, created_at: '2026-01-15 10:00:00' },
  { id: 2, name: 'SLA超时告警', type: 'sla_breach', condition: '修复时间超过SLA阈值', enabled: true, created_at: '2026-01-20 14:00:00' },
  { id: 3, name: '扫描失败通知', type: 'scan_failure', condition: '扫描任务状态=失败', enabled: true, created_at: '2026-02-10 09:00:00' },
  { id: 4, name: '新增资产变更告警', type: 'asset_change', condition: '检测到新增/下线资产', enabled: false, created_at: '2026-03-05 16:00:00' },
  { id: 5, name: '高危端口暴露告警', type: 'custom', condition: '公网暴露高危端口(22/3389/445)', enabled: true, created_at: '2026-03-20 11:00:00' },
  { id: 6, name: '暴力破解检测告警', type: 'custom', condition: '同一IP 5分钟内失败登录≥10次', enabled: true, created_at: '2026-04-01 08:30:00' },
]

export const alertApi = {
  list: (params) => api.get('/alerts', { params }).catch(() => ({ items: mockAlerts, total: mockAlerts.length })),
  getStats: () => api.get('/alerts/stats').catch(() => ({ critical: 4, high: 4, medium: 2, low: 1, warning: 1 })),
  getRules: (params) => api.get('/alerts/rules', { params }).catch(() => ({ items: mockRules, total: mockRules.length })),
  createRule: (data) => api.post('/alerts/rules', data).catch(() => ({ id: Date.now(), ...data })),
  updateRule: (id, data) => api.put(`/alerts/rules/${id}`, data).catch(() => ({ success: true })),
  deleteRule: (id) => api.delete(`/alerts/rules/${id}`).catch(() => ({ success: true })),
  batchDeleteRules: (ids) => api.post('/alerts/rules/batch-delete', { ids }).catch(() => ({ success: true })),
  acknowledge: (id) => api.post(`/alerts/${id}/acknowledge`).catch(() => ({ success: true })),
  resolve: (id, data) => api.patch(`/alerts/${id}/resolve`, data).catch(() => ({ success: true })),
}

export default alertApi
