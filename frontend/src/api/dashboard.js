import api from './index'

const mockOverview = {
  online_assets: 1247,
  vuln_total: 3856,
  vuln_critical: 124,
  active_alerts: 47,
  running_scans: 8,
  changes: { online_assets: 12, vuln_total: 23, vuln_critical: -5, active_alerts: 8, running_scans: 2 },
}

const mockVulnTrend = Array.from({ length: 30 }, (_, i) => {
  const d = new Date(); d.setDate(d.getDate() - 29 + i)
  return { date: d.toISOString().slice(0, 10), critical: 3 + Math.floor(Math.random() * 5), high: 8 + Math.floor(Math.random() * 10), medium: 15 + Math.floor(Math.random() * 15), low: 20 + Math.floor(Math.random() * 20) }
})

const mockRiskDistribution = [124, 487, 1456, 1203, 586]

const mockTopAssets = [
  { rank: 1, ip: '192.168.1.100', hostname: 'web-prod-01', vuln_count: 47, risk_score: 92 },
  { rank: 2, ip: '10.0.0.55', hostname: 'db-master', vuln_count: 38, risk_score: 88 },
  { rank: 3, ip: '172.16.0.10', hostname: 'app-server-03', vuln_count: 35, risk_score: 85 },
  { rank: 4, ip: '192.168.2.200', hostname: 'mail-server', vuln_count: 29, risk_score: 78 },
  { rank: 5, ip: '10.0.1.100', hostname: 'api-gateway', vuln_count: 26, risk_score: 74 },
  { rank: 6, ip: '172.16.1.50', hostname: 'ci-runner-01', vuln_count: 22, risk_score: 69 },
  { rank: 7, ip: '192.168.3.10', hostname: 'dns-primary', vuln_count: 18, risk_score: 63 },
  { rank: 8, ip: '10.0.2.30', hostname: 'log-server', vuln_count: 15, risk_score: 58 },
  { rank: 9, ip: '172.16.2.100', hostname: 'monitor-01', vuln_count: 12, risk_score: 51 },
  { rank: 10, ip: '192.168.5.1', hostname: 'bastion-host', vuln_count: 9, risk_score: 45 },
]

const mockRecentAlerts = [
  { id: 1, title: 'SQL注入漏洞 - web-prod-01', severity: 'critical', time: '2026-05-25 15:30:00' },
  { id: 2, title: 'SSH暴力破解尝试检测', severity: 'high', time: '2026-05-25 14:22:00' },
  { id: 3, title: '高危漏洞 CVE-2024-1234', severity: 'critical', time: '2026-05-25 13:15:00' },
  { id: 4, title: '异常登录行为告警', severity: 'medium', time: '2026-05-25 12:08:00' },
  { id: 5, title: '资产离线告警 - db-slave-02', severity: 'warning', time: '2026-05-25 11:45:00' },
  { id: 6, title: '未授权访问尝试', severity: 'high', time: '2026-05-25 10:30:00' },
  { id: 7, title: '端口扫描检测 - 10.0.0.0/24', severity: 'medium', time: '2026-05-25 09:20:00' },
  { id: 8, title: 'SSL证书即将过期', severity: 'low', time: '2026-05-25 08:15:00' },
  { id: 9, title: '弱口令检测 - Redis', severity: 'high', time: '2026-05-25 07:00:00' },
  { id: 10, title: 'DNS隧道流量检测', severity: 'critical', time: '2026-05-25 06:30:00' },
]

export const dashboardApi = {
  getOverview: () => api.get('/dashboard/overview').catch(() => mockOverview),
  getVulnTrend: (params) => api.get('/dashboard/vuln-trend', { params }).catch(() => mockVulnTrend),
  getRiskDistribution: () => api.get('/dashboard/risk-distribution').catch(() => mockRiskDistribution),
  getTopAssets: (params) => api.get('/dashboard/top-assets', { params }).catch(() => mockTopAssets),
  getRecentAlerts: (params) => api.get('/dashboard/recent-alerts', { params }).catch(() => mockRecentAlerts),
  getScanStats: () => api.get('/dashboard/scan-stats').catch(() => ({ total: 156, running: 8, completed: 132, failed: 16 })),
  getSlaStatus: () => api.get('/dashboard/sla-status').catch(() => ({ compliance: 87.5, breached: 23 })),
}

export default dashboardApi
