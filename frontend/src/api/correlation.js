import api from './index'

// --- Mock data ---
const mockRules = [
  { id: 1, name: '暴力破解关联检测', type: '行为关联', description: '检测同一 IP 短时间内多次暴力破解尝试，关联告警', threshold: 5, condition: '5分钟内 ≥5 次登录失败', isActive: true, lastRun: '2026-05-25 16:00', correlationCount: 23 },
  { id: 2, name: '漏洞利用链分析', type: '漏洞关联', description: '关联同一资产上的多个漏洞，识别潜在利用链', threshold: 3, condition: '同一资产 ≥3 个可利用漏洞', isActive: true, lastRun: '2026-05-25 15:30', correlationCount: 45 },
  { id: 3, name: '横向移动检测', type: '网络关联', description: '分析异常的网络连接模式，识别横向移动行为', threshold: 10, condition: '非标准端口连接 ≥10 次', isActive: true, lastRun: '2026-05-25 14:00', correlationCount: 8 },
  { id: 4, name: '恶意域名关联', type: '情报关联', description: '匹配威胁情报中的恶意域名/IP，关联相关事件', threshold: 1, condition: '命中任何威胁情报 IOC', isActive: true, lastRun: '2026-05-25 16:15', correlationCount: 67 },
  { id: 5, name: '异常提权检测', type: '行为关联', description: '检测非授权的用户权限提升操作', threshold: 1, condition: '非管理员执行提权命令', isActive: false, lastRun: '2026-05-24 10:00', correlationCount: 3 },
  { id: 6, name: '数据外泄检测', type: '网络关联', description: '监控异常大流量外传行为', threshold: 100, condition: '单连接外传 ≥100MB', isActive: true, lastRun: '2026-05-25 13:00', correlationCount: 2 },
]

const mockCorrelations = [
  { id: 1, ruleName: '暴力破解关联检测', time: '2026-05-25 16:00:12', sourceIP: '185.220.101.34', targetAssets: ['web-prod-01', 'api-gateway'], severity: 'high', detail: '同一来源 IP 在 5 分钟内触发 12 次登录失败告警' },
  { id: 2, ruleName: '恶意域名关联', time: '2026-05-25 15:45:00', sourceIP: '10.0.1.55', targetAssets: ['app-server-02'], severity: 'critical', detail: '资产 10.0.1.55 与恶意 C2 域名 evil-phishing.com 通信' },
  { id: 3, ruleName: '漏洞利用链分析', time: '2026-05-25 15:30:00', sourceIP: '-', targetAssets: ['db-master', 'db-slave-01'], severity: 'critical', detail: 'db-master 存在 RCE + 提权 + 信息泄露三重漏洞，可形成完整利用链' },
  { id: 4, ruleName: '横向移动检测', time: '2026-05-25 14:20:00', sourceIP: '192.168.2.100', targetAssets: ['mail-server', 'ci-runner-01', 'dns-primary'], severity: 'high', detail: '检测到从 mail-server 到 3 个内部资产的异常 RDP 连接' },
  { id: 5, ruleName: '数据外泄检测', time: '2026-05-25 13:10:00', sourceIP: '172.16.1.50', targetAssets: ['ci-runner-01'], severity: 'medium', detail: 'ci-runner-01 向外传输 256MB 数据至未知外部 IP' },
]

const mockStats = {
  totalRules: 6,
  activeRules: 5,
  todayAnalysisCount: 18,
  totalCorrelations: 148,
}

// --- API ---
export const correlationApi = {
  getRules: () => api.get('/correlation/rules').catch(() => mockRules),
  createRule: (data) => api.post('/correlation/rules', data).catch(() => ({ id: Date.now(), ...data, isActive: true, lastRun: '-', correlationCount: 0 })),
  updateRule: (id, data) => api.put(`/correlation/rules/${id}`, data).catch(() => data),
  deleteRule: (id) => api.delete(`/correlation/rules/${id}`).catch(() => ({ success: true })),
  toggleRule: (id, isActive) => api.patch(`/correlation/rules/${id}`, { isActive }).catch(() => ({ success: true })),

  executeAnalysis: (data) => api.post('/correlation/analyze', data).catch(() => ({ success: true, newCorrelations: Math.floor(Math.random() * 5) + 1 })),

  getCorrelations: (params) => api.get('/correlation/results', { params }).catch(() => mockCorrelations),
  getStats: () => api.get('/correlation/stats').catch(() => mockStats),
}

export default correlationApi
