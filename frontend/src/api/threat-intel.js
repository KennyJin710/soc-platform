import api from './index'

// --- Mock data ---
const mockIOCs = [
  { id: 1, value: '185.220.101.34', type: 'ip', source: 'AlienVault OTX', severity: 'high', status: 'active', description: '已知恶意 C2 服务器', firstSeen: '2026-05-20' },
  { id: 2, value: 'evil-phishing.com', type: 'domain', source: 'PhishTank', severity: 'critical', status: 'active', description: '钓鱼网站域名', firstSeen: '2026-05-18' },
  { id: 3, value: 'a]1b2c3d4e5f6...', type: 'hash', source: 'VirusTotal', severity: 'high', status: 'active', description: 'Emotet 木马样本', firstSeen: '2026-05-22' },
  { id: 4, value: '103.224.82.0/24', type: 'cidr', source: 'AbuseIPDB', severity: 'medium', status: 'active', description: '恶意 IP 段', firstSeen: '2026-05-15' },
  { id: 5, value: 'malware-update.net', type: 'domain', source: '手动录入', severity: 'critical', status: 'active', description: '恶意软件更新服务器', firstSeen: '2026-05-24' },
  { id: 6, value: '45.33.32.156', type: 'ip', source: 'AlienVault OTX', severity: 'medium', status: 'expired', description: '已失效的恶意 IP', firstSeen: '2026-03-10' },
  { id: 7, value: 'CVE-2024-3094', type: 'cve', source: 'NVD', severity: 'critical', status: 'active', description: 'XZ Utils 后门', firstSeen: '2026-03-29' },
  { id: 8, value: 'fake-login-bank.com', type: 'url', source: 'PhishTank', severity: 'high', status: 'active', description: '银行钓鱼页面', firstSeen: '2026-05-23' },
  { id: 9, value: '192.168.100.55', type: 'ip', source: '内网检测', severity: 'medium', status: 'whitelisted', description: '误报已加白名单', firstSeen: '2026-05-21' },
  { id: 10, value: 'b2fa9e3c7d1a...', type: 'hash', source: 'VirusTotal', severity: 'critical', status: 'active', description: '勒索软件样本', firstSeen: '2026-05-25' },
]

const mockSources = [
  { id: 1, name: 'AlienVault OTX', type: 'OTX', url: 'https://otx.alienvault.com/api/v1', status: 'active', lastSync: '2026-05-25 16:00', iocCount: 15820 },
  { id: 2, name: 'VirusTotal', type: 'API', url: 'https://www.virustotal.com/api/v3', status: 'active', lastSync: '2026-05-25 15:30', iocCount: 23450 },
  { id: 3, name: 'PhishTank', type: 'RSS', url: 'https://data.phishtank.com/data/online-valid.json', status: 'active', lastSync: '2026-05-25 14:00', iocCount: 8750 },
  { id: 4, name: 'AbuseIPDB', type: 'API', url: 'https://api.abuseipdb.com/api/v2', status: 'inactive', lastSync: '2026-05-20 10:00', iocCount: 5230 },
  { id: 5, name: '手动录入', type: 'Manual', url: '-', status: 'active', lastSync: '-', iocCount: 356 },
]

const mockFeeds = [
  { id: 1, name: 'OTX Pulse Feed', url: 'https://otx.alienvault.com/pulse', frequency: '每小时', lastSync: '2026-05-25 16:00', status: 'active', newIOCs: 15 },
  { id: 2, name: 'CVE Recent Feed', url: 'https://nvd.nist.gov/feeds/xml/cve/misc/nvd-rss-analyzed.xml', frequency: '每天', lastSync: '2026-05-25 08:00', status: 'active', newIOCs: 42 },
  { id: 3, name: 'Abuse.ch ThreatFox', url: 'https://threatfox.abuse.ch/export/json/full/', frequency: '每6小时', lastSync: '2026-05-25 12:00', status: 'active', newIOCs: 8 },
  { id: 4, name: 'CIRCL OSINT Feed', url: 'https://www.circl.lu/doc/misp/feed-osint', frequency: '每天', lastSync: '2026-05-24 22:00', status: 'paused', newIOCs: 0 },
]

// --- API ---
export const threatIntelApi = {
  // IOC
  getIOCs: (params) => api.get('/threat-intel/iocs', { params }).catch(() => mockIOCs),
  createIOC: (data) => api.post('/threat-intel/iocs', data).catch(() => ({ id: Date.now(), ...data })),
  deleteIOCs: (ids) => api.post('/threat-intel/iocs/batch-delete', { ids }).catch(() => ({ success: true })),
  updateIOC: (id, data) => api.put(`/threat-intel/iocs/${id}`, data).catch(() => data),

  // Sources
  getSources: () => api.get('/threat-intel/sources').catch(() => mockSources),
  createSource: (data) => api.post('/threat-intel/sources', data).catch(() => ({ id: Date.now(), ...data, iocCount: 0 })),
  updateSource: (id, data) => api.put(`/threat-intel/sources/${id}`, data).catch(() => data),
  deleteSource: (id) => api.delete(`/threat-intel/sources/${id}`).catch(() => ({ success: true })),
  syncSource: (id) => api.post(`/threat-intel/sources/${id}/sync`).catch(() => ({ success: true, new_iocs: Math.floor(Math.random() * 20) })),

  // Feeds
  getFeeds: () => api.get('/threat-intel/feeds').catch(() => mockFeeds),
  createFeed: (data) => api.post('/threat-intel/feeds', data).catch(() => ({ id: Date.now(), ...data })),
  deleteFeed: (id) => api.delete(`/threat-intel/feeds/${id}`).catch(() => ({ success: true })),
  syncFeed: (id) => api.post(`/threat-intel/feeds/${id}/sync`).catch(() => ({ success: true })),
}

export default threatIntelApi
