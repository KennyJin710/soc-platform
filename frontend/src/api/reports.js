import api from './index'

const mockTemplates = [
  { id: 1, name: '综合安全评估报告', icon: 'DataAnalysis', desc: '全面覆盖资产、漏洞、合规的完整安全评估' },
  { id: 2, name: '漏洞扫描报告', icon: 'Bug', desc: '针对单次或多次扫描的漏洞详情与分析' },
  { id: 3, name: '合规检查报告', icon: 'DocumentChecked', desc: '等保2.0/ISO27001 合规差距分析报告' },
  { id: 4, name: '应急响应报告', icon: 'Warning', desc: '安全事件处置记录与根因分析' },
]

const mockReports = [
  { id: 1, name: '2026年Q1综合安全评估报告', template: '综合安全评估报告', status: 'published', creator: '张三', created_at: '2026-03-31 18:00:00' },
  { id: 2, name: 'Web服务器漏洞扫描报告-5月', template: '漏洞扫描报告', status: 'pending_review', creator: '李四', created_at: '2026-05-24 14:30:00' },
  { id: 3, name: '内部网络漏洞扫描报告', template: '漏洞扫描报告', status: 'draft', creator: '王五', created_at: '2026-05-23 10:15:00' },
  { id: 4, name: '等保2.0合规差距分析', template: '合规检查报告', status: 'approved', creator: '张三', created_at: '2026-05-20 16:45:00' },
  { id: 5, name: 'SQL注入事件应急报告', template: '应急响应报告', status: 'published', creator: '李四', created_at: '2026-05-18 09:20:00' },
  { id: 6, name: '2026年Q2合规检查报告', template: '合规检查报告', status: 'draft', creator: '王五', created_at: '2026-05-15 11:00:00' },
  { id: 7, name: 'DMZ区域安全评估报告', template: '综合安全评估报告', status: 'archived', creator: '张三', created_at: '2026-04-28 15:30:00' },
  { id: 8, name: 'API接口安全扫描报告', template: '漏洞扫描报告', status: 'pending_review', creator: '李四', created_at: '2026-05-25 08:45:00' },
  { id: 9, name: '勒索病毒应急响应报告', template: '应急响应报告', status: 'approved', creator: '王五', created_at: '2026-05-10 20:00:00' },
]

export const reportApi = {
  getTemplates: () => api.get('/reports/templates').catch(() => mockTemplates),
  generate: (data) => api.post('/reports/generate', data).catch(() => ({ id: Date.now(), ...data, status: 'draft' })),
  list: (params) => api.get('/reports', { params }).catch(() => ({ items: mockReports, total: mockReports.length })),
  get: (id) => api.get(`/reports/${id}`).catch(() => mockReports.find(r => r.id === id)),
  updateStatus: (id, data) => api.patch(`/reports/${id}/status`, data).catch(() => ({ success: true })),
  download: (id) => api.get(`/reports/${id}/download`, { responseType: 'blob' }).catch(() => null),
  delete: (id) => api.delete(`/reports/${id}`).catch(() => ({ success: true })),
  batchDelete: (ids) => api.post('/reports/batch-delete', { ids }).catch(() => ({ success: true })),
  getStats: () => api.get('/reports/stats').catch(() => ({ total: 9, draft: 2, pending_review: 2, approved: 2, published: 2, archived: 1 })),
}

export default reportApi
