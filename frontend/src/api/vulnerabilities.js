import api from './index'

export const vulnApi = {
  list: (params) => api.get('/vulnerabilities', { params }),
  get: (id) => api.get(`/vulnerabilities/${id}`),
  create: (data) => api.post('/vulnerabilities', data),
  update: (id, data) => api.put(`/vulnerabilities/${id}`, data),
  updateStatus: (id, data) => api.patch(`/vulnerabilities/${id}/status`, data),
  delete: (id) => api.delete(`/vulnerabilities/${id}`),
  batchDelete: (ids) => api.post('/vulnerabilities/batch-delete', { ids }),
  getStats: () => api.get('/vulnerabilities/stats'),
  getTopRisks: () => api.get('/vulnerabilities/top-risks'),
  getHistory: (id) => api.get(`/vulnerabilities/${id}/history`),
  associateAsset: (id, assetId, evidence) => api.post(`/vulnerabilities/${id}/assets`, { asset_id: assetId, evidence }),
  disassociateAsset: (id, assetId) => api.delete(`/vulnerabilities/${id}/assets/${assetId}`),
}
