import api from './index'

export const remediationApi = {
  list: (params) => api.get('/remediations', { params }),
  get: (id) => api.get(`/remediations/${id}`),
  create: (data) => api.post('/remediations', data),
  update: (id, data) => api.put(`/remediations/${id}`, data),
  verify: (id) => api.post(`/remediations/${id}/verify`),
  stats: () => api.get('/remediations/stats'),
  batchDelete: (ids) => api.post('/remediations/batch-delete', { ids }),
}
