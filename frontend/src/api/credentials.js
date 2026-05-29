import api from './index'

export const credentialApi = {
  list: (params) => api.get('/credentials', { params }),
  get: (id) => api.get(`/credentials/${id}`),
  getPlaintext: (id) => api.get(`/credentials/${id}/plaintext`),
  create: (data) => api.post('/credentials', data),
  update: (id, data) => api.put(`/credentials/${id}`, data),
  delete: (id) => api.delete(`/credentials/${id}`),
  batchDelete: (ids) => api.post('/credentials/batch-delete', { ids }),
  test: (id) => api.post(`/credentials/${id}/test`),
  getGroups: () => api.get('/credentials/groups'),
}

export default credentialApi
