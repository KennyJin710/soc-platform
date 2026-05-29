import api from './index'

export const assetsApi = {
  list: (params) => api.get('/assets', { params }),
  get: (id) => api.get(`/assets/${id}`),
  create: (data) => api.post('/assets', data),
  update: (id, data) => api.put(`/assets/${id}`, data),
  delete: (id) => api.delete(`/assets/${id}`),
  batchDelete: (ids) => api.post('/assets/batch-delete', { ids }),
  batchCreate: (items) => api.post('/assets/batch', items),
  getTags: (id) => api.get(`/assets/${id}/tags`),
  addTag: (id, tag) => api.post(`/assets/${id}/tags`, { tag }),
  removeTag: (id, tag) => api.delete(`/assets/${id}/tags/${tag}`),
  getStats: () => api.get('/assets/stats'),
  import: (file) => {
    const formData = new FormData()
    formData.append('file', file)
    return api.post('/assets/import', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
  downloadTemplate: () => api.get('/assets/import/template', { responseType: 'blob' }),
}
