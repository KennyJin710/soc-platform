import api from './index'

export const pocApi = {
  list: (params) => api.get('/poc', { params }),
  get: (id) => api.get(`/poc/${id}`),
  upload: (formData) => api.post('/poc', formData, { headers: { 'Content-Type': 'multipart/form-data' } }),
  update: (id, data) => api.put(`/poc/${id}`, data),
  updateStatus: (id, data) => api.patch(`/poc/${id}/status`, data),
  delete: (id) => api.delete(`/poc/${id}`),
  batchDelete: (ids) => api.post('/poc/batch-delete', { ids }),
}

export default pocApi
