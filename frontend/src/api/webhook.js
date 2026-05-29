import api from './index'

export const webhookApi = {
  list: (params) => api.get('/webhooks', { params }),
  get: (id) => api.get(`/webhooks/${id}`),
  create: (data) => api.post('/webhooks', data),
  update: (id, data) => api.put(`/webhooks/${id}`, data),
  delete: (id) => api.delete(`/webhooks/${id}`),
  toggle: (id) => api.patch(`/webhooks/${id}/toggle`),
  getDeliveries: (id, params) => api.get(`/webhooks/${id}/deliveries`, { params }),
  test: (id) => api.post(`/webhooks/${id}/test`),
}

export default webhookApi
