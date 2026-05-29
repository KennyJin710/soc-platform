import api from './index'

export const complianceApi = {
  standards: () => api.get('/compliance/standards'),
  list: (params) => api.get('/compliance/standards', { params }),
  get: (standard) => api.get(`/compliance/${standard}/assessment`),
  evaluate: (params) => api.post('/compliance/evaluate', params),
  evaluateAll: (params) => api.post('/compliance/evaluate', params),
  results: (params) => api.get('/compliance/dashboard', { params }),
  dashboard: () => api.get('/compliance/dashboard'),
  metrics: () => api.get('/compliance/metrics'),
  assessment: (standard) => api.get(`/compliance/${standard}/assessment`),
  requirements: (standard) => api.get(`/compliance/${standard}/requirements`),
}
