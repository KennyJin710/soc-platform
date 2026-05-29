import api from './index'

export const scanApi = {
  list: (params) => api.get('/scans', { params }),
  get: (id) => api.get(`/scans/${id}`),
  create: (data) => api.post('/scans', data),
  delete: (id) => api.delete(`/scans/${id}`),
  batchDelete: (ids) => api.post('/scans/batch-delete', { ids }),
  start: (id) => api.post(`/scans/${id}/start`),
  cancel: (id) => api.post(`/scans/${id}/cancel`),
  rerun: (id) => api.post(`/scans/${id}/rerun`),
  results: (id, params) => api.get(`/scans/${id}/results`, { params }),
  logs: (id, params) => api.get(`/scans/${id}/logs`, { params }),
  batch: (data) => api.post('/scans/batch', data),
  getEngines: (params) => api.get('/scans/engines', { params }),
  getTemplates: () => api.get('/scans/templates'),
  createTemplate: (data) => api.post('/scans/templates', data),
  updateTemplate: (id, data) => api.put(`/scans/templates/${id}`, data),
  deleteTemplate: (id) => api.delete(`/scans/templates/${id}`),
  getStages: (id) => api.get(`/scans/${id}/stages`),
  getPipelineDefinitions: () => api.get('/scans/pipeline-definitions'),
  listSchedules: (params) => api.get('/scans/schedules', { params }),
  createSchedule: (data) => api.post('/scans/schedules', data),
  updateSchedule: (id, data) => api.put(`/scans/schedules/${id}`, data),
  deleteSchedule: (id) => api.delete(`/scans/schedules/${id}`),
  toggleSchedule: (id) => api.patch(`/scans/schedules/${id}/toggle`),
  getDiff: (scanA, scanB) => api.get('/scans/diff', { params: { scan_a: scanA, scan_b: scanB } }),
}

export const reportApi = {
  generate: (data) => api.post('/reports/generate', data),
  download: (id) => api.get(`/reports/${id}/download`, { responseType: 'blob' }),
}
