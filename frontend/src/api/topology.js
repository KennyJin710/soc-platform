import api from './index'

export const topologyApi = {
  graph: (params) => api.get('/asset-topology/graph', { params }),
  nodes: (params) => api.get('/asset-topology/nodes', { params }),
  edges: (params) => api.get('/asset-topology/edges', { params }),
  addConnection: (data) => api.post('/asset-topology/connections', data),
  statistics: () => api.get('/asset-topology/statistics'),
}

export const criticalityApi = {
  scores: (params) => api.get('/asset-criticality/scores', { params }),
  scoreDetail: (id) => api.get(`/asset-criticality/scores/${id}`),
  recalculate: () => api.post('/asset-criticality/recalculate'),
  distribution: () => api.get('/asset-criticality/distribution'),
  updateOverride: (id, data) => api.put(`/asset-criticality/scores/${id}`, data),
}
