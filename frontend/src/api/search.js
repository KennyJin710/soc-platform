import api from './index'

export const searchApi = {
  search: (params) => api.get('/search', { params }),
  suggest: (query) => api.get('/search/suggest', { params: { q: query } }),
}

export default searchApi
