import axios from 'axios'
import { ElMessage } from 'element-plus'
import { useUserStore } from '@/stores/user'
import router from '@/router'

let isRefreshing = false
let requestQueue = []

const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || '/api/v2',
  timeout: 30000,
})

// Request interceptor — extend timeout for blob/download requests
api.interceptors.request.use(
  (config) => {
    if (config.responseType === 'blob' || config.url?.includes('/download') || config.url?.includes('/reports/')) {
      config.timeout = 120000
    }
    return config
  },
  (error) => Promise.reject(error)
)

// Request interceptor — attach Bearer token
api.interceptors.request.use(
  (config) => {
    const userStore = useUserStore()
    if (userStore.token) {
      config.headers.Authorization = `Bearer ${userStore.token}`
    }
    return config
  },
  (error) => Promise.reject(error)
)

// Response interceptor — auto refresh on 401
api.interceptors.response.use(
  (response) => {
    // For blob downloads, return raw response (not .data) to preserve the Blob
    if (response.config?.responseType === 'blob') return response
    return response.data
  },
  async (error) => {
    const originalRequest = error.config
    const status = error.response?.status

    if (status === 401 && !originalRequest._retry) {
      originalRequest._retry = true

      if (isRefreshing) {
        return new Promise((resolve, reject) => {
          requestQueue.push({ resolve, reject })
        }).then((token) => {
          originalRequest.headers.Authorization = `Bearer ${token}`
          return api(originalRequest)
        })
      }

      isRefreshing = true
      const userStore = useUserStore()

      try {
        const newToken = await userStore.refreshTokenAction()
        requestQueue.forEach(({ resolve }) => resolve(newToken))
        requestQueue = []
        originalRequest.headers.Authorization = `Bearer ${newToken}`
        return api(originalRequest)
      } catch (refreshError) {
        requestQueue.forEach(({ reject }) => reject(refreshError))
        requestQueue = []
        userStore.logout()
        router.push('/login')
        return Promise.reject(refreshError)
      } finally {
        isRefreshing = false
      }
    }

    const msg = error.response?.data?.detail || error.response?.data?.message || error.message || '请求失败'
    ElMessage.error(msg)
    return Promise.reject(error)
  }
)

export default api
