import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { authApi } from '@/api/auth'

export const useUserStore = defineStore('user', () => {
  const token = ref(localStorage.getItem('access_token') || '')
  const refreshToken = ref(localStorage.getItem('refresh_token') || '')
  const userInfo = ref(JSON.parse(localStorage.getItem('user_info') || 'null'))

  const isLoggedIn = computed(() => !!token.value)
  const userRole = computed(() => userInfo.value?.role || '')
  const username = computed(() => userInfo.value?.username || '')

  async function login(creds) {
    const res = await authApi.login(creds)
    token.value = res.access_token
    refreshToken.value = res.refresh_token
    userInfo.value = res.user
    localStorage.setItem('access_token', res.access_token)
    localStorage.setItem('refresh_token', res.refresh_token)
    localStorage.setItem('user_info', JSON.stringify(res.user))
  }

  function logout() {
    token.value = ''
    refreshToken.value = ''
    userInfo.value = null
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
    localStorage.removeItem('user_info')
    authApi.logout().catch(() => {})
  }

  async function refreshTokenAction() {
    const res = await authApi.refresh({ refresh_token: refreshToken.value })
    token.value = res.access_token
    localStorage.setItem('access_token', res.access_token)
    return res.access_token
  }

  async function fetchUserInfo() {
    const res = await authApi.getMe()
    userInfo.value = res
    localStorage.setItem('user_info', JSON.stringify(res))
  }

  return {
    token, refreshToken, userInfo,
    isLoggedIn, userRole, username,
    login, logout, refreshTokenAction, fetchUserInfo,
  }
})
