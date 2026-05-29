import { defineStore } from 'pinia'
import { ref } from 'vue'
import { notificationApi } from '@/api/notifications'

export const useNotificationStore = defineStore('notification', () => {
  const unreadCount = ref(0)
  const notifications = ref([])

  async function fetchUnreadCount() {
    try {
      const res = await notificationApi.getUnreadCount()
      unreadCount.value = res.count ?? 0
    } catch { /* mock handled in api */ }
  }

  function decrement() { if (unreadCount.value > 0) unreadCount.value-- }
  function increment() { unreadCount.value++ }
  function setNotifications(list) { notifications.value = list }

  async function fetchNotifications(params) {
    try {
      const res = await notificationApi.list(params)
      setNotifications(res.items || res)
      return res
    } catch { return { items: notifications.value, total: notifications.value.length } }
  }

  async function markRead(id) {
    await notificationApi.markRead(id)
    const item = notifications.value.find(n => n.id === id)
    if (item) item.read = true
    decrement()
  }

  async function markAllRead() {
    await notificationApi.markAllRead()
    notifications.value.forEach(n => { n.read = true })
    unreadCount.value = 0
  }

  return { unreadCount, notifications, fetchUnreadCount, decrement, increment, setNotifications, fetchNotifications, markRead, markAllRead }
})
