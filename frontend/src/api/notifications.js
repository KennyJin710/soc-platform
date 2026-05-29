import api from './index'

const mockNotifications = [
  { id: 1, type: 'alert', title: '严重告警', content: 'SQL注入漏洞 - web-prod-01', time: '2026-05-25 15:30:00', read: false },
  { id: 2, type: 'scan', title: '扫描完成', content: 'Web服务器全面扫描已完成，发现23个漏洞', time: '2026-05-25 14:20:00', read: false },
  { id: 3, type: 'report', title: '报告待审批', content: 'Web服务器漏洞扫描报告-5月 等待您的审批', time: '2026-05-25 14:30:00', read: false },
  { id: 4, type: 'alert', title: '高危告警', content: 'SSH暴力破解尝试检测', time: '2026-05-25 14:22:00', read: true },
  { id: 5, type: 'system', title: '系统通知', content: '系统将于今晚23:00进行维护升级', time: '2026-05-25 10:00:00', read: true },
  { id: 6, type: 'task', title: '工单提醒', content: '工单 #1243 即将到期，请及时处理', time: '2026-05-24 18:00:00', read: true },
  { id: 7, type: 'vuln', title: '漏洞更新', content: '新增5个CVE漏洞情报', time: '2026-05-24 16:00:00', read: true },
  { id: 8, type: 'asset', title: '资产变更', content: '检测到3台新资产接入网络', time: '2026-05-24 14:00:00', read: false },
  { id: 9, type: 'scan', title: '扫描失败', content: '内部网络扫描任务执行失败', time: '2026-05-24 12:00:00', read: true },
  { id: 10, type: 'system', title: '授权到期', content: '管理员test_user的临时权限即将过期', time: '2026-05-24 09:00:00', read: true },
]

export const notificationApi = {
  list: (params) => api.get('/notifications', { params }).catch(() => ({ items: mockNotifications, total: mockNotifications.length })),
  getUnreadCount: () => api.get('/notifications/unread-count').catch(() => ({ count: 4 })),
  markRead: (id) => api.post(`/notifications/${id}/read`).catch(() => ({ success: true })),
  markAllRead: () => api.post('/notifications/read-all').catch(() => ({ success: true })),
  delete: (id) => api.delete(`/notifications/${id}`).catch(() => ({ success: true })),
}

export default notificationApi
