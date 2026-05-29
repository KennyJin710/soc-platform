import { createRouter, createWebHistory } from 'vue-router'
import { useUserStore } from '@/stores/user'
import DefaultLayout from '@/layouts/DefaultLayout.vue'

const routes = [
  {
    path: '/login',
    name: 'Login',
    component: () => import('@/views/login/index.vue'),
    meta: { requiresAuth: false, title: '登录' },
  },
  {
    path: '/',
    component: DefaultLayout,
    redirect: '/dashboard',
    meta: { requiresAuth: true },
    children: [
      { path: 'dashboard', name: 'Dashboard', component: () => import('@/views/dashboard/index.vue'), meta: { title: '安全态势', icon: 'Monitor' } },
      { path: 'assets', name: 'Assets', component: () => import('@/views/assets/index.vue'), meta: { title: '资产管理', icon: 'Coin' } },
      { path: 'assets/import', name: 'AssetImport', component: () => import('@/views/assets/import.vue'), meta: { title: '资产导入', hidden: true } },
      { path: 'assets/topology', name: 'AssetTopology', component: () => import('@/views/assets/topology.vue'), meta: { title: '资产拓扑', hidden: true } },
      { path: 'assets/:id', name: 'AssetDetail', component: () => import('@/views/assets/detail.vue'), meta: { title: '资产详情', hidden: true } },
      { path: 'scans', name: 'Scans', component: () => import('@/views/scans/index.vue'), meta: { title: '扫描任务', icon: 'Search' } },
      { path: 'scans/schedules', name: 'ScanSchedules', component: () => import('@/views/scans/schedules.vue'), meta: { title: '扫描计划', hidden: true } },
      { path: 'scans/diff', name: 'ScanDiff', component: () => import('@/views/scans/diff.vue'), meta: { title: '扫描对比', hidden: true } },
      { path: 'vulnerabilities', name: 'Vulnerabilities', component: () => import('@/views/vulnerabilities/index.vue'), meta: { title: '漏洞管理', icon: 'Warning' } },
      { path: 'credentials', name: 'Credentials', component: () => import('@/views/credentials/index.vue'), meta: { title: '凭证管理', icon: 'Key' } },
      { path: 'alerts', name: 'Alerts', component: () => import('@/views/alerts/index.vue'), meta: { title: '告警管理', icon: 'Bell' } },
      { path: 'reports', name: 'Reports', component: () => import('@/views/reports/index.vue'), meta: { title: '报告中心', icon: 'Document' } },
      { path: 'poc', name: 'PoC', component: () => import('@/views/poc/index.vue'), meta: { title: 'POC 管理', icon: 'Aim' } },
      { path: 'webhooks', name: 'Webhooks', component: () => import('@/views/webhook/index.vue'), meta: { title: 'Webhook 管理', icon: 'Link' } },
      { path: 'correlation', name: 'Correlation', component: () => import('@/views/correlation/index.vue'), meta: { title: '关联分析', icon: 'Share' } },
      { path: 'threat-intel', name: 'ThreatIntel', component: () => import('@/views/threat-intel/index.vue'), meta: { title: '威胁情报', icon: 'DataAnalysis' } },
      { path: 'workorders', name: 'Workorders', component: () => import('@/views/workorders/index.vue'), meta: { title: '工单管理', icon: 'Tickets' } },
      { path: 'remediations', name: 'Remediations', component: () => import('@/views/remediations/index.vue'), meta: { title: '修复建议', icon: 'SetUp' } },
      { path: 'system', name: 'System', component: () => import('@/views/system/index.vue'), meta: { title: '系统管理', icon: 'Setting', roles: ['admin'] } },
    ],
  },
  {
    path: '/bigscreen',
    name: 'BigScreen',
    component: () => import('@/views/bigscreen/index.vue'),
    meta: { requiresAuth: false, title: '大屏展示' },
  },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

// Whitelist — no auth required
const WHITE_LIST = ['/login', '/bigscreen']

router.beforeEach((to, from, next) => {
  const userStore = useUserStore()

  // Whitelist: always allow
  if (WHITE_LIST.includes(to.path)) {
    // If logged in and visiting /login, redirect to home
    if (to.path === '/login' && userStore.isLoggedIn) {
      next({ name: 'Dashboard' })
    } else {
      next()
    }
    return
  }

  // Not logged in → redirect to login
  if (!userStore.isLoggedIn) {
    next({ name: 'Login', query: { redirect: to.fullPath } })
    return
  }

  // RBAC check (reserved for Phase 3)
  const requiredRoles = to.meta?.roles
  if (requiredRoles && requiredRoles.length > 0) {
    const userRole = userStore.userRole
    if (!requiredRoles.includes(userRole)) {
      // For now: allow if no user role is set (dev mode), or skip strict enforcement
      // next({ name: 'Dashboard' })
    }
  }

  next()
})

export default router
