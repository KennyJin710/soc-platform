<template>
  <el-container class="layout-container">
    <!-- 侧边栏 -->
    <el-aside :width="collapsed ? '64px' : '240px'" class="sidebar">
      <div class="sidebar-logo" @click="$router.push('/dashboard')">
        <div class="logo-icon">
          <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" width="32" height="32">
            <rect x="2" y="2" width="28" height="28" rx="8" stroke="url(#logo-grad)" stroke-width="2.5" fill="none"/>
            <path d="M10 16l4 4 8-8" stroke="url(#logo-grad)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
            <defs>
              <linearGradient id="logo-grad" x1="2" y1="2" x2="30" y2="30">
                <stop stop-color="var(--color-primary)"/><stop offset="1" stop-color="var(--color-primary-hover)"/>
              </linearGradient>
            </defs>
          </svg>
        </div>
        <transition name="fade-text">
          <span v-if="!collapsed" class="logo-text">SecOps</span>
        </transition>
      </div>

      <el-menu
        :default-active="route.path"
        router
        :collapse="collapsed"
        :collapse-transition="false"
        class="sidebar-menu"
      >
        <el-menu-item index="/siem">
          <el-icon><DataAnalysis /></el-icon>
          <template #title>SIEM 中心</template>
        </el-menu-item>
        <el-menu-item index="/dashboard">
          <el-icon><Odometer /></el-icon>
          <template #title>安全态势</template>
        </el-menu-item>
        <el-sub-menu index="assets">
          <template #title><el-icon><Monitor /></el-icon><span>资产管理</span></template>
          <el-menu-item index="/assets">资产列表</el-menu-item>
          <el-menu-item index="/assets/import">批量导入</el-menu-item>
        </el-sub-menu>
        <el-menu-item index="/vulnerabilities">
          <el-icon><Warning /></el-icon>
          <template #title>漏洞管理</template>
        </el-menu-item>
        <el-sub-menu index="scans">
          <template #title><el-icon><Search /></el-icon><span>扫描管理</span></template>
          <el-menu-item index="/scan-tasks">扫描任务</el-menu-item>
          <el-menu-item index="/scan-schedules">扫描计划</el-menu-item>
          <el-menu-item index="/scan-diff">扫描对比</el-menu-item>
        </el-sub-menu>
        <el-menu-item index="/compliance">
          <el-icon><Document /></el-icon>
          <template #title>合规管理</template>
        </el-menu-item>
        <el-menu-item index="/reports">
          <el-icon><DocumentCopy /></el-icon>
          <template #title>报告中心</template>
        </el-menu-item>
        <el-sub-menu index="intel">
          <template #title><el-icon><Connection /></el-icon><span>智能分析</span></template>
          <el-menu-item index="/threat-intel">威胁情报</el-menu-item>
          <el-menu-item index="/event-aggregation">事件聚合</el-menu-item>
          <el-menu-item index="/correlation">关联分析</el-menu-item>
          <el-menu-item index="/asset-topology">资产拓扑</el-menu-item>
          <el-menu-item index="/attack-matrix">ATT&CK 矩阵</el-menu-item>
        </el-sub-menu>
        <el-menu-item index="/bigscreen">
          <el-icon><DataBoard /></el-icon>
          <template #title>态势大屏</template>
        </el-menu-item>
        <el-menu-item v-if="store.isAdmin" index="/system">
          <el-icon><Setting /></el-icon>
          <template #title>系统管理</template>
        </el-menu-item>
      </el-menu>

      <div class="sidebar-footer">
        <div class="collapse-btn" @click="collapsed = !collapsed">
          <el-icon :size="16"><Fold v-if="!collapsed" /><Expand v-else /></el-icon>
        </div>
      </div>
    </el-aside>

    <!-- 右侧主体 -->
    <el-container class="main-container">
      <!-- 顶部栏 -->
      <el-header class="header" height="56px">
        <div class="header-left">
          <el-breadcrumb separator="/" class="breadcrumb">
            <el-breadcrumb-item v-for="item in breadcrumbs" :key="item.path" :to="item.path">
              {{ item.title }}
            </el-breadcrumb-item>
          </el-breadcrumb>
        </div>
        <div class="header-right">
          <!-- 全屏 -->
          <el-tooltip content="全屏" placement="bottom">
            <div class="header-action" @click="toggleFullscreen">
              <el-icon :size="16"><FullScreen /></el-icon>
            </div>
          </el-tooltip>
          <!-- 用户 -->
          <el-dropdown @command="handleCommand" trigger="click">
            <div class="user-trigger">
              <el-avatar :size="30" class="user-avatar">
                {{ user?.username?.[0]?.toUpperCase() }}
              </el-avatar>
              <span class="user-name">{{ user?.display_name || user?.username }}</span>
              <el-icon :size="12"><ArrowDown /></el-icon>
            </div>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="password">
                  <el-icon><Lock /></el-icon> 修改密码
                </el-dropdown-item>
                <el-dropdown-item command="logout" divided>
                  <el-icon><SwitchButton /></el-icon> 退出登录
                </el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </el-header>

      <!-- 内容区 -->
      <el-main class="main-content">
        <router-view v-slot="{ Component }">
          <transition name="fade-slide" mode="out-in">
            <component :is="Component" />
          </transition>
        </router-view>
      </el-main>
    </el-container>

    <!-- 修改密码弹窗 -->
    <el-dialog v-model="showPwdDialog" title="修改密码" width="420px" :close-on-click-modal="false">
      <el-form :model="pwdForm" label-width="80px">
        <el-form-item label="原密码">
          <el-input v-model="pwdForm.old_password" type="password" show-password placeholder="请输入原密码" />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="pwdForm.new_password" type="password" show-password placeholder="请输入新密码" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showPwdDialog = false">取消</el-button>
        <el-button type="primary" :loading="pwdLoading" @click="changePassword">确认修改</el-button>
      </template>
    </el-dialog>
  </el-container>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { useUserStore } from '../stores/user'
import { authApi } from '../api'

const route = useRoute()
const router = useRouter()
const store = useUserStore()
const user = computed(() => store.user)
const collapsed = ref(false)
const showPwdDialog = ref(false)
const pwdLoading = ref(false)
const pwdForm = reactive({ old_password: '', new_password: '' })

// 面包屑
const breadcrumbMap = {
  '/dashboard': '安全态势',
  '/siem': 'SIEM 中心',
  '/assets': '资产管理',
  '/assets/import': '批量导入',
  '/vulnerabilities': '漏洞管理',
  '/scan-tasks': '扫描任务',
  '/scan-schedules': '扫描计划',
  '/scan-diff': '扫描对比',
  '/compliance': '合规管理',
  '/reports': '报告中心',
  '/threat-intel': '威胁情报',
  '/event-aggregation': '事件聚合',
  '/correlation': '关联分析',
  '/asset-topology': '资产拓扑',
  '/attack-matrix': 'ATT&CK 矩阵',
  '/bigscreen': '态势大屏',
  '/system': '系统管理',
}

const breadcrumbs = computed(() => {
  const matched = route.matched.filter(r => r.meta?.title)
  if (matched.length === 0) {
    const title = breadcrumbMap[route.path] || route.meta?.title || ''
    return title ? [{ path: route.path, title }] : []
  }
  return matched.map(r => ({
    path: r.path || route.path,
    title: r.meta?.title || breadcrumbMap[r.path] || '',
  }))
})

onMounted(() => {
  if (!store.user) store.fetchUser()
})

function handleCommand(cmd) {
  if (cmd === 'logout') {
    ElMessageBox.confirm('确认退出登录？', '提示', {
      confirmButtonText: '确认',
      cancelButtonText: '取消',
      type: 'warning',
    }).then(() => {
      store.logout()
      router.push('/login')
    }).catch(() => {})
  } else if (cmd === 'password') {
    showPwdDialog.value = true
  }
}

async function changePassword() {
  pwdLoading.value = true
  try {
    await authApi.changePassword(pwdForm)
    ElMessage.success('密码修改成功')
    showPwdDialog.value = false
    pwdForm.old_password = ''
    pwdForm.new_password = ''
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '修改失败')
  } finally {
    pwdLoading.value = false
  }
}

function toggleFullscreen() {
  if (!document.fullscreenElement) {
    document.documentElement.requestFullscreen().catch(() => {})
  } else {
    document.exitFullscreen().catch(() => {})
  }
}
</script>

<style scoped>
/* ── 整体布局 ── */
.layout-container {
  height: 100vh;
  overflow: hidden;
}

/* ── 侧边栏 ── */
.sidebar {
  background: var(--bg-surface);
  border-right: 1px solid var(--border-subtle);
  display: flex;
  flex-direction: column;
  transition: width var(--transition-normal);
  overflow: hidden;
}

.sidebar-logo {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 16px 20px;
  cursor: pointer;
  border-bottom: 1px solid var(--border-subtle);
  flex-shrink: 0;
  height: 56px;
  overflow: hidden;
}

.logo-icon {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: center;
}

.logo-text {
  font-size: 18px;
  font-weight: 700;
  background: linear-gradient(135deg, var(--color-primary), var(--color-primary-hover));
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
  letter-spacing: 1px;
  white-space: nowrap;
}

.fade-text-enter-active,
.fade-text-leave-active {
  transition: opacity 0.2s ease;
}
.fade-text-enter-from,
.fade-text-leave-to {
  opacity: 0;
}

/* ── 菜单 ── */
.sidebar-menu {
  flex: 1;
  border-right: none !important;
  padding: 8px 0;
  overflow-y: auto;
  overflow-x: hidden;
}

.sidebar-menu:not(.el-menu--collapse) {
  width: 240px;
}

/* 菜单条目 — 更精细的样式覆盖 */
.sidebar-menu .el-menu-item,
.sidebar-menu :deep(.el-sub-menu__title) {
  height: 42px;
  line-height: 42px;
  margin: 2px 8px;
  border-radius: var(--radius-sm);
  font-size: 14px;
}

.sidebar-menu .el-menu-item.is-active {
  background: var(--color-primary-dim) !important;
  color: var(--color-primary) !important;
}

.sidebar-menu .el-menu-item:hover,
.sidebar-menu :deep(.el-sub-menu__title:hover) {
  background: var(--bg-hover) !important;
}

.sidebar-menu .el-menu-item .el-icon,
.sidebar-menu :deep(.el-sub-menu__title .el-icon) {
  font-size: 18px;
  margin-right: 10px;
}

/* ── 侧边栏底部 ── */
.sidebar-footer {
  flex-shrink: 0;
  border-top: 1px solid var(--border-subtle);
  padding: 8px;
}

.collapse-btn {
  display: flex;
  align-items: center;
  justify-content: center;
  height: 36px;
  border-radius: var(--radius-sm);
  cursor: pointer;
  color: var(--text-muted);
  transition: all var(--transition-fast);
}
.collapse-btn:hover {
  color: var(--text-secondary);
  background: var(--bg-hover);
}

/* ── 右侧主体 ── */
.main-container {
  background: var(--bg-base);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

/* ── 顶部栏 ── */
.header {
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-subtle);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 24px;
  flex-shrink: 0;
}

.breadcrumb {
  font-size: 13px;
}

.breadcrumb :deep(.el-breadcrumb__inner) {
  color: var(--text-muted) !important;
  font-weight: 400;
}
.breadcrumb :deep(.el-breadcrumb__inner.is-link:hover) {
  color: var(--color-primary) !important;
}
.breadcrumb :deep(.el-breadcrumb__item:last-child .el-breadcrumb__inner) {
  color: var(--text-primary) !important;
}

.header-right {
  display: flex;
  align-items: center;
  gap: 4px;
}

.header-action {
  display: flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  border-radius: var(--radius-sm);
  cursor: pointer;
  color: var(--text-muted);
  transition: all var(--transition-fast);
}
.header-action:hover {
  color: var(--text-secondary);
  background: var(--bg-hover);
}

/* 用户触发区 */
.user-trigger {
  display: flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  padding: 4px 12px 4px 4px;
  border-radius: var(--radius-full);
  transition: background var(--transition-fast);
  margin-left: 8px;
}
.user-trigger:hover {
  background: var(--bg-hover);
}

.user-avatar {
  background: linear-gradient(135deg, var(--color-primary), var(--color-primary-hover)) !important;
  color: #fff !important;
  font-size: 13px;
  font-weight: 600;
}

.user-name {
  color: var(--text-secondary);
  font-size: 13px;
  font-weight: 500;
}

/* ── 内容区 ── */
.main-content {
  background: var(--bg-base);
  padding: 20px 24px;
  overflow-y: auto;
  flex: 1;
}
</style>
