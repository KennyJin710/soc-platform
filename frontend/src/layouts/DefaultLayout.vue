<template>
  <el-container class="layout-container">
    <!-- Sidebar -->
    <el-aside :width="sidebarCollapsed ? '64px' : '240px'" class="layout-aside">
      <div class="logo-area">
        <div class="logo-icon-box">
          <el-icon :size="22" color="#fff"><Monitor /></el-icon>
        </div>
        <transition name="fade">
          <span v-if="!sidebarCollapsed" class="logo-text">SOC Platform</span>
        </transition>
      </div>
      <el-scrollbar>
        <el-menu
          :default-active="currentRoute"
          :collapse="sidebarCollapsed"
          background-color="transparent"
          text-color="#94a3b8"
          active-text-color="#fff"
          router
          class="sidebar-menu"
        >
          <el-menu-item index="/dashboard">
            <el-icon><Monitor /></el-icon>
            <template #title>📊 安全态势</template>
          </el-menu-item>

          <el-sub-menu index="assets-menu">
            <template #title>
              <el-icon><Coin /></el-icon>
              <span>🖥️ 资产管理</span>
            </template>
            <el-menu-item index="/assets">资产列表</el-menu-item>
            <el-menu-item index="/assets/import">资产导入</el-menu-item>
            <el-menu-item index="/assets/topology">资产拓扑</el-menu-item>
          </el-sub-menu>

          <el-sub-menu index="scans-menu">
            <template #title>
              <el-icon><Search /></el-icon>
              <span>🔍 扫描任务</span>
            </template>
            <el-menu-item index="/scans">扫描任务</el-menu-item>
            <el-menu-item index="/scans/schedules">扫描计划</el-menu-item>
            <el-menu-item index="/scans/diff">扫描对比</el-menu-item>
          </el-sub-menu>

          <el-menu-item index="/vulnerabilities">
            <el-icon><Warning /></el-icon>
            <template #title>🐛 漏洞管理</template>
          </el-menu-item>
          <!-- HIDDEN: temporarily disabled, remove v-if="false" to restore -->
          <el-menu-item v-if="false" index="/credentials">
            <el-icon><Key /></el-icon>
            <template #title>🔑 凭证管理</template>
          </el-menu-item>
          <el-menu-item index="/alerts">
            <el-icon><Bell /></el-icon>
            <template #title>🚨 告警管理</template>
          </el-menu-item>
          <el-menu-item index="/reports">
            <el-icon><Document /></el-icon>
            <template #title>📄 报告中心</template>
          </el-menu-item>
          <!-- HIDDEN: temporarily disabled, remove v-if="false" to restore -->
          <el-menu-item v-if="false" index="/poc">
            <el-icon><Aim /></el-icon>
            <template #title>🕸️ POC 管理</template>
          </el-menu-item>
          <!-- HIDDEN: temporarily disabled, remove v-if="false" to restore -->
          <el-menu-item v-if="false" index="/webhooks">
            <el-icon><Link /></el-icon>
            <template #title>🔔 Webhook</template>
          </el-menu-item>
          <el-menu-item index="/correlation">
            <el-icon><Share /></el-icon>
            <template #title>🔗 关联分析</template>
          </el-menu-item>
          <el-menu-item index="/threat-intel">
            <el-icon><DataAnalysis /></el-icon>
            <template #title>🕸️ 威胁情报</template>
          </el-menu-item>
          <!-- HIDDEN: temporarily disabled, remove v-if="false" to restore -->
          <el-menu-item v-if="false" index="/workorders">
            <el-icon><Tickets /></el-icon>
            <template #title>📋 工单管理</template>
          </el-menu-item>
          <el-menu-item index="/remediations">
            <el-icon><SetUp /></el-icon>
            <template #title>🛠️ 修复建议</template>
          </el-menu-item>
          <el-menu-item index="/system">
            <el-icon><Setting /></el-icon>
            <template #title>⚙️ 系统管理</template>
          </el-menu-item>
        </el-menu>
      </el-scrollbar>
    </el-aside>

    <!-- Main area -->
    <el-container class="main-container">
      <!-- Top bar -->
      <el-header class="layout-header">
        <div class="header-left">
          <el-icon class="collapse-btn" @click="appStore.toggleSidebar">
            <Expand v-if="sidebarCollapsed" />
            <Fold v-else />
          </el-icon>
          <el-breadcrumb separator="/">
            <el-breadcrumb-item :to="{ path: '/dashboard' }">首页</el-breadcrumb-item>
            <el-breadcrumb-item v-if="currentTitle">{{ currentTitle }}</el-breadcrumb-item>
          </el-breadcrumb>
        </div>
        <div class="header-right">
          <div class="global-search-trigger" @click="globalSearchRef?.open()">
            <el-icon><Search /></el-icon>
            <span class="search-placeholder-text">搜索资产、漏洞...</span>
            <kbd class="search-kbd">Ctrl+K</kbd>
          </div>
          <el-badge :value="unreadBadge" :max="99" :hidden="!unreadBadge">
            <el-icon class="header-icon" @click="$router.push('/alerts')"><Bell /></el-icon>
          </el-badge>
          <el-dropdown trigger="click" @command="handleCommand">
            <span class="user-info">
              <el-avatar :size="28" class="user-avatar">{{ avatarText }}</el-avatar>
              <span class="user-name">{{ displayUsername }}</span>
              <el-icon><ArrowDown /></el-icon>
            </span>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="profile">
                  <el-icon><User /></el-icon>个人信息
                </el-dropdown-item>
                <el-dropdown-item command="password">
                  <el-icon><Lock /></el-icon>修改密码
                </el-dropdown-item>
                <el-dropdown-item divided command="logout">
                  <el-icon><SwitchButton /></el-icon>退出登录
                </el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </el-header>

      <!-- Content -->
      <el-main class="layout-main">
        <router-view />
      </el-main>

      <!-- Global Search -->
      <GlobalSearch ref="globalSearchRef" />
    </el-container>
  </el-container>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAppStore } from '@/stores/app'
import { useUserStore } from '@/stores/user'
import { useNotificationStore } from '@/stores/notification'
import { ElMessageBox, ElMessage } from 'element-plus'
import GlobalSearch from '@/components/common/GlobalSearch.vue'

const route = useRoute()
const router = useRouter()
const appStore = useAppStore()
const userStore = useUserStore()
const notificationStore = useNotificationStore()

const sidebarCollapsed = computed(() => appStore.sidebarCollapsed)
const currentRoute = computed(() => route.path)
const currentTitle = computed(() => route.meta?.title || '')
const unreadBadge = computed(() => notificationStore.unreadCount || undefined)
const displayUsername = computed(() => userStore.username || userStore.userInfo?.username || '管理员')
const avatarText = computed(() => displayUsername.value.charAt(0).toUpperCase())

const globalSearchRef = ref(null)

onMounted(() => {
  if (userStore.isLoggedIn && !userStore.userInfo) {
    userStore.fetchUserInfo().catch(() => {})
  }
  notificationStore.fetchUnreadCount().catch(() => {})
})

function handleCommand(cmd) {
  if (cmd === 'logout') {
    ElMessageBox.confirm('确定要退出登录吗？', '提示', {
      confirmButtonText: '确定',
      cancelButtonText: '取消',
      type: 'warning',
    }).then(() => {
      userStore.logout()
      router.push('/login')
    }).catch(() => {})
  } else if (cmd === 'profile') {
    ElMessage.info('个人信息功能开发中')
  } else if (cmd === 'password') {
    ElMessage.info('修改密码功能开发中')
  }
}
</script>

<style scoped>
.layout-container {
  height: 100vh;
  background: var(--bg-body);
}

.layout-aside {
  background: var(--bg-sidebar);
  transition: width 0.3s cubic-bezier(0.4, 0, 0.2, 1);
  overflow: hidden;
  border-right: none;
  display: flex;
  flex-direction: column;
}

.logo-area {
  height: 64px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 12px;
  padding: 0 16px;
  flex-shrink: 0;
  border-bottom: 1px solid rgba(255, 255, 255, 0.06);
}

.logo-icon-box {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  background: linear-gradient(135deg, #2563eb, #3b82f6);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.logo-text {
  font-size: 15px;
  font-weight: 700;
  color: #fff;
  white-space: nowrap;
  letter-spacing: 0.3px;
}

.sidebar-menu {
  border-right: none;
  padding: 8px;
}

.sidebar-menu:not(.el-menu--collapse) {
  width: 240px;
}

.sidebar-menu .el-menu-item,
.sidebar-menu :deep(.el-sub-menu__title) {
  border-radius: var(--radius-md);
  margin-bottom: 2px;
  height: 42px;
  line-height: 42px;
}

/* Submenu styling */
:deep(.el-sub-menu__title:hover) {
  background-color: var(--bg-sidebar-hover) !important;
}

:deep(.el-menu-item:hover) {
  background-color: var(--bg-sidebar-hover) !important;
}

:deep(.el-menu-item.is-active) {
  background: linear-gradient(90deg, rgba(37, 99, 235, 0.25), rgba(37, 99, 235, 0.1)) !important;
  border-left: 3px solid var(--color-primary);
  border-radius: 0 var(--radius-md) var(--radius-md) 0;
}

:deep(.el-sub-menu .el-menu-item) {
  padding-left: 52px !important;
  min-width: auto;
}

.main-container {
  display: flex;
  flex-direction: column;
}

.layout-header {
  background: var(--bg-header);
  border-bottom: 1px solid var(--border-color);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 24px;
  height: 64px;
  color: var(--text-primary);
  flex-shrink: 0;
  box-shadow: var(--shadow-sm);
  z-index: 10;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 16px;
}

.header-right {
  display: flex;
  align-items: center;
  gap: 20px;
}

.collapse-btn {
  font-size: 20px;
  cursor: pointer;
  color: var(--text-secondary);
  transition: color 0.2s;
}

.collapse-btn:hover {
  color: var(--color-primary);
}

.header-icon {
  font-size: 20px;
  cursor: pointer;
  color: var(--text-secondary);
  transition: color 0.2s;
}

.header-icon:hover {
  color: var(--color-primary);
}

.user-info {
  display: flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  color: var(--text-primary);
  transition: color 0.2s;
}

.user-info:hover {
  color: var(--color-primary);
}

.user-avatar {
  background: linear-gradient(135deg, #2563eb, #3b82f6) !important;
  color: #fff !important;
  font-size: 12px;
  font-weight: 600;
}

.user-name {
  font-size: 14px;
  font-weight: 500;
}

.layout-main {
  background: var(--bg-body);
  padding: 24px;
  overflow-y: auto;
}

.global-search-trigger {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 14px;
  border: 1px solid var(--border-color);
  border-radius: var(--radius-md);
  cursor: pointer;
  transition: all 0.2s;
  min-width: 220px;
  background: var(--bg-body);
}

.global-search-trigger:hover {
  border-color: var(--color-primary-light);
  background: var(--color-primary-lightest);
}

.search-placeholder-text {
  flex: 1;
  font-size: 13px;
  color: var(--text-muted);
}

.search-kbd {
  font-size: 10px;
  background: var(--bg-table-stripe);
  border: 1px solid var(--border-color);
  border-radius: 4px;
  padding: 1px 6px;
  color: var(--text-muted);
  font-family: monospace;
}

/* Transition */
.fade-enter-active,
.fade-leave-active {
  transition: opacity 0.2s;
}

.fade-enter-from,
.fade-leave-to {
  opacity: 0;
}
</style>
