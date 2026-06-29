<template>
  <el-container class="layout-container">
    <!-- Sidebar -->
    <el-aside :width="sidebarCollapsed ? '64px' : '240px'" class="layout-aside">
      <div class="logo-area">
        <div class="logo-icon-box">
          <el-icon :size="22" color="var(--color-primary)"><Monitor /></el-icon>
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
          text-color="var(--text-secondary)"
          active-text-color="var(--text-primary)"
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

      <!-- Profile Dialog -->
      <el-dialog v-model="profileDialogVisible" title="个人信息" width="500px">
        <div style="line-height: 2.2; font-size: 14px;">
          <p><strong>用户名：</strong>{{ displayUsername }}</p>
          <p><strong>角色：</strong>{{ userStore.userRole || '未知' }}</p>
          <p><strong>邮箱：</strong>{{ userStore.userInfo?.email || '-' }}</p>
          <p><strong>手机：</strong>{{ userStore.userInfo?.phone || '-' }}</p>
          <p><strong>部门：</strong>{{ userStore.userInfo?.department || '-' }}</p>
        </div>
        <template #footer>
          <el-button @click="profileDialogVisible = false">关闭</el-button>
        </template>
      </el-dialog>

      <!-- Change Password Dialog -->
      <el-dialog v-model="passwordDialogVisible" title="修改密码" width="450px">
        <el-form :model="passwordForm" label-width="100px">
          <el-form-item label="当前密码">
            <el-input v-model="passwordForm.old_password" type="password" show-password placeholder="请输入当前密码" />
          </el-form-item>
          <el-form-item label="新密码">
            <el-input v-model="passwordForm.new_password" type="password" show-password placeholder="至少 8 位" />
          </el-form-item>
          <el-form-item label="确认密码">
            <el-input v-model="passwordForm.confirm_password" type="password" show-password placeholder="再次输入新密码" />
          </el-form-item>
        </el-form>
        <template #footer>
          <el-button @click="passwordDialogVisible = false">取消</el-button>
          <el-button type="primary" :loading="passwordLoading" @click="handleChangePassword">确认修改</el-button>
        </template>
      </el-dialog>
    </el-container>
  </el-container>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAppStore } from '@/stores/app'
import { useUserStore } from '@/stores/user'
import { useNotificationStore } from '@/stores/notification'
import { authApi } from '@/api/auth'
import { ElMessageBox, ElMessage, ElDialog, ElForm, ElFormItem, ElInput } from 'element-plus'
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

// Profile dialog state
const profileDialogVisible = ref(false)
const passwordDialogVisible = ref(false)
const passwordForm = ref({ old_password: '', new_password: '', confirm_password: '' })
const passwordLoading = ref(false)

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
    profileDialogVisible.value = true
  } else if (cmd === 'password') {
    passwordForm.value = { old_password: '', new_password: '', confirm_password: '' }
    passwordDialogVisible.value = true
  }
}

async function handleChangePassword() {
  const { old_password, new_password, confirm_password } = passwordForm.value
  if (!old_password || !new_password || !confirm_password) {
    ElMessage.warning('请填写完整信息')
    return
  }
  if (new_password.length < 8) {
    ElMessage.warning('密码长度至少 8 位')
    return
  }
  if (new_password !== confirm_password) {
    ElMessage.warning('两次输入的新密码不一致')
    return
  }
  passwordLoading.value = true
  try {
    await authApi.changePassword({ old_password, new_password })
    ElMessage.success('密码修改成功，请重新登录')
    passwordDialogVisible.value = false
    userStore.logout()
    router.push('/login')
  } catch (e) {
    ElMessage.error(e?.response?.data?.detail || '密码修改失败')
  } finally {
    passwordLoading.value = false
  }
}
</script>

<style scoped>
.layout-container {
  height: 100vh;
  background: var(--bg-base);
}

.layout-aside {
  background: var(--bg-surface);
  transition: width 0.3s cubic-bezier(0.4, 0, 0.2, 1);
  overflow: hidden;
  border-right: 1px solid var(--border-subtle);
  display: flex;
  flex-direction: column;
  position: relative;
}

/* Lavender gradient accent line at top of sidebar */
.layout-aside::before {
  content: '';
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 2px;
  background: linear-gradient(90deg, var(--color-primary), var(--color-primary-hover), transparent);
  z-index: 1;
}

.logo-area {
  height: 56px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 12px;
  padding: 0 16px;
  flex-shrink: 0;
  border-bottom: 1px solid var(--border-default);
}

.logo-icon-box {
  width: 32px;
  height: 32px;
  border-radius: var(--radius-md);
  background: linear-gradient(135deg, var(--color-primary), var(--color-primary-hover));
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.logo-text {
  font-size: 14px;
  font-weight: 700;
  color: var(--text-primary);
  white-space: nowrap;
  letter-spacing: 0.3px;
}

.sidebar-menu {
  border-right: none;
  padding: var(--space-2);
}

.sidebar-menu:not(.el-menu--collapse) {
  width: 240px;
}

.sidebar-menu .el-menu-item,
.sidebar-menu :deep(.el-sub-menu__title) {
  border-radius: var(--radius-md);
  margin-bottom: 2px;
  height: 40px;
  line-height: 40px;
  font-size: 13px;
}

/* Submenu styling */
:deep(.el-sub-menu__title:hover) {
  background-color: var(--bg-hover) !important;
}

:deep(.el-menu-item:hover) {
  background-color: var(--bg-hover) !important;
}

:deep(.el-menu-item.is-active) {
  background: linear-gradient(90deg, var(--color-primary-dim), rgba(99, 102, 241, 0.02)) !important;
  border-left: 3px solid var(--color-primary);
  border-radius: 0 var(--radius-md) var(--radius-md) 0;
  color: var(--text-primary) !important;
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
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border-default);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 var(--space-6);
  height: var(--header-height);
  color: var(--text-primary);
  flex-shrink: 0;
  z-index: 10;
  position: relative;
}

/* Lavender gradient line at bottom of header */
.layout-header::after {
  content: '';
  position: absolute;
  bottom: 0;
  left: 0;
  right: 0;
  height: 1px;
  background: linear-gradient(90deg, transparent, var(--color-primary), transparent);
  opacity: 0.3;
}

.header-left {
  display: flex;
  align-items: center;
  gap: var(--space-4);
}

.header-right {
  display: flex;
  align-items: center;
  gap: 20px;
}

.collapse-btn {
  font-size: 18px;
  cursor: pointer;
  color: var(--text-secondary);
  transition: color var(--transition-fast);
}
.collapse-btn:hover {
  color: var(--text-accent);
}

.header-icon {
  font-size: 18px;
  cursor: pointer;
  color: var(--text-secondary);
  transition: color var(--transition-fast);
}
.header-icon:hover {
  color: var(--text-accent);
}

.user-info {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  cursor: pointer;
  color: var(--text-primary);
  transition: color var(--transition-fast);
}
.user-info:hover {
  color: var(--text-accent);
}

.user-avatar {
  background: linear-gradient(135deg, var(--color-primary), var(--color-primary-hover)) !important;
  color: #fff !important;
  font-size: 12px;
  font-weight: 600;
}

.user-name {
  font-size: 13px;
  font-weight: 500;
  color: var(--text-secondary);
}

.layout-main {
  background: var(--bg-base);
  padding: var(--space-6);
  overflow-y: auto;
}

.global-search-trigger {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  padding: 6px 12px;
  border: 1px solid var(--border-default);
  border-radius: var(--radius-md);
  cursor: pointer;
  transition: all var(--transition-fast);
  min-width: 200px;
  background: var(--bg-elevated);
}
.global-search-trigger:hover {
  border-color: var(--border-hover);
  background: var(--bg-hover);
}

.search-placeholder-text {
  flex: 1;
  font-size: 13px;
  color: var(--text-muted);
}

.search-kbd {
  font-size: 10px;
  background: var(--bg-overlay);
  border: 1px solid var(--border-default);
  border-radius: 4px;
  padding: 1px 6px;
  color: var(--text-muted);
  font-family: var(--font-mono);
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
