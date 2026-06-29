<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-title">
        <h2>⚙️ 系统管理</h2>
        <span class="page-subtitle">用户、配置、审计日志与系统信息</span>
      </div>
    </div>

    <!-- Tabs -->
    <el-tabs v-model="activeTab" class="dark-tabs">
      <!-- ===================== Tab 1: 用户管理 ===================== -->
      <el-tab-pane label="用户管理" name="users">
        <div class="filter-bar">
          <el-button type="primary" @click="showUserDialog()">
            <el-icon><Plus /></el-icon> 创建用户
          </el-button>
        </div>

        <el-table :data="filteredUsers" class="dark-table" stripe>
          <el-table-column prop="username" label="用户名" min-width="120" />
          <el-table-column prop="email" label="邮箱" min-width="200" />
          <el-table-column prop="role" label="角色" width="160">
            <template #default="{ row }">
              <el-tag :type="roleTagType(row.role)" size="small" effect="dark">{{ roleLabel(row.role) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="department" label="部门" width="120" />
          <el-table-column prop="status" label="状态" width="80" align="center">
            <template #default="{ row }">
              <el-switch v-model="row.active" size="small" @change="toggleUserStatus(row)" />
            </template>
          </el-table-column>
          <el-table-column prop="lastLogin" label="最后登录" width="170" />
          <el-table-column label="操作" width="180" fixed="right">
            <template #default="{ row }">
              <el-button link size="small" type="primary" @click="showUserDialog(row)">编辑</el-button>
              <el-button link size="small" :type="row.active ? 'warning' : 'success'" @click="toggleUserActive(row)">
                {{ row.active ? '禁用' : '启用' }}
              </el-button>
              <el-button link size="small" type="danger" @click="deleteUser(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <!-- ===================== Tab 2: 系统配置 ===================== -->
      <el-tab-pane label="系统配置" name="config">
        <div class="filter-bar">
          <el-button type="primary" @click="saveConfig">
            <el-icon><Check /></el-icon> 保存配置
          </el-button>
        </div>

        <el-table :data="configList" class="dark-table" stripe>
          <el-table-column prop="key" label="配置项" min-width="220" />
          <el-table-column label="值" min-width="300">
            <template #default="{ row }">
              <el-input v-model="row.value" size="small" />
            </template>
          </el-table-column>
          <el-table-column prop="description" label="说明" min-width="250" />
        </el-table>
      </el-tab-pane>

      <!-- ===================== Tab 3: 审计日志 ===================== -->
      <el-tab-pane label="审计日志" name="audit">
        <div class="filter-bar">
          <el-select v-model="auditUser" placeholder="用户" clearable style="width: 150px">
            <el-option v-for="u in userOptions" :key="u" :label="u" :value="u" />
          </el-select>
          <el-select v-model="auditAction" placeholder="操作类型" clearable style="width: 150px">
            <el-option label="登录" value="登录" />
            <el-option label="创建" value="创建" />
            <el-option label="更新" value="更新" />
            <el-option label="删除" value="删除" />
            <el-option label="导出" value="导出" />
            <el-option label="配置修改" value="配置修改" />
          </el-select>
          <el-date-picker v-model="auditDateRange" type="daterange" range-separator="至"
            start-placeholder="开始日期" end-placeholder="结束日期" style="width: 280px"
            value-format="YYYY-MM-DD" />
          <el-button type="success" @click="exportAuditCSV">
            <el-icon><Download /></el-icon> 导出 CSV
          </el-button>
        </div>

        <el-table :data="filteredAuditLogs" class="dark-table" stripe>
          <el-table-column prop="time" label="时间" width="170" />
          <el-table-column prop="user" label="用户" width="120" />
          <el-table-column prop="action" label="操作" width="100">
            <template #default="{ row }">
              <el-tag :type="auditActionType(row.action)" size="small">{{ row.action }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="resourceType" label="资源类型" width="120" />
          <el-table-column prop="resourceId" label="资源ID" width="150" />
          <el-table-column prop="ip" label="IP" width="140" />
        </el-table>
      </el-tab-pane>

      <!-- ===================== Tab 4: 系统信息 ===================== -->
      <el-tab-pane label="系统信息" name="info">
        <el-row :gutter="16">
          <el-col :xs="24" :sm="12" :md="6" v-for="item in sysInfoCards" :key="item.label">
            <div class="sys-info-card">
              <div class="sys-info-card__label">{{ item.label }}</div>
              <div class="sys-info-card__value" :class="item.cls">{{ item.value }}</div>
              <div class="sys-info-card__detail" v-if="item.detail">{{ item.detail }}</div>
            </div>
          </el-col>
        </el-row>
      </el-tab-pane>
    </el-tabs>

    <!-- ===================== 创建/编辑用户 Dialog ===================== -->
    <el-dialog v-model="userDialogVisible" :title="editingUser ? '编辑用户' : '创建用户'" width="520px" class="dark-dialog">
      <el-form :model="userForm" label-width="80px">
        <el-form-item label="用户名">
          <el-input v-model="userForm.username" placeholder="输入用户名" />
        </el-form-item>
        <el-form-item label="邮箱">
          <el-input v-model="userForm.email" placeholder="输入邮箱" />
        </el-form-item>
        <el-form-item label="密码" v-if="!editingUser || true">
          <el-input v-model="userForm.password" type="password" show-password
            :placeholder="editingUser ? '留空则不修改' : '输入密码'" />
        </el-form-item>
        <el-form-item label="角色">
          <el-select v-model="userForm.role" placeholder="选择角色" style="width: 100%">
            <el-option label="超级管理员" value="super_admin" />
            <el-option label="管理员" value="admin" />
            <el-option label="安全工程师" value="security_engineer" />
            <el-option label="审计员" value="auditor" />
            <el-option label="只读用户" value="viewer" />
          </el-select>
        </el-form-item>
        <el-form-item label="部门">
          <el-input v-model="userForm.department" placeholder="输入部门" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="userDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="saveUser">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Check, Download } from '@element-plus/icons-vue'

// ── Tab state ──
const activeTab = ref('users')

// ── Helpers ──
function roleTagType(role) {
  return { super_admin: 'danger', admin: 'warning', security_engineer: '', auditor: 'info', viewer: 'info' }[role] || 'info'
}
function roleLabel(role) {
  return { super_admin: '超级管理员', admin: '管理员', security_engineer: '安全工程师', auditor: '审计员', viewer: '只读用户' }[role] || role
}
function auditActionType(action) {
  return { '登录': 'info', '创建': 'success', '更新': 'warning', '删除': 'danger', '导出': '', '配置修改': 'warning' }[action] || 'info'
}

// ===================== 用户管理 =====================
const users = ref([
  { id: 1, username: 'admin', email: 'admin@soc.local', role: 'super_admin', department: '安全部', active: true, lastLogin: '2026-05-25 17:00' },
  { id: 2, username: 'zhangwei', email: 'zhangwei@soc.local', role: 'admin', department: '安全部', active: true, lastLogin: '2026-05-25 16:30' },
  { id: 3, username: 'liuchen', email: 'liuchen@soc.local', role: 'security_engineer', department: '运维部', active: true, lastLogin: '2026-05-25 15:00' },
  { id: 4, username: 'wangfang', email: 'wangfang@soc.local', role: 'auditor', department: '合规部', active: true, lastLogin: '2026-05-24 09:00' },
  { id: 5, username: 'liming', email: 'liming@soc.local', role: 'viewer', department: '研发部', active: false, lastLogin: '2026-05-20 14:00' },
  { id: 6, username: 'zhaolei', email: 'zhaolei@soc.local', role: 'security_engineer', department: '安全部', active: true, lastLogin: '2026-05-25 17:15' },
])

const userSearch = ref('')
const filteredUsers = computed(() => users.value)

function toggleUserStatus(row) {
  ElMessage.success(row.active ? `用户 ${row.username} 已启用` : `用户 ${row.username} 已禁用`)
}

function toggleUserActive(row) {
  row.active = !row.active
  ElMessage.success(row.active ? `用户 ${row.username} 已启用` : `用户 ${row.username} 已禁用`)
}

function deleteUser(row) {
  ElMessageBox.confirm(`确定删除用户 "${row.username}"？`, '确认删除', { type: 'warning' }).then(() => {
    const idx = users.value.findIndex(u => u.id === row.id)
    if (idx > -1) users.value.splice(idx, 1)
    ElMessage.success('用户已删除')
  }).catch(() => {})
}

// ── User dialog ──
const userDialogVisible = ref(false)
const editingUser = ref(null)
const userForm = ref({ username: '', email: '', password: '', role: 'viewer', department: '' })

function showUserDialog(user = null) {
  editingUser.value = user
  if (user) {
    userForm.value = { username: user.username, email: user.email, password: '', role: user.role, department: user.department }
  } else {
    userForm.value = { username: '', email: '', password: '', role: 'viewer', department: '' }
  }
  userDialogVisible.value = true
}

function saveUser() {
  if (!userForm.value.username.trim()) { ElMessage.warning('请输入用户名'); return }
  if (!editingUser.value && !userForm.value.password.trim()) { ElMessage.warning('请输入密码'); return }
  if (editingUser.value) {
    Object.assign(editingUser.value, { username: userForm.value.username, email: userForm.value.email, role: userForm.value.role, department: userForm.value.department })
    ElMessage.success('用户已更新')
  } else {
    users.value.push({
      id: Date.now(), username: userForm.value.username, email: userForm.value.email,
      role: userForm.value.role, department: userForm.value.department, active: true,
      lastLogin: '-',
    })
    ElMessage.success('用户已创建')
  }
  userDialogVisible.value = false
}

// ===================== 系统配置 =====================
const configList = ref([
  { key: 'system.name', value: 'SOC 安全运营平台', description: '系统显示名称' },
  { key: 'auth.session.timeout', value: '3600', description: '会话超时时间（秒）' },
  { key: 'auth.max_login_attempts', value: '5', description: '最大登录尝试次数' },
  { key: 'scan.max_concurrent', value: '10', description: '最大并发扫描任务数' },
  { key: 'scan.timeout', value: '1800', description: '扫描任务超时时间（秒）' },
  { key: 'alert.retention_days', value: '90', description: '告警数据保留天数' },
  { key: 'notification.email.smtp', value: 'smtp://mail.soc.local:587', description: '邮件 SMTP 地址' },
  { key: 'logging.level', value: 'INFO', description: '日志级别（DEBUG/INFO/WARNING/ERROR）' },
])

function saveConfig() {
  ElMessage.success('配置已保存')
}

// ===================== 审计日志 =====================
const auditUser = ref('')
const auditAction = ref('')
const auditDateRange = ref(null)

const auditLogs = ref([
  { time: '2026-05-25 17:15:30', user: 'zhaolei', action: '登录', resourceType: '系统', resourceId: '-', ip: '10.0.1.100' },
  { time: '2026-05-25 17:10:20', user: 'admin', action: '配置修改', resourceType: '系统配置', resourceId: 'scan.max_concurrent', ip: '10.0.1.10' },
  { time: '2026-05-25 16:30:15', user: 'zhangwei', action: '创建', resourceType: '扫描任务', resourceId: 'TASK-20260525-003', ip: '10.0.1.20' },
  { time: '2026-05-25 15:45:00', user: 'liuchen', action: '更新', resourceType: '资产', resourceId: 'ASSET-10042', ip: '10.0.2.50' },
  { time: '2026-05-25 15:00:00', user: 'liuchen', action: '登录', resourceType: '系统', resourceId: '-', ip: '10.0.2.50' },
  { time: '2026-05-25 14:20:10', user: 'zhangwei', action: '删除', resourceType: '告警规则', resourceId: 'RULE-008', ip: '10.0.1.20' },
  { time: '2026-05-25 13:10:00', user: 'wangfang', action: '导出', resourceType: '审计报告', resourceId: 'RPT-20260525', ip: '10.0.3.30' },
  { time: '2026-05-25 11:00:00', user: 'admin', action: '创建', resourceType: '用户', resourceId: 'zhaolei', ip: '10.0.1.10' },
  { time: '2026-05-25 09:30:00', user: 'wangfang', action: '登录', resourceType: '系统', resourceId: '-', ip: '10.0.3.30' },
  { time: '2026-05-24 17:00:00', user: 'admin', action: '更新', resourceType: '系统配置', resourceId: 'auth.session.timeout', ip: '10.0.1.10' },
  { time: '2026-05-24 16:20:00', user: 'zhangwei', action: '创建', resourceType: '扫描计划', resourceId: 'SCHED-DAILY', ip: '10.0.1.20' },
  { time: '2026-05-24 14:50:00', user: 'liuchen', action: '更新', resourceType: '漏洞', resourceId: 'VULN-5521', ip: '10.0.2.50' },
  { time: '2026-05-24 11:30:00', user: 'admin', action: '删除', resourceType: '凭证', resourceId: 'CRED-OLD-001', ip: '10.0.1.10' },
  { time: '2026-05-24 09:00:00', user: 'wangfang', action: '导出', resourceType: '告警列表', resourceId: '-', ip: '10.0.3.30' },
  { time: '2026-05-23 17:30:00', user: 'admin', action: '配置修改', resourceType: '系统配置', resourceId: 'logging.level', ip: '10.0.1.10' },
])

const userOptions = computed(() => [...new Set(auditLogs.value.map(l => l.user))])

const filteredAuditLogs = computed(() => {
  return auditLogs.value.filter(log => {
    if (auditUser.value && log.user !== auditUser.value) return false
    if (auditAction.value && log.action !== auditAction.value) return false
    if (auditDateRange.value && auditDateRange.value.length === 2) {
      const dateStr = log.time.slice(0, 10)
      if (dateStr < auditDateRange.value[0] || dateStr > auditDateRange.value[1]) return false
    }
    return true
  })
})

function exportAuditCSV() {
  const header = '时间,用户,操作,资源类型,资源ID,IP\n'
  const rows = filteredAuditLogs.value.map(l => `${l.time},${l.user},${l.action},${l.resourceType},${l.resourceId},${l.ip}`).join('\n')
  const blob = new Blob(['\uFEFF' + header + rows], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `audit_log_${new Date().toISOString().slice(0, 10)}.csv`
  a.click()
  URL.revokeObjectURL(url)
  ElMessage.success('CSV 已导出')
}

// ===================== 系统信息 =====================
const sysInfoCards = computed(() => [
  { label: '系统版本', value: 'v5.0.0', detail: 'Build 20260525', cls: '' },
  { label: '运行时间', value: '15d 7h 23m', detail: '自 2026-05-10 起运行', cls: '' },
  { label: 'MySQL 状态', value: '正常', detail: '延迟 < 1ms', cls: 'status-ok' },
  { label: 'Redis 状态', value: '正常', detail: '内存使用 45%', cls: 'status-ok' },
])
</script>

<style scoped>
.page-container { padding: 20px; }
.page-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
.page-title h2 { margin: 0; font-size: 20px; color: #e0e6ed; }
.page-subtitle { color: var(--text-muted); font-size: 13px; margin-left: 12px; }

.filter-bar { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }

.sys-info-card {
  background: #132f4c;
  border: 1px solid rgba(0, 212, 255, 0.15);
  border-radius: 8px;
  padding: 20px;
  text-align: center;
  margin-bottom: 16px;
}
.sys-info-card__label { color: var(--text-muted); font-size: 13px; margin-bottom: 8px; }
.sys-info-card__value { font-size: 24px; font-weight: 700; color: #e0e6ed; }
.sys-info-card__value.status-ok { color: var(--color-success); }
.sys-info-card__detail { color: #5a6b7f; font-size: 12px; margin-top: 6px; }

:deep(.el-tabs__item) { color: var(--text-muted); }
:deep(.el-tabs__item.is-active) { color: var(--color-info); }
:deep(.el-tabs__active-bar) { background-color: var(--color-info); }
</style>
