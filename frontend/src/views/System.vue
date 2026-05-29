<template>
  <div>
    <el-tabs v-model="activeTab">
      <!-- 用户管理 -->
      <el-tab-pane label="用户管理" name="users">
        <el-card class="soc-card">
          <template #header>
            <div style="display:flex;justify-content:flex-end">
              <el-button type="primary" @click="showUserDialog = true"><el-icon><Plus /></el-icon> 新增用户</el-button>
            </div>
          </template>
          <el-table :data="users" v-loading="usersLoading"
             >
            <el-table-column prop="username" label="用户名" width="120" />
            <el-table-column prop="display_name" label="姓名" width="120" />
            <el-table-column prop="email" label="邮箱" min-width="180" />
            <el-table-column prop="role" label="角色" width="100">
              <template #default="{ row }"><el-tag :type="row.role === 'admin' ? 'danger' : ''" size="small">{{ row.role }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="enabled" label="状态" width="80">
              <template #default="{ row }">
                <el-switch v-model="row.is_active" size="small" @change="toggleUser(row)" />
              </template>
            </el-table-column>
            <el-table-column prop="last_login" label="最后登录" width="170" />
            <el-table-column label="操作" width="120">
              <template #default="{ row }">
                <el-button type="primary" link size="small" @click="editUser(row)">编辑</el-button>
                <el-button type="danger" link size="small" @click="deleteUser(row.id)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-card>

        <el-dialog v-model="showUserDialog" :title="editingUser ? '编辑用户' : '新增用户'" width="500px">
          <el-form :model="userForm" label-width="80px">
            <el-form-item label="用户名" required><el-input v-model="userForm.username" /></el-form-item>
            <el-form-item label="姓名"><el-input v-model="userForm.display_name" /></el-form-item>
            <el-form-item label="邮箱"><el-input v-model="userForm.email" /></el-form-item>
            <el-form-item label="角色">
              <el-select v-model="userForm.role" style="width:100%">
                <el-option label="管理员" value="admin" /><el-option label="操作员" value="operator" /><el-option label="只读" value="viewer" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="!editingUser" label="密码"><el-input v-model="userForm.password" type="password" show-password /></el-form-item>
          </el-form>
          <template #footer>
            <el-button @click="showUserDialog = false">取消</el-button>
            <el-button type="primary" :loading="userSubmitting" @click="saveUser">确认</el-button>
          </template>
        </el-dialog>
      </el-tab-pane>

      <!-- 审计日志 -->
      <el-tab-pane label="审计日志" name="logs">
        <el-card class="soc-card">
          <div style="display:flex;gap:12px;margin-bottom:16px">
            <el-input v-model="logFilters.keyword" placeholder="搜索" clearable style="width:200px" @keyup.enter="loadLogs">
              <template #prefix><el-icon><Search /></el-icon></template>
            </el-input>
            <el-select v-model="logFilters.action_type" placeholder="操作类型" clearable style="width:140px" @change="loadLogs">
              <el-option label="登录" value="login" /><el-option label="创建" value="create" />
              <el-option label="更新" value="update" /><el-option label="删除" value="delete" />
            </el-select>
          </div>
          <el-timeline>
            <el-timeline-item v-for="log in logs" :key="log.id" :timestamp="log.timestamp" placement="top" :type="logType(log.action)">
              <strong>{{ log.username }}</strong> — {{ log.action }} <el-tag size="small" style="margin-left:4px">{{ log.action }}</el-tag>
              <p style="margin:4px 0 0;color: var(--text-muted)">{{ log.detail || '' }}</p>
            </el-timeline-item>
            <el-timeline-item v-if="!logs.length && !logsLoading" type="info">暂无日志</el-timeline-item>
          </el-timeline>
          <div style="display:flex;justify-content:center;margin-top:16px">
            <el-button v-if="logsHasMore" link @click="loadMoreLogs">加载更多</el-button>
          </div>
        </el-card>
      </el-tab-pane>

      <!-- 系统信息 -->
      <el-tab-pane label="系统信息" name="info">
        <el-card class="soc-card">
          <el-descriptions :column="2" border v-loading="infoLoading">
            <el-descriptions-item label="系统版本">{{ sysInfo.version || '-' }}</el-descriptions-item>
            <el-descriptions-item label="运行时间">{{ sysInfo.uptime || '-' }}</el-descriptions-item>
            <el-descriptions-item label="数据库状态">
              <el-tag :type="sysInfo.db_status === 'healthy' ? 'success' : 'danger'" size="small">{{ sysInfo.db_status || '-' }}</el-tag>
            </el-descriptions-item>
            <el-descriptions-item label="API 版本">{{ sysInfo.api_version || '-' }}</el-descriptions-item>
            <el-descriptions-item label="操作系统">{{ sysInfo.os || '-' }}</el-descriptions-item>
            <el-descriptions-item label="主机名">{{ sysInfo.hostname || '-' }}</el-descriptions-item>
          </el-descriptions>
        </el-card>
      </el-tab-pane>

      <!-- 健康检查 -->
      <el-tab-pane label="健康检查" name="health">
        <el-card class="soc-card">
          <div style="margin-bottom:16px">
            <el-button type="primary" :loading="healthLoading" @click="runHealthCheck">执行检查</el-button>
          </div>
          <el-table :data="healthItems" v-loading="healthLoading"
             >
            <el-table-column prop="service" label="服务" min-width="150" />
            <el-table-column prop="status" label="状态" width="100">
              <template #default="{ row }">
                <el-tag :type="row.status === 'healthy' ? 'success' : 'danger'" size="small">
                  {{ row.status === 'healthy' ? '正常' : '异常' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="latency" label="延迟" width="100" />
            <el-table-column prop="detail" label="详情" min-width="200" show-overflow-tooltip />
          </el-table>
        </el-card>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { systemApi } from '../api/system'

const activeTab = ref('users')

// Users
const users = ref([])
const usersLoading = ref(false)
const showUserDialog = ref(false)
const editingUser = ref(false)
const userSubmitting = ref(false)
const userForm = reactive({ id: '', username: '', display_name: '', email: '', role: 'viewer', password: '' })

// Logs
const logs = ref([])
const logsLoading = ref(false)
const logsHasMore = ref(false)
const logPage = ref(1)
const logFilters = reactive({ keyword: '', action_type: '' })
function logType(t) { return { login: 'primary', create: 'success', update: 'warning', delete: 'danger' }[t] || 'info' }

// Info
const sysInfo = ref({})
const infoLoading = ref(false)

// Health
const healthItems = ref([])
const healthLoading = ref(false)

async function loadUsers() {
  usersLoading.value = true
  try { const { data } = await systemApi.users(); users.value = data.items || data || [] } catch {} finally { usersLoading.value = false }
}

function editUser(row) {
  editingUser.value = true
  Object.assign(userForm, { id: row.id, username: row.username, display_name: row.display_name, email: row.email, role: row.role, password: '' })
  showUserDialog.value = true
}

async function saveUser() {
  if (!userForm.username) return ElMessage.warning('请输入用户名')
  userSubmitting.value = true
  try {
    const payload = { username: userForm.username, display_name: userForm.display_name, email: userForm.email, role: userForm.role }
    if (!editingUser.value) payload.password = userForm.password
    if (editingUser.value) await systemApi.updateUser(userForm.id, payload); else await systemApi.createUser(payload)
    ElMessage.success('保存成功'); showUserDialog.value = false; loadUsers()
  } catch {} finally { userSubmitting.value = false }
}

async function toggleUser(row) {
  try { await systemApi.toggleUser(row.id, row.is_active) } catch { row.is_active = !row.is_active }
}

async function deleteUser(id) {
  await ElMessageBox.confirm('确认删除？', '提示', { type: 'warning' })
  try { await systemApi.deleteUser(id); ElMessage.success('已删除'); loadUsers() } catch {}
}

async function loadLogs() {
  logsLoading.value = true; logPage.value = 1
  try {
    const params = { page: logPage.value, ...logFilters }
    Object.keys(params).forEach(k => !params[k] && delete params[k])
    const { data } = await systemApi.auditLogs(params)
    logs.value = data.items || []; logsHasMore.value = data.has_more || false
  } catch {} finally { logsLoading.value = false }
}

async function loadMoreLogs() {
  logPage.value++
  try {
    const params = { page: logPage.value, ...logFilters }
    const { data } = await systemApi.auditLogs(params)
    logs.value.push(...(data.items || [])); logsHasMore.value = data.has_more || false
  } catch {}
}

async function loadInfo() {
  infoLoading.value = true
  try { const { data } = await systemApi.info(); sysInfo.value = data } catch {} finally { infoLoading.value = false }
}

async function runHealthCheck() {
  healthLoading.value = true
  try { const { data } = await systemApi.healthCheck(); healthItems.value = data.services || data || [] } catch {} finally { healthLoading.value = false }
}

onMounted(() => { loadUsers(); loadLogs(); loadInfo() })
</script>
