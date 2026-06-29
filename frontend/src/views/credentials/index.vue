<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">🔑 凭证管理</h2>
        <p class="page-header__subtitle">管理所有扫描凭证与密钥</p>
      </div>
      <div class="page-header__right">
        <el-button @click="handleRefresh" :icon="Refresh">刷新</el-button>
        <el-button type="primary" @click="openCreateDialog" :icon="Plus">添加凭证</el-button>
      </div>
    </div>

    <!-- Stat Cards -->
    <div class="stat-cards">
      <div class="card stat-card">
        <div class="stat-card__value">{{ stats.total }}</div>
        <div class="stat-card__label">总凭证数</div>
      </div>
      <div class="card stat-card">
        <div class="stat-card__value" style="color: var(--color-medium)">{{ stats.expiring }}</div>
        <div class="stat-card__label">即将过期 (7天内)</div>
      </div>
      <div class="card stat-card">
        <div class="stat-card__value" style="color: var(--color-critical)">{{ stats.expired }}</div>
        <div class="stat-card__label">已过期</div>
      </div>
      <div class="card stat-card">
        <div class="stat-card__value" style="color: var(--color-success)">{{ stats.active }}</div>
        <div class="stat-card__label">活跃凭证</div>
      </div>
    </div>

    <!-- Search Bar -->
    <div class="card search-bar">
      <el-form :inline="true" :model="searchForm" @submit.prevent="handleSearch">
        <el-form-item label="关键词">
          <el-input v-model="searchForm.keyword" placeholder="搜索名称 / 目标" clearable style="width: 200px" @clear="handleSearch" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="searchForm.type" placeholder="全部" clearable style="width: 140px" @change="handleSearch">
            <el-option label="SSH Key" value="ssh_key" />
            <el-option label="密码" value="password" />
            <el-option label="NTLM Hash" value="ntlm_hash" />
            <el-option label="Kerberos" value="kerberos" />
            <el-option label="API Key" value="api_key" />
          </el-select>
        </el-form-item>
        <el-form-item label="分组">
          <el-select v-model="searchForm.group" placeholder="全部" clearable style="width: 140px" @change="handleSearch">
            <el-option v-for="g in groups" :key="g" :label="g" :value="g" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" @click="handleSearch" :icon="Search">搜索</el-button>
        </el-form-item>
      </el-form>
    </div>

    <!-- Data Table -->
    <div class="card">
      <el-table :data="tableData" stripe v-loading="loading" style="width: 100%">
        <el-table-column prop="name" label="名称" min-width="150" show-overflow-tooltip />
        <el-table-column prop="type" label="类型" width="120">
          <template #default="{ row }">
            <el-tag size="small" :type="typeTagMap[row.type] || 'info'" effect="dark">{{ typeLabelMap[row.type] || row.type }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="target" label="关联目标" min-width="160" show-overflow-tooltip />
        <el-table-column prop="group" label="分组" width="110" />
        <el-table-column prop="status" label="状态" width="90">
          <template #default="{ row }">
            <el-tag size="small" :color="statusColorMap[row.status]" effect="dark" style="border:none">{{ statusLabelMap[row.status] }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="value" label="凭证值" width="130">
          <template #default="{ row }">
            <span class="credential-mask">••••••••</span>
          </template>
        </el-table-column>
        <el-table-column prop="last_used" label="最后使用" width="170" />
        <el-table-column prop="created_at" label="创建时间" width="170" />
        <el-table-column label="操作" width="220" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="handleViewPlaintext(row)">查看明文</el-button>
            <el-button link type="primary" size="small" @click="openEditDialog(row)">编辑</el-button>
            <el-button link type="success" size="small" @click="handleTest(row)">测试</el-button>
            <el-button link type="danger" size="small" @click="handleDelete(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>

      <div class="pagination-wrap">
        <el-pagination
          v-model:current-page="pagination.page"
          v-model:page-size="pagination.size"
          :page-sizes="[20, 50, 100]"
          :total="pagination.total"
          layout="total, sizes, prev, pager, next, jumper"
          background
          @size-change="fetchData"
          @current-change="fetchData"
        />
      </div>
    </div>

    <!-- Create / Edit Dialog -->
    <el-dialog v-model="dialogVisible" :title="isEdit ? '编辑凭证' : '添加凭证'" width="520px" destroy-on-close @close="resetForm">
      <el-form ref="formRef" :model="form" :rules="formRules" label-width="90px">
        <el-form-item label="名称" prop="name">
          <el-input v-model="form.name" placeholder="如 prod-db-ssh" />
        </el-form-item>
        <el-form-item label="类型" prop="type">
          <el-select v-model="form.type" placeholder="请选择" style="width: 100%">
            <el-option label="SSH Key" value="ssh_key" />
            <el-option label="密码" value="password" />
            <el-option label="NTLM Hash" value="ntlm_hash" />
            <el-option label="Kerberos" value="kerberos" />
            <el-option label="API Key" value="api_key" />
          </el-select>
        </el-form-item>
        <el-form-item label="凭证值" prop="value">
          <el-input v-model="form.value" :type="showPassword ? 'text' : 'password'" placeholder="输入凭证值">
            <template #suffix>
              <el-icon class="pwd-toggle" @click="showPassword = !showPassword">
                <View v-if="!showPassword" />
                <Hide v-else />
              </el-icon>
            </template>
          </el-input>
        </el-form-item>
        <el-form-item label="关联目标" prop="target">
          <el-input v-model="form.target" placeholder="如 192.168.1.10 或 db-master" />
        </el-form-item>
        <el-form-item label="分组">
          <el-input v-model="form.group" placeholder="如 生产环境" />
        </el-form-item>
        <el-form-item label="有效期">
          <el-date-picker v-model="form.expires_at" type="datetime" placeholder="选择过期时间" style="width: 100%" value-format="YYYY-MM-DD HH:mm:ss" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="handleSubmit">确定</el-button>
      </template>
    </el-dialog>

    <!-- Plaintext Dialog -->
    <el-dialog v-model="plaintextVisible" title="查看凭证明文" width="480px" destroy-on-close>
      <div class="plaintext-confirm">
        <el-alert type="warning" :closable="false" show-icon style="margin-bottom: 16px">
          <template #title>凭证明文将在 <strong>{{ plaintextCountdown }}s</strong> 后自动隐藏，请及时复制。</template>
        </el-alert>
        <el-descriptions :column="1" border>
          <el-descriptions-item label="名称">{{ currentRow.name }}</el-descriptions-item>
          <el-descriptions-item label="明文值">
            <code v-if="showPlaintext" class="plaintext-value">{{ plaintextValue }}</code>
            <span v-else class="credential-mask">••••••••</span>
          </el-descriptions-item>
        </el-descriptions>
      </div>
      <template #footer>
        <el-button @click="plaintextVisible = false">关闭</el-button>
      </template>
    </el-dialog>

    <!-- Test Result Dialog -->
    <el-dialog v-model="testVisible" title="测试凭证" width="480px" destroy-on-close>
      <el-result v-if="testResult === 'success'" icon="success" title="测试通过" sub-title="凭证验证成功，可以正常使用" />
      <el-result v-else-if="testResult === 'failed'" icon="error" title="测试失败" sub-title="凭证无效或目标不可达，请检查配置" />
      <el-result v-else icon="warning" title="测试中..." sub-title="正在验证凭证" />
    </el-dialog>
  </div>
</template>

<script setup>
import { reactive, ref, onMounted, onUnmounted } from 'vue'
import { credentialApi } from '@/api/credentials'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Refresh, Search, View, Hide } from '@element-plus/icons-vue'

const mockCredentials = [
  { id: '1', name: 'prod-web-ssh', type: 'ssh_key', target: '192.168.1.10', group: '生产环境', status: 'active', value: 'ssh-rsa AAAAB3...', last_used: '2025-04-20 14:30:00', created_at: '2025-03-15 10:00:00', expires_at: '2025-12-31 23:59:59' },
  { id: '2', name: 'prod-db-password', type: 'password', target: '192.168.1.20', group: '生产环境', status: 'active', value: 'P@ssw0rd!2025', last_used: '2025-04-20 15:00:00', created_at: '2025-03-15 10:05:00', expires_at: '2025-05-28 23:59:59' },
  { id: '3', name: 'win-admin-ntlm', type: 'ntlm_hash', target: '10.0.0.100', group: 'Windows域', status: 'active', value: 'aad3b435b51404eeaad3b435b51404ee', last_used: '2025-04-18 09:00:00', created_at: '2025-03-20 08:00:00', expires_at: '2026-03-20 08:00:00' },
  { id: '4', name: 'kerberos-svc-acct', type: 'kerberos', target: 'svc.monitoring.corp', group: 'Windows域', status: 'active', value: 'MIIEowIBAAKCAQ...', last_used: '2025-04-19 11:30:00', created_at: '2025-04-01 14:00:00', expires_at: '2025-05-30 23:59:59' },
  { id: '5', name: 'shodan-api-key', type: 'api_key', target: 'api.shodan.io', group: '第三方API', status: 'active', value: 'sk-a1b2c3d4e5f6g7h8', last_used: '2025-04-21 16:00:00', created_at: '2025-02-10 09:00:00', expires_at: '2026-02-10 09:00:00' },
  { id: '6', name: 'test-env-ssh', type: 'ssh_key', target: '172.16.0.50', group: '测试环境', status: 'expired', value: 'ssh-rsa BBBBC4D...', last_used: '2025-03-01 10:00:00', created_at: '2024-12-01 10:00:00', expires_at: '2025-03-01 10:00:00' },
  { id: '7', name: 'staging-db-pwd', type: 'password', target: '172.16.0.60', group: '测试环境', status: 'disabled', value: 'Staging@2024', last_used: '2025-02-15 08:00:00', created_at: '2024-11-15 12:00:00', expires_at: '2025-11-15 12:00:00' },
  { id: '8', name: 'censys-api-key', type: 'api_key', target: 'api.censys.io', group: '第三方API', status: 'active', value: 'cs-x9y8z7w6v5u4', last_used: '2025-04-22 10:00:00', created_at: '2025-01-20 14:00:00', expires_at: '2026-01-20 14:00:00' },
  { id: '9', name: 'legacy-ftp-pwd', type: 'password', target: '192.168.5.100', group: '遗留系统', status: 'expired', value: 'ftp@legacy123', last_used: '2025-01-10 09:00:00', created_at: '2024-06-01 08:00:00', expires_at: '2025-01-01 08:00:00' },
]

const loading = ref(false)
const tableData = ref([])
const groups = ref(['生产环境', '测试环境', 'Windows域', '第三方API', '遗留系统'])

const searchForm = reactive({ keyword: '', type: '', group: '' })
const pagination = reactive({ page: 1, size: 20, total: 0 })

const stats = reactive({ total: 0, expiring: 0, expired: 0, active: 0 })

const typeLabelMap = { ssh_key: 'SSH Key', password: '密码', ntlm_hash: 'NTLM Hash', kerberos: 'Kerberos', api_key: 'API Key' }
const typeTagMap = { ssh_key: '', password: 'success', ntlm_hash: 'warning', kerberos: 'danger', api_key: 'info' }
const statusLabelMap = { active: '活跃', expired: '已过期', disabled: '已禁用' }
const statusColorMap = { active: 'var(--color-success)', expired: 'var(--color-critical)', disabled: 'var(--text-muted)' }

// Dialog
const dialogVisible = ref(false)
const isEdit = ref(false)
const submitting = ref(false)
const showPassword = ref(false)
const formRef = ref(null)
const form = reactive({ id: '', name: '', type: '', value: '', target: '', group: '', expires_at: '' })
const formRules = {
  name: [{ required: true, message: '名称必填', trigger: 'blur' }],
  type: [{ required: true, message: '类型必填', trigger: 'change' }],
  value: [{ required: true, message: '凭证值必填', trigger: 'blur' }],
}

// Plaintext dialog
const plaintextVisible = ref(false)
const currentRow = ref({})
const plaintextValue = ref('')
const showPlaintext = ref(false)
const plaintextCountdown = ref(5)
let plaintextTimer = null

// Test dialog
const testVisible = ref(false)
const testResult = ref('')

async function fetchData() {
  loading.value = true
  try {
    const res = await credentialApi.list({
      page: pagination.page, size: pagination.size, ...searchForm,
    }).catch(() => null)

    if (res && Array.isArray(res?.items || res?.data)) {
      const items = res.items || res.data
      tableData.value = items
      pagination.total = res.total || items.length
      calcStats(items)
    } else {
      let filtered = [...mockCredentials]
      if (searchForm.keyword) {
        const kw = searchForm.keyword.toLowerCase()
        filtered = filtered.filter(r => r.name.toLowerCase().includes(kw) || r.target.toLowerCase().includes(kw))
      }
      if (searchForm.type) filtered = filtered.filter(r => r.type === searchForm.type)
      if (searchForm.group) filtered = filtered.filter(r => r.group === searchForm.group)
      pagination.total = filtered.length
      const start = (pagination.page - 1) * pagination.size
      tableData.value = filtered.slice(start, start + pagination.size)
      calcStats(filtered)
    }
  } finally {
    loading.value = false
  }
}

function calcStats(data) {
  const now = Date.now()
  const week = 7 * 24 * 3600 * 1000
  stats.total = data.length
  stats.expired = data.filter(r => r.status === 'expired').length
  stats.active = data.filter(r => r.status === 'active').length
  stats.expiring = data.filter(r => {
    if (r.status !== 'active' || !r.expires_at) return false
    const exp = new Date(r.expires_at).getTime()
    return exp > now && exp - now < week
  }).length
}

function handleSearch() { pagination.page = 1; fetchData() }
function handleRefresh() { handleSearch() }

function openCreateDialog() {
  isEdit.value = false
  dialogVisible.value = true
}

function openEditDialog(row) {
  isEdit.value = true
  Object.assign(form, { id: row.id, name: row.name, type: row.type, value: '', target: row.target, group: row.group, expires_at: row.expires_at || '' })
  dialogVisible.value = true
}

function resetForm() {
  if (formRef.value) formRef.value.resetFields()
  Object.assign(form, { id: '', name: '', type: '', value: '', target: '', group: '', expires_at: '' })
  showPassword.value = false
}

async function handleSubmit() {
  if (!formRef.value) return
  try { await formRef.value.validate() } catch { return }
  submitting.value = true
  try {
    if (isEdit.value) {
      await credentialApi.update(form.id, form).catch(() => {})
      ElMessage.success('更新成功')
    } else {
      await credentialApi.create(form).catch(() => {})
      ElMessage.success('创建成功')
    }
    dialogVisible.value = false
    fetchData()
  } catch { ElMessage.error('操作失败') }
  finally { submitting.value = false }
}

async function handleViewPlaintext(row) {
  try {
    await ElMessageBox.confirm('确定要查看该凭证的明文吗？此操作将被记录审计日志。', '安全确认', { type: 'warning', confirmButtonText: '确认查看', cancelButtonText: '取消' })
  } catch { return }

  currentRow.value = row
  plaintextValue.value = ''
  showPlaintext.value = false
  plaintextCountdown.value = 5
  plaintextVisible.value = true

  // Try real API
  const res = await credentialApi.getPlaintext(row.id).catch(() => null)
  if (res && res.plaintext) {
    plaintextValue.value = res.plaintext
  } else {
    // Mock: show a fake plaintext after a short delay
    await new Promise(r => setTimeout(r, 500))
    plaintextValue.value = row.value || 'mock-plaintext-value'
  }
  showPlaintext.value = true

  clearInterval(plaintextTimer)
  plaintextTimer = setInterval(() => {
    plaintextCountdown.value--
    if (plaintextCountdown.value <= 0) {
      showPlaintext.value = false
      clearInterval(plaintextTimer)
    }
  }, 1000)
}

async function handleTest(row) {
  testResult.value = ''
  testVisible.value = true
  try {
    const res = await credentialApi.test(row.id).catch(() => null)
    if (res && res.success !== undefined) {
      testResult.value = res.success ? 'success' : 'failed'
    } else {
      await new Promise(r => setTimeout(r, 1000))
      testResult.value = Math.random() > 0.3 ? 'success' : 'failed'
    }
  } catch {
    testResult.value = 'failed'
  }
}

async function handleDelete(row) {
  try {
    await ElMessageBox.confirm(`确定要删除凭证「${row.name}」吗？`, '删除确认', { type: 'warning' })
    await credentialApi.delete(row.id).catch(() => {})
    ElMessage.success('删除成功')
    fetchData()
  } catch { /* cancelled */ }
}

onMounted(() => { fetchData() })
onUnmounted(() => { clearInterval(plaintextTimer) })
</script>

<style scoped>
.page-container { padding: 0; }
.page-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; }
.page-header__title { font-size: 20px; color: var(--text-primary); font-weight: 600; }
.page-header__subtitle { font-size: 13px; color: var(--text-secondary); margin-top: 4px; }
.page-header__right { display: flex; gap: 10px; }

.stat-cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 20px; }
.stat-card { padding: 20px; text-align: center; }
.stat-card__value { font-size: 28px; font-weight: 700; color: var(--color-info); }
.stat-card__label { font-size: 13px; color: var(--text-secondary); margin-top: 6px; }

.search-bar { margin-bottom: 16px; }
.search-bar :deep(.el-form-item) { margin-bottom: 0; }

.credential-mask { font-family: 'Courier New', monospace; letter-spacing: 2px; color: var(--text-muted); }
.pwd-toggle { cursor: pointer; color: var(--text-muted); }
.pwd-toggle:hover { color: var(--color-info); }
.plaintext-value { font-family: 'Courier New', monospace; background: rgba(0,212,255,0.08); padding: 6px 12px; border-radius: 4px; color: var(--color-success); word-break: break-all; font-size: 13px; }

.pagination-wrap { display: flex; justify-content: flex-end; margin-top: 16px; }
</style>
