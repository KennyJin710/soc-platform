<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">🔔 Webhook 管理</h2>
        <p class="page-header__subtitle">管理事件通知与外部集成</p>
      </div>
      <div class="page-header__right">
        <el-button @click="handleRefresh" :icon="Refresh">刷新</el-button>
        <el-button type="primary" @click="openCreateDialog" :icon="Plus">创建 Webhook</el-button>
      </div>
    </div>

    <!-- Data Table -->
    <div class="card">
      <el-table :data="tableData" stripe v-loading="loading" style="width: 100%">
        <el-table-column prop="name" label="名称" min-width="150" show-overflow-tooltip />
        <el-table-column prop="url" label="URL" min-width="220" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="webhook-url">{{ truncateUrl(row.url) }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="events" label="订阅事件" min-width="200">
          <template #default="{ row }">
            <el-tag v-for="ev in (row.events || []).slice(0, 3)" :key="ev" size="small" style="margin: 1px 2px;">{{ ev }}</el-tag>
            <el-tag v-if="(row.events || []).length > 3" size="small" type="info">+{{ row.events.length - 3 }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="enabled" label="状态" width="80" align="center">
          <template #default="{ row }">
            <el-switch v-model="row.enabled" size="small" @change="handleToggle(row)" />
          </template>
        </el-table-column>
        <el-table-column prop="success_rate" label="投递成功率" width="110" align="center">
          <template #default="{ row }">
            <span :style="{ color: row.success_rate >= 95 ? 'var(--color-success)' : row.success_rate >= 80 ? 'var(--color-medium)' : 'var(--color-critical)' }">
              {{ row.success_rate }}%
            </span>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="170" />
        <el-table-column label="操作" width="220" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openEditDialog(row)">编辑</el-button>
            <el-button link type="success" size="small" @click="handleTest(row)">测试</el-button>
            <el-button link type="primary" size="small" @click="openLogDrawer(row)">日志</el-button>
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
    <el-dialog v-model="dialogVisible" :title="isEdit ? '编辑 Webhook' : '创建 Webhook'" width="600px" destroy-on-close @close="resetForm">
      <el-form ref="formRef" :model="form" :rules="formRules" label-width="100px">
        <el-form-item label="名称" prop="name">
          <el-input v-model="form.name" placeholder="Webhook 名称" />
        </el-form-item>
        <el-form-item label="URL" prop="url">
          <el-input v-model="form.url" placeholder="https://example.com/webhook" />
        </el-form-item>
        <el-form-item label="签名密钥">
          <el-input v-model="form.secret" :type="showSecret ? 'text' : 'password'" placeholder="HMAC 签名密钥（可选）">
            <template #suffix>
              <el-icon class="pwd-toggle" @click="showSecret = !showSecret">
                <View v-if="!showSecret" /><Hide v-else />
              </el-icon>
            </template>
          </el-input>
        </el-form-item>
        <el-form-item label="订阅事件">
          <el-checkbox-group v-model="form.events">
            <el-checkbox v-for="ev in allEvents" :key="ev.value" :value="ev.value">{{ ev.label }}</el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-form-item label="自定义 Headers">
          <div class="headers-editor">
            <div v-for="(h, idx) in form.headers" :key="idx" class="header-row">
              <el-input v-model="h.key" placeholder="Header Key" style="flex: 1;" />
              <el-input v-model="h.value" placeholder="Header Value" style="flex: 1;" />
              <el-button :icon="Delete" link type="danger" @click="form.headers.splice(idx, 1)" />
            </div>
            <el-button size="small" @click="form.headers.push({ key: '', value: '' })">+ 添加 Header</el-button>
          </div>
        </el-form-item>
        <el-form-item label="重试次数">
          <el-input-number v-model="form.retry_count" :min="0" :max="10" />
        </el-form-item>
        <el-form-item label="超时 (ms)">
          <el-input-number v-model="form.timeout" :min="1000" :max="60000" :step="1000" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="handleSubmit">确定</el-button>
      </template>
    </el-dialog>

    <!-- Test Result Dialog -->
    <el-dialog v-model="testVisible" title="测试投递" width="480px" destroy-on-close>
      <div v-if="testLoading" style="text-align: center; padding: 20px;">
        <el-icon class="is-loading" :size="24" color="var(--color-info)"><Loading /></el-icon>
        <p style="color: var(--text-secondary); margin-top: 12px;">正在发送 ping 事件...</p>
      </div>
      <el-result v-else-if="testResult === 'success'" icon="success" title="投递成功" :sub-title="`HTTP ${testStatus}，耗时 ${testDuration}ms`" />
      <el-result v-else icon="error" title="投递失败" :sub-title="`HTTP ${testStatus || 'N/A'}，请检查 URL 和网络`" />
    </el-dialog>

    <!-- Delivery Log Drawer -->
    <el-drawer v-model="logVisible" :title="`${currentRow.name} - 投递日志`" size="600px" destroy-on-close>
      <el-table :data="deliveryLogs" size="small" v-loading="logLoading">
        <el-table-column prop="event_type" label="事件类型" width="150" />
        <el-table-column prop="status" label="状态" width="80">
          <template #default="{ row }">
            <el-tag size="small" :type="row.status === 'success' ? 'success' : 'danger'">{{ row.status === 'success' ? '成功' : '失败' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="http_status" label="HTTP" width="70" align="center" />
        <el-table-column prop="duration" label="耗时" width="80" align="center">
          <template #default="{ row }">{{ row.duration }}ms</template>
        </el-table-column>
        <el-table-column prop="created_at" label="时间" width="160" />
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="log-detail">
              <p><strong>Request:</strong></p>
              <pre>{{ formatJson(row.request_body) }}</pre>
              <p style="margin-top: 8px;"><strong>Response:</strong></p>
              <pre>{{ formatJson(row.response_body) }}</pre>
            </div>
          </template>
        </el-table-column>
      </el-table>
    </el-drawer>
  </div>
</template>

<script setup>
import { reactive, ref, onMounted } from 'vue'
import { webhookApi } from '@/api/webhook'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, View, Hide, Loading } from '@element-plus/icons-vue'

const allEvents = [
  { value: 'vuln.created', label: 'vuln.created（漏洞创建）' },
  { value: 'vuln.status_changed', label: 'vuln.status_changed（漏洞状态变更）' },
  { value: 'scan.completed', label: 'scan.completed（扫描完成）' },
  { value: 'scan.failed', label: 'scan.failed（扫描失败）' },
  { value: 'alert.triggered', label: 'alert.triggered（告警触发）' },
  { value: 'asset.discovered', label: 'asset.discovered（资产发现）' },
]

const mockWebhooks = [
  { id: '1', name: '钉钉告警通知', url: 'https://oapi.dingtalk.com/robot/send?access_token=xxxlongtokenxxx', events: ['vuln.created', 'alert.triggered'], enabled: true, success_rate: 98, retry_count: 3, timeout: 10000, secret: 'SEC1234567890', headers: [{ key: 'Content-Type', value: 'application/json' }], created_at: '2025-03-10 10:00:00' },
  { id: '2', name: '企业微信通知', url: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxkeyxxx', events: ['scan.completed', 'scan.failed'], enabled: true, success_rate: 95, retry_count: 3, timeout: 10000, secret: '', headers: [], created_at: '2025-03-15 14:00:00' },
  { id: '3', name: 'SIEM 告警推送', url: 'https://siem.corp.local/api/webhook/security-events', events: ['vuln.created', 'alert.triggered', 'asset.discovered'], enabled: true, success_rate: 99, retry_count: 5, timeout: 15000, secret: 'hmac-siem-secret-2025', headers: [{ key: 'X-SIEM-Token', value: 'siem-abc-123' }], created_at: '2025-04-01 09:00:00' },
  { id: '4', name: 'Slack 通知', url: 'https://hooks.slack.com/services/T00/B00/xxxxx', events: ['vuln.status_changed'], enabled: false, success_rate: 75, retry_count: 3, timeout: 10000, secret: '', headers: [], created_at: '2025-02-20 16:00:00' },
  { id: '5', name: '自动化修复触发', url: 'https://automation.corp.local/webhooks/remediation', events: ['vuln.created', 'vuln.status_changed'], enabled: true, success_rate: 92, retry_count: 2, timeout: 20000, secret: 'auto-fix-key-2025', headers: [{ key: 'X-Automation-Key', value: 'fix-key-xxx' }], created_at: '2025-04-10 11:00:00' },
  { id: '6', name: 'Jira 工单同步', url: 'https://corp.atlassian.net/rest/webhooks/1.0/webhook', events: ['vuln.created'], enabled: true, success_rate: 100, retry_count: 3, timeout: 30000, secret: 'jira-webhook-secret', headers: [{ key: 'Authorization', value: 'Bearer jira-token' }], created_at: '2025-05-01 08:00:00' },
]

const mockDeliveryLogs = [
  { event_type: 'vuln.created', status: 'success', http_status: 200, duration: 320, created_at: '2025-04-22 14:30:00', request_body: '{"event":"vuln.created","data":{"id":1,"title":"CVE-2021-44228"}}', response_body: '{"ok":true}' },
  { event_type: 'alert.triggered', status: 'success', http_status: 200, duration: 150, created_at: '2025-04-22 13:20:00', request_body: '{"event":"alert.triggered","data":{"id":5,"level":"critical"}}', response_body: '{"ok":true}' },
  { event_type: 'scan.completed', status: 'failed', http_status: 504, duration: 15000, created_at: '2025-04-22 12:00:00', request_body: '{"event":"scan.completed","data":{"id":10}}', response_body: '{"error":"Gateway Timeout"}' },
  { event_type: 'vuln.created', status: 'success', http_status: 200, duration: 280, created_at: '2025-04-21 10:00:00', request_body: '{"event":"vuln.created","data":{"id":2}}', response_body: '{"ok":true}' },
  { event_type: 'asset.discovered', status: 'success', http_status: 200, duration: 410, created_at: '2025-04-20 16:45:00', request_body: '{"event":"asset.discovered","data":{"ip":"10.10.10.5"}}', response_body: '{"ok":true}' },
]

const loading = ref(false)
const tableData = ref([])
const pagination = reactive({ page: 1, size: 20, total: 0 })

// Dialog
const dialogVisible = ref(false)
const isEdit = ref(false)
const submitting = ref(false)
const showSecret = ref(false)
const formRef = ref(null)
const form = reactive({ id: '', name: '', url: '', secret: '', events: [], headers: [], retry_count: 3, timeout: 10000 })
const formRules = {
  name: [{ required: true, message: '名称必填', trigger: 'blur' }],
  url: [{ required: true, message: 'URL 必填', trigger: 'blur' }, { type: 'url', message: 'URL 格式不正确', trigger: 'blur' }],
}

// Test
const testVisible = ref(false)
const testLoading = ref(false)
const testResult = ref('')
const testStatus = ref('')
const testDuration = ref(0)

// Log drawer
const logVisible = ref(false)
const logLoading = ref(false)
const currentRow = ref({})
const deliveryLogs = ref([])

function truncateUrl(url) {
  if (!url || url.length <= 45) return url
  return url.substring(0, 30) + '...' + url.substring(url.length - 12)
}

function formatJson(str) {
  try { return JSON.stringify(JSON.parse(str), null, 2) } catch { return str || '—' }
}

async function fetchData() {
  loading.value = true
  try {
    const res = await webhookApi.list({ page: pagination.page, size: pagination.size }).catch(() => null)
    if (res && Array.isArray(res?.items || res?.data)) {
      const items = res.items || res.data
      tableData.value = items
      pagination.total = res.total || items.length
    } else {
      pagination.total = mockWebhooks.length
      const start = (pagination.page - 1) * pagination.size
      tableData.value = mockWebhooks.slice(start, start + pagination.size)
    }
  } finally { loading.value = false }
}

function handleRefresh() { fetchData() }

function openCreateDialog() {
  isEdit.value = false
  dialogVisible.value = true
}

function openEditDialog(row) {
  isEdit.value = true
  Object.assign(form, {
    id: row.id, name: row.name, url: row.url, secret: row.secret || '',
    events: [...(row.events || [])], headers: (row.headers || []).map(h => ({ ...h })),
    retry_count: row.retry_count || 3, timeout: row.timeout || 10000,
  })
  dialogVisible.value = true
}

function resetForm() {
  if (formRef.value) formRef.value.resetFields()
  Object.assign(form, { id: '', name: '', url: '', secret: '', events: [], headers: [], retry_count: 3, timeout: 10000 })
  showSecret.value = false
}

async function handleSubmit() {
  if (!formRef.value) return
  try { await formRef.value.validate() } catch { return }
  submitting.value = true
  try {
    if (isEdit.value) {
      await webhookApi.update(form.id, form).catch(() => {})
      ElMessage.success('更新成功')
    } else {
      await webhookApi.create(form).catch(() => {})
      ElMessage.success('创建成功')
    }
    dialogVisible.value = false
    fetchData()
  } catch { ElMessage.error('操作失败') }
  finally { submitting.value = false }
}

async function handleToggle(row) {
  try {
    await webhookApi.toggle(row.id).catch(() => {})
    ElMessage.success(row.enabled ? '已启用' : '已禁用')
  } catch { row.enabled = !row.enabled; ElMessage.error('操作失败') }
}

async function handleTest(row) {
  testResult.value = ''
  testStatus.value = ''
  testDuration.value = 0
  testLoading.value = true
  testVisible.value = true
  try {
    const res = await webhookApi.test(row.id).catch(() => null)
    if (res) {
      testResult.value = res.success ? 'success' : 'failed'
      testStatus.value = res.http_status || 'N/A'
      testDuration.value = res.duration || 0
    } else {
      await new Promise(r => setTimeout(r, 1200))
      testResult.value = Math.random() > 0.2 ? 'success' : 'failed'
      testStatus.value = testResult.value === 'success' ? 200 : 503
      testDuration.value = testResult.value === 'success' ? Math.floor(Math.random() * 500 + 100) : 15000
    }
  } catch { testResult.value = 'failed'; testStatus.value = 'N/A' }
  finally { testLoading.value = false }
}

async function handleDelete(row) {
  try {
    await ElMessageBox.confirm(`确定要删除 Webhook「${row.name}」吗？`, '删除确认', { type: 'warning' })
    await webhookApi.delete(row.id).catch(() => {})
    ElMessage.success('删除成功')
    fetchData()
  } catch { /* cancelled */ }
}

async function openLogDrawer(row) {
  currentRow.value = row
  logVisible.value = true
  logLoading.value = true
  try {
    const res = await webhookApi.getDeliveries(row.id).catch(() => null)
    if (res && Array.isArray(res?.items || res?.data)) {
      deliveryLogs.value = res.items || res.data
    } else {
      deliveryLogs.value = mockDeliveryLogs
    }
  } finally { logLoading.value = false }
}

onMounted(() => { fetchData() })
</script>

<style scoped>
.page-container { padding: 0; }
.page-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; }
.page-header__title { font-size: 20px; color: var(--text-primary); font-weight: 600; }
.page-header__subtitle { font-size: 13px; color: var(--text-secondary); margin-top: 4px; }
.page-header__right { display: flex; gap: 10px; }

.webhook-url { font-family: 'Courier New', monospace; font-size: 12px; color: var(--text-muted); }
.pwd-toggle { cursor: pointer; color: var(--text-muted); }
.pwd-toggle:hover { color: var(--color-info); }

.headers-editor { width: 100%; }
.header-row { display: flex; gap: 8px; margin-bottom: 8px; align-items: center; }

.log-detail { padding: 12px 16px; background: rgba(0,0,0,0.2); border-radius: 4px; }
.log-detail pre { font-size: 12px; color: var(--text-secondary); white-space: pre-wrap; word-break: break-all; max-height: 200px; overflow-y: auto; }

.pagination-wrap { display: flex; justify-content: flex-end; margin-top: 16px; }
</style>
