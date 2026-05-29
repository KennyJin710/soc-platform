<template>
  <div>
    <el-card class="soc-card">
      <template #header>
        <div class="toolbar">
          <div class="toolbar-left">
            <span class="page-title">扫描任务</span>
            <el-tag size="small" effect="plain" round>{{ total }} 项</el-tag>
          </div>
          <div class="toolbar-right">
            <!-- 自动刷新 -->
            <div class="auto-refresh">
              <el-select v-model="autoRefresh" size="small" style="width: 90px" @change="onRefreshChange">
                <el-option :value="0" label="关闭" />
                <el-option :value="5" label="5 秒" />
                <el-option :value="30" label="30 秒" />
                <el-option :value="60" label="1 分钟" />
              </el-select>
            </div>
            <el-button size="small" @click="loadTasks" :loading="loading">
              <el-icon><Refresh /></el-icon> 刷新
            </el-button>
            <el-button type="primary" size="small" @click="showCreateDialog=true"><el-icon><Plus /></el-icon> 创建任务</el-button>
            <el-button type="warning" size="small" @click="showBatchDialog=true"><el-icon><Upload /></el-icon> 批量扫描</el-button>
            <el-button v-if="selectedIds.length" type="danger" size="small" @click="batchDelete">
              <el-icon><Delete /></el-icon> 批量删除 ({{ selectedIds.length }})
            </el-button>
          </div>
        </div>
      </template>

      <el-table ref="tableRef" :data="tasks" v-loading="loading" size="default" @selection-change="onSelectionChange">
        <el-table-column type="selection" width="45" />
        <el-table-column prop="name" label="任务名称" min-width="160" show-overflow-tooltip />
        <el-table-column prop="target" label="扫描目标" min-width="160" show-overflow-tooltip />
        <el-table-column label="类型" width="100">
          <template #default="{ row }">{{ scanTypeLabel(row.scan_type) }}</template>
        </el-table-column>
        <el-table-column label="引擎" width="90" prop="engine" />
        <el-table-column label="失败原因" width="180" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.status === 'failed' && row.error" style="color:var(--color-danger);font-size:12px">{{ row.error }}</span>
            <span v-else-if="row.status === 'completed' && (!row.result_summary || Object.keys(row.result_summary).length === 0)" style="color:var(--text-muted);font-size:12px">无数据</span>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="100" align="center">
          <template #default="{ row }">
            <el-tag :type="taskStatusType(row.status)" size="small" round effect="plain">
              {{ taskStatusLabel(row.status) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="进度" width="140">
          <template #default="{ row }">
            <el-progress
              :percentage="row.progress || 0"
              :stroke-width="6"
              :color="progressColor(row)"
              :indeterminate="row.status === 'running' && row.progress === 0"
            />
          </template>
        </el-table-column>
        <el-table-column label="创建时间" width="170" prop="created_at" />
        <el-table-column label="评分" width="80" align="center">
          <template #default="{ row }">
            <template v-if="row.status === 'completed'">
              <span v-if="row._score !== undefined" :style="{ color: scoreColor(row._score), fontWeight: 600 }">{{ row._score }}</span>
              <el-icon v-else style="color:var(--text-muted)"><Loading /></el-icon>
            </template>
            <span v-else style="color:var(--text-muted)">-</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="260" fixed="right">
          <template #default="{ row }">
            <el-button v-if="row.status==='pending'" type="success" link size="small" @click="startTask(row)">执行</el-button>
            <el-button v-if="row.status==='running'" type="warning" link size="small" @click="cancelTask(row)">取消</el-button>
            <el-button v-if="['completed','failed','cancelled'].includes(row.status)" type="primary" link size="small" @click="rerunTask(row)">重新执行</el-button>
            <el-button v-if="['completed','failed'].includes(row.status)" type="primary" link size="small" @click="viewResults(row.id)">结果</el-button>
            <el-button v-if="['running','queued','pending'].includes(row.status)" type="info" link size="small" @click="showLogs(row)">日志</el-button>
            <el-dropdown trigger="click" @command="(cmd) => exportResults(row, cmd)">
              <el-button type="info" link size="small">导出 <el-icon><ArrowDown /></el-icon></el-button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item command="csv">CSV</el-dropdown-item>
                  <el-dropdown-item command="html">HTML</el-dropdown-item>
                  <el-dropdown-item command="pdf">PDF</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
            <el-button type="danger" link size="small" @click="deleteTask(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div style="display:flex;justify-content:center;margin-top:16px">
        <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="loadTasks" />
      </div>
    </el-card>

    <!-- 创建任务对话框 -->
    <el-dialog v-model="showCreateDialog" title="创建扫描任务" width="520px">
      <el-form :model="form" label-width="100px">
        <el-form-item label="任务名称" required><el-input v-model="form.name" placeholder="如：周度漏洞扫描" /></el-form-item>
        <el-form-item label="扫描目标" required>
          <el-input v-model="form.targets" placeholder="IP/域名/CIDR/URL，逗号分隔" @blur="onTargetChange" />
        </el-form-item>
        <el-form-item label="目标类型" v-if="targetType">
          <el-tag :type="targetTypeTag" size="small">{{ targetTypeLabel }}</el-tag>
          <span style="margin-left:8px;font-size:12px;color:var(--text-muted)">引擎已自动筛选</span>
        </el-form-item>
        <el-form-item label="扫描引擎" required>
          <el-select v-model="form.engine" style="width:100%">
            <el-option v-for="e in filteredEngines" :key="e.id" :label="e.name" :value="e.id">
              <span>{{ e.name }}</span>
              <span v-if="!e.available" style="color:var(--text-muted);font-size:12px;margin-left:4px">[不可用]</span>
            </el-option>
          </el-select>
        </el-form-item>
        <el-form-item label="扫描类型" required>
          <el-select v-model="form.scan_type" style="width:100%" @change="onTypeChange">
            <el-option label="快速扫描" value="quick" />
            <el-option label="全端口扫描" value="full" />
            <el-option label="敏感端口扫描" value="sensitive" />
            <el-option label="服务识别" value="service" />
            <el-option label="Web 漏洞扫描" value="web" />
            <el-option label="综合评估" value="assessment" />
          </el-select>
        </el-form-item>
        <el-form-item label="端口范围"><el-input v-model="form.ports" placeholder="如：22,80,443,3306 或 1-65535" /></el-form-item>
        <el-form-item label="排除端口">
          <el-input v-model="form.exclude_ports" placeholder="白名单端口，如：22,3306,6379 将跳过扫描">
            <template #prepend><el-icon><Warning /></el-icon></template>
          </el-input>
          <div style="font-size:12px;color:var(--text-muted);margin-top:4px">企业必需端口可在此排除，避免误报</div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreateDialog=false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="createTask">创建</el-button>
      </template>
    </el-dialog>

    <!-- 批量扫描对话框 -->
    <el-dialog v-model="showBatchDialog" title="批量扫描" width="560px">
      <el-form :model="batchForm" label-width="100px">
        <el-form-item label="任务名称" required><el-input v-model="batchForm.name" placeholder="如：批量域名扫描" /></el-form-item>
        <el-form-item label="扫描引擎" required>
          <el-select v-model="batchForm.engine" style="width:100%">
            <el-option v-for="e in engines" :key="e.id" :label="e.name" :value="e.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描目标" required>
          <el-input v-model="batchForm.targets" type="textarea" :rows="5" placeholder="支持多个目标，换行、逗号或空格分隔：&#10;example.com&#10;test.com&#10;192.168.1.0/24" />
        </el-form-item>
        <el-form-item label="端口范围"><el-input v-model="batchForm.ports" placeholder="如：80,443,8080" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showBatchDialog=false">取消</el-button>
        <el-button type="warning" :loading="submitting" @click="createBatchTask">批量创建</el-button>
      </template>
    </el-dialog>

    <!-- 扫描结果对话框 -->
    <el-dialog v-model="showResultsDialog" title="扫描结果" width="90%" top="5vh">
      <el-table :data="results" max-height="65vh" size="small">
        <el-table-column prop="ip" label="IP" width="140" />
        <el-table-column prop="port" label="端口" width="80">
          <template #default="{ row }">
            <span>{{ row.port === 0 || row.port === '0' ? (row.protocol === 'tls' ? 'TLS' : 'HTTP') : row.port }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="protocol" label="协议" width="70" />
        <el-table-column prop="state" label="状态" width="80">
          <template #default="{ row }">
            <span :style="{ color: row.state === 'open' ? 'var(--color-danger)' : row.state === 'filtered' ? 'var(--text-muted)' : 'var(--color-success)' }">{{ row.state }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="service" label="服务" width="100" />
        <el-table-column prop="version" label="版本" min-width="150" show-overflow-tooltip />
        <el-table-column prop="script_output" label="附加信息" min-width="200" show-overflow-tooltip />
      </el-table>
    </el-dialog>

    <!-- 扫描日志对话框 -->
    <el-dialog v-model="showLogsDialog" title="执行日志" width="700px" top="8vh">
      <template #header>
        <div style="display:flex;align-items:center;justify-content:space-between">
          <span>执行日志 — {{ logTaskName }}</span>
          <el-button size="small" @click="refreshLogs" :loading="logsLoading">
            <el-icon><Refresh /></el-icon> 刷新
          </el-button>
        </div>
      </template>
      <div class="log-container" ref="logContainerRef">
        <div v-if="!logs.length && !logsLoading" class="log-empty">
          <el-icon :size="32" color="var(--text-muted)"><Document /></el-icon>
          <p>暂无日志</p>
          <p style="font-size:12px">任务启动后将自动记录执行日志</p>
        </div>
        <div v-for="(log, idx) in logs" :key="idx" class="log-line" :class="'log-' + log.level">
          <span class="log-time">{{ formatLogTime(log.time) }}</span>
          <span class="log-level" :class="'log-level-' + log.level">{{ log.level }}</span>
          <span class="log-msg">{{ log.message }}</span>
        </div>
      </div>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted, nextTick } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { scanApi } from '../api/scans'
import { reportApi } from '../api/index'
import dayjs from 'dayjs'

const tasks = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const engines = ref([])
const showCreateDialog = ref(false)
const showBatchDialog = ref(false)
const showResultsDialog = ref(false)
const submitting = ref(false)
const results = ref([])
const form = ref({ name: '', scan_type: 'quick', engine: 'nmap', targets: '', ports: '', exclude_ports: '' })
const batchForm = ref({ name: '', engine: 'nmap', targets: '', ports: '' })
const targetType = ref('')  // P0-1: 检测到的目标类型
const selectedIds = ref([])
const tableRef = ref(null)

function onSelectionChange(rows) { selectedIds.value = rows.map(r => r.id) }

async function batchDelete() {
  try {
    await ElMessageBox.confirm(`确认删除选中的 ${selectedIds.value.length} 个扫描任务？`, '批量删除')
    const { data } = await scanApi.batchDelete(selectedIds.value)
    ElMessage.success(`成功删除 ${data.deleted} 个任务`)
    selectedIds.value = []
    loadTasks()
  } catch (e) { if (e !== 'cancel') ElMessage.error(e.response?.data?.detail || '批量删除失败') }
}

// 自动刷新
const autoRefresh = ref(5)
let refreshTimer = null

// 日志
const showLogsDialog = ref(false)
const logs = ref([])
const logsLoading = ref(false)
const logTaskId = ref('')
const logTaskName = ref('')
const logContainerRef = ref(null)

function scanTypeLabel(t) { return { quick: '快速', full: '全端口', sensitive: '敏感端口', service: '服务识别', web: 'Web', assessment: '综合' }[t] || t || '-' }
function taskStatusLabel(s) { return { pending: '待执行', queued: '排队中', running: '运行中', completed: '已完成', failed: '失败', cancelled: '已取消' }[s] || s }
function taskStatusType(s) { return { pending: 'info', queued: 'warning', running: '', completed: 'success', failed: 'danger', cancelled: 'info' }[s] || 'info' }
function progressColor(row) {
  if (row.status === 'completed') return 'var(--color-success)'
  if (row.status === 'failed') return 'var(--color-danger)'
  return 'var(--color-primary)'
}
function onTypeChange() {
  if (form.value.scan_type === 'full') form.value.ports = '1-65535'
  if (form.value.scan_type === 'sensitive') form.value.ports = ''
  // scan_type → engine 联动：选 Web/综合时自动切换引擎
  const typeEngineMap = { web: 'web', assessment: 'nmap', quick: 'nmap', full: 'nmap', sensitive: 'nmap', service: 'nmap' }
  const suggested = typeEngineMap[form.value.scan_type]
  if (suggested && filteredEngines.value.find(e => e.id === suggested)) {
    form.value.engine = suggested
  }
}
function formatLogTime(t) { return t ? dayjs(t).format('HH:mm:ss') : '' }

// P0-1: 目标类型检测 + 引擎智能过滤
const targetTypeLabel = computed(() => ({ ip: 'IP 地址', cidr: 'IP 网段', domain: '域名', url: 'URL 地址' }[targetType.value] || ''))
const targetTypeTag = computed(() => ({ ip: '', cidr: 'success', domain: 'warning', url: 'info' }[targetType.value] || ''))
const filteredEngines = computed(() => {
  if (!targetType.value) return engines.value
  const typeMap = { ip: ['network', 'vulnerability', 'authenticated'], cidr: ['network', 'vulnerability', 'authenticated'], domain: ['network', 'web', 'vulnerability'], url: ['web', 'vulnerability', 'injection'] }
  const allowed = typeMap[targetType.value] || []
  return engines.value.filter(e => allowed.includes(e.type))
})

function detectTargetType(target) {
  if (!target) return ''
  const t = target.trim().split(',')[0].trim().split(/\s+/)[0]
  if (/^https?:\/\//i.test(t)) return 'url'
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(t)) return 'cidr'
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(t)) return 'ip'
  return 'domain'
}

function onTargetChange() {
  const detected = detectTargetType(form.value.targets)
  targetType.value = detected
  // 自动切换到推荐引擎
  if (detected && filteredEngines.value.length > 0) {
    const available = filteredEngines.value.filter(e => e.available)
    if (available.length > 0 && !filteredEngines.value.find(e => e.id === form.value.engine)) {
      form.value.engine = available[0].id
    } else if (!filteredEngines.value.find(e => e.id === form.value.engine)) {
      form.value.engine = filteredEngines.value[0].id
    }
  }
}

// ── 加载任务 ──
async function loadEngines(target) {
  try {
    const params = target ? { target } : {}
    const resp = await scanApi.engines(params)
    if (target && resp.data) {
      engines.value = resp.data.all || []
    } else {
      engines.value = resp.data || []
    }
  } catch {}
}

async function loadTasks() {
  loading.value = true
  const _saved = new Set(selectedIds.value)  // 保存选中状态
  try {
    const resp = await scanApi.list({ page: page.value, page_size: pageSize.value })
    tasks.value = resp.data?.items || resp.data || []
    total.value = resp.data?.total || 0
    // P1-5: 自动加载已完成任务的评分
    for (const t of tasks.value) {
      if (t.status === 'completed') loadScore(t)
    }
    // 自动刷新时恢复选中状态
    await nextTick()
    if (tableRef.value && _saved.size) {
      tasks.value.forEach(row => {
        if (_saved.has(row.id)) tableRef.value.toggleRowSelection(row, true)
      })
    }
  } catch { ElMessage.error('加载失败') } finally { loading.value = false }
}

async function loadScore(task) {
  try {
    const resp = await scanApi.score(task.id)
    if (resp.data) {
      task._score = resp.data.overall_score
      task._risk_level = resp.data.risk_level
      task._stats = resp.data.statistics
    }
  } catch {}
}

function scoreColor(score) {
  if (score >= 80) return 'var(--color-success)'
  if (score >= 60) return 'var(--color-warning)'
  return 'var(--color-danger)'
}

// ── 自动刷新 ──
function onRefreshChange(val) {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null }
  if (val > 0) {
    refreshTimer = setInterval(loadTasks, val * 1000)
  }
}

// ── 任务操作 ──
async function createTask() {
  submitting.value = true
  try {
    await scanApi.create({
      name: form.value.name, scan_type: form.value.scan_type,
      engine: form.value.engine, target: form.value.targets, ports: form.value.ports,
      exclude_ports: form.value.exclude_ports,
    })
    ElMessage.success('创建成功'); showCreateDialog.value = false
    form.value = { name: '', scan_type: 'quick', engine: 'nmap', targets: '', ports: '', exclude_ports: '' }
    targetType.value = ''
    loadTasks()
  } catch (e) { ElMessage.error(e.response?.data?.detail || '创建失败') } finally { submitting.value = false }
}

async function createBatchTask() {
  submitting.value = true
  try {
    const resp = await scanApi.batch({
      name: batchForm.value.name, engine: batchForm.value.engine,
      target: batchForm.value.targets, ports: batchForm.value.ports,
    })
    const count = resp.data?.total || 0
    ElMessage.success(`成功创建 ${count} 个扫描任务`)
    showBatchDialog.value = false
    batchForm.value = { name: '', engine: 'nmap', targets: '', ports: '' }
    loadTasks()
  } catch (e) { ElMessage.error(e.response?.data?.detail || '批量创建失败') } finally { submitting.value = false }
}

async function startTask(row) {
  try { await scanApi.start(row.id); ElMessage.success('扫描已启动'); loadTasks() } catch (e) { ElMessage.error(e.response?.data?.detail || '启动失败') }
}

async function cancelTask(row) {
  try { await scanApi.cancel(row.id); ElMessage.success('扫描已取消'); loadTasks() } catch (e) { ElMessage.error(e.response?.data?.detail || '取消失败') }
}

async function rerunTask(row) {
  try {
    await ElMessageBox.confirm(`确认重新执行「${row.name}」？将创建新任务并自动启动。`, '重新执行', { confirmButtonText: '确认', cancelButtonText: '取消', type: 'info' })
    const resp = await scanApi.rerun(row.id)
    ElMessage.success('已创建新任务并启动')
    loadTasks()
  } catch (e) { if (e !== 'cancel') ElMessage.error(e.response?.data?.detail || '重新执行失败') }
}

async function deleteTask(row) {
  try { await ElMessageBox.confirm('确认删除？', '删除扫描任务'); await scanApi.delete(row.id); ElMessage.success('已删除'); loadTasks() } catch (e) { if (e !== 'cancel') ElMessage.error(e.response?.data?.detail || '删除失败') }
}

// ── 结果/导出 ──
async function viewResults(taskId) {
  showResultsDialog.value = true
  try {
    const resp = await scanApi.results(taskId, { page_size: 100 })
    results.value = resp.data?.items || []
  } catch { results.value = [] }
}

async function exportResults(row, format = 'csv') {
  try {
    const resp = await scanApi.results(row.id, { page_size: 100, page: 1 })
    let items = resp.data.items || []
    const t = resp.data.total || 0
    for (let p = 2; p <= Math.ceil(t / 100); p++) {
      const r = await scanApi.results(row.id, { page_size: 100, page: p })
      items = items.concat(r.data.items || [])
    }
    if (!items.length) { ElMessage.warning('无结果可导出'); return }
    const date = new Date().toISOString().slice(0, 10)
    const filename = `scan_${row.name}_${date}`
    const esc = s => (s || '-').toString().replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
    const portLabel = r => r.port === 0 || r.port === '0' ? (r.protocol === 'tls' ? 'TLS' : 'HTTP') : (r.port || '-')

    if (format === 'csv') {
      const csvHeaders = ['目标IP', '端口', '协议', '状态', '服务', '版本', '附加信息']
      let csv = '\uFEFF' + csvHeaders.join(',') + '\n'
      for (const r of items) csv += [r.ip, portLabel(r), r.protocol, r.state, r.service, r.version, r.script_output].map(c => `"${(c||'').toString().replace(/"/g, '""')}"`).join(',') + '\n'
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a'); a.href = url; a.download = `${filename}.csv`; a.click(); URL.revokeObjectURL(url)
      ElMessage.success(`已导出 CSV (${items.length} 条)`)
    } else if (format === 'html') {
      const sevColors = { critical: '#dc3545', high: '#e67e22', medium: '#f0ad4e', low: '#28a745', info: '#17a2b8' }
      const sevLabels = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' }
      const sevEmoji = { critical: '🔴', high: '🟠', medium: '🟡', low: '🟢', info: '🔵' }
      const sevCounts = {}
      items.forEach(r => { const s = (r.severity || 'info').toLowerCase(); sevCounts[s] = (sevCounts[s] || 0) + 1 })
      const sevOrder = ['critical', 'high', 'medium', 'low', 'info']
      const riskLevel = sevCounts.critical || sevCounts.high ? '🔴 高风险' : sevCounts.medium ? '🟡 中风险' : '🟢 低风险'
      const uniqueHosts = [...new Set(items.map(r => r.ip || r.host || '-'))]
      const openPorts = [...new Set(items.filter(r => (r.state||'').toLowerCase()==='open').map(r => `${r.ip}:${portLabel(r)}`))]
      const uniqueServices = [...new Set(items.filter(r => r.service).map(r => r.service))]
      const closedPorts = items.filter(r => (r.state||'').toLowerCase()==='closed').length
      const filteredPorts = items.filter(r => (r.state||'').toLowerCase()==='filtered').length
      const portTableRows = items.map((r, idx) => {
        const bg = idx % 2 ? '#f8f9fa' : '#fff'
        const st = (r.state||'').toLowerCase()
        const stateTag = st === 'open' ? '<span style="color:#dc3545;font-weight:600">open</span>' : st === 'filtered' ? '<span style="color:#6c757d">filtered</span>' : '<span style="color:#28a745">closed</span>'
        return `<tr style="background:${bg}"><td>${esc(r.ip||r.host)}</td><td>${portLabel(r)}</td><td>${r.protocol||'-'}</td><td>${stateTag}</td><td>${esc(r.service||'-')}</td><td>${esc((r.version||'-').substring(0,50))}</td><td style="font-size:11px;color:#6c757d;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc((r.script_output||'').substring(0,100))}</td></tr>`
      }).join('')
      const portSummary = uniqueHosts.map(h => {
        const hostItems = items.filter(r => (r.ip||r.host) === h)
        const open = hostItems.filter(r => (r.state||'').toLowerCase()==='open')
        const services = [...new Set(open.map(r => r.service||'-'))]
        return `<tr><td style="font-weight:500">${esc(h)}</td><td>${hostItems.length}</td><td><span style="color:#dc3545;font-weight:600">${open.length}</span></td><td>${services.slice(0,4).map(s=>'<span style="display:inline-block;padding:1px 6px;margin:1px;background:#e9ecef;border-radius:3px;font-size:11px">'+esc(s)+'</span>').join('')}${services.length>4?'<span style="font-size:11px;color:#6c757d"> +'+(services.length-4)+'</span>':''}</td></tr>`
      }).join('')
      const sevDetails = sevOrder.filter(s => sevCounts[s] > 0).map(s => {
        const svItems = items.filter(r => (r.severity||'info').toLowerCase() === s)
        const rows = svItems.map((r, idx) => {
          const bg = idx % 2 ? '#f8f9fa' : '#fff'
          return `<tr style="background:${bg}"><td>${idx+1}</td><td>${esc(r.ip||r.host)}</td><td style="max-width:200px">${esc((r.name||r.title||r.finding_type||'-').substring(0,60))}</td><td style="max-width:300px;font-size:11px">${esc((r.description||r.script_output||'-').substring(0,80))}</td></tr>`
        }).join('')
        return `<div class="sev-block"><h4 style="color:${sevColors[s]}">${sevEmoji[s]||''} ${sevLabels[s]} (${sevCounts[s]})</h4><table class="detail-tbl"><thead><tr><th>#</th><th>主机</th><th>名称</th><th>描述</th></tr></thead><tbody>${rows}</tbody></table></div>`
      }).join('')
      const riskRows = [
        { cat: '网络层', items: openPorts.length > 10 ? 'open' : openPorts.length <= 3 ? 'closed' : 'open', desc: openPorts.length + ' 个端口开放' },
        { cat: '应用层', items: sevCounts.critical ? 'open' : sevCounts.high ? 'partial' : 'closed', desc: (sevCounts.critical||0) + ' 严重 / ' + (sevCounts.high||0) + ' 高危' },
      ].map(r => {
        const color = r.items === 'open' ? '#dc3545' : r.items === 'partial' ? '#f0ad4e' : '#28a745'
        const label = r.items === 'open' ? '🔴' : r.items === 'partial' ? '🟡' : '🟢'
        return `<tr><td>${r.cat}</td><td style="color:${color};font-weight:600">${label} ${r.items}</td><td>${r.desc}</td></tr>`
      }).join('')
      const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>安全评估报告 — ${esc(row.name)}</title>
<style>@page{size:A4;margin:18mm 20mm}*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,'Microsoft YaHei','PingFang SC',sans-serif;color:#212529;background:#fff;line-height:1.6}.page{max-width:800px;margin:0 auto}.cover{background:linear-gradient(135deg,#1a1a2e,#16213e 50%,#0f3460);color:#fff;padding:50px 40px;text-align:center;page-break-after:always}.cover h1{font-size:26px;font-weight:700;margin-bottom:6px;letter-spacing:2px}.cover .badge{display:inline-block;padding:4px 14px;background:rgba(255,255,255,.12);border-radius:20px;font-size:12px;color:rgba(255,255,255,.8);margin-bottom:24px}.cover .meta{display:inline-flex;flex-wrap:wrap;gap:30px;text-align:left;margin-top:16px}.cover .meta-item{font-size:13px;color:rgba(255,255,255,.9)}.cover .meta-item span{display:block;color:rgba(255,255,255,.5);font-size:11px;margin-bottom:2px}.section{padding:24px 40px;border-bottom:1px solid #eee}.section-title{font-size:15px;font-weight:700;color:#1a1a2e;margin-bottom:16px;padding-bottom:6px;border-left:4px solid #0f3460;padding-left:12px}.overview-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin-bottom:16px}.ov-card{background:#f8f9fa;border-radius:8px;padding:14px 10px;text-align:center;border:1px solid #e9ecef}.ov-card .val{font-size:24px;font-weight:700;color:#0f3460}.ov-card .lbl{font-size:11px;color:#6c757d;margin-top:2px}table{width:100%;border-collapse:collapse;font-size:12px}th{background:#f8f9fa;padding:8px 10px;text-align:left;font-weight:600;color:#495077;border-bottom:2px solid #dee2e6;font-size:11px}td{padding:7px 10px;border-bottom:1px solid #eee;vertical-align:top}tr:hover{background:#f1f3f5!important}.sev-block{margin-top:16px}.sev-block h4{font-size:13px;margin-bottom:8px}.detail-tbl{margin-top:10px;font-size:11px}.detail-tbl th{font-size:10px}.detail-tbl td{font-size:11px;padding:5px 8px}.footer{padding:16px 40px;color:#adb5bd;font-size:11px;text-align:center}@media print{body{-webkit-print-color-adjust:exact;print-color-adjust:exact}}</style></head><body>
<div class="page"><div class="cover"><h1>🔒 安全评估报告</h1><div class="badge">${esc(row.name)}（${date}）</div><div class="meta"><div class="meta-item"><span>扫描目标</span>${esc(row.target||'-')}</div><div class="meta-item"><span>引擎</span>${esc(row.engine||'-')}</div><div class="meta-item"><span>日期</span>${date}</div><div class="meta-item"><span>风险</span>${riskLevel}</div></div></div>
<div class="section"><div class="section-title">一、概览</div><div class="overview-grid"><div class="ov-card"><div class="val">${uniqueHosts.length}</div><div class="lbl">主机</div></div><div class="ov-card"><div class="val">${items.length}</div><div class="lbl">发现</div></div><div class="ov-card"><div class="val" style="color:#dc3545">${openPorts.length}</div><div class="lbl">开放端口</div></div><div class="ov-card"><div class="val" style="color:#e67e22">${uniqueServices.length}</div><div class="lbl">服务</div></div></div></div>
<div class="section"><div class="section-title">二、主机端口</div><table><thead><tr><th>主机</th><th>探测</th><th>开放</th><th>服务</th></tr></thead><tbody>${portSummary}</tbody></table></div>
<div class="section"><div class="section-title">三、端口明细</div><table><thead><tr><th>IP</th><th>端口</th><th>协议</th><th>状态</th><th>服务</th><th>版本</th><th>信息</th></tr></thead><tbody>${portTableRows}</tbody></table></div>
<div class="section"><div class="section-title">四、风险详情</div>${sevDetails || '<p style="color:#6c757d">未发现漏洞。</p>'}</div>
<div class="section"><div class="section-title">五、风险矩阵</div><table><thead><tr><th>类别</th><th>风险</th><th>说明</th></tr></thead><tbody>${riskRows}</tbody></table></div>
<div class="footer">Generated by SOC Platform © ${new Date().getFullYear()}</div></div></body></html>`
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a'); a.href = url; a.download = `${filename}.html`; a.click(); URL.revokeObjectURL(url)
      ElMessage.success(`已导出 HTML (${items.length} 条)`)
    } else {
      try {
        const resp = await reportApi.generate({ title: `Security Assessment - ${row.name}`, format: 'pdf', template: 'security_assessment', scan_task_id: row.id })
        const report = resp.data
        const dlResp = await reportApi.download(report.id)
        const blob = new Blob([dlResp.data], { type: 'application/pdf' })
        const url = URL.createObjectURL(blob)
        const a = document.createElement('a'); a.href = url; a.download = `${filename}.pdf`
        document.body.appendChild(a); a.click(); document.body.removeChild(a); URL.revokeObjectURL(url)
        ElMessage.success(`已导出 PDF (${items.length} 条)`)
      } catch (e) { ElMessage.error('PDF 生成失败: ' + e.message) }
    }
  } catch (e) { ElMessage.error(e.response?.data?.detail || '导出失败') }
}

// ── 日志 ──
async function showLogs(row) {
  logTaskId.value = row.id
  logTaskName.value = row.name
  showLogsDialog.value = true
  await refreshLogs()
}

async function refreshLogs() {
  if (!logTaskId.value) return
  logsLoading.value = true
  try {
    const resp = await scanApi.logs(logTaskId.value, { limit: 100 })
    logs.value = resp.data?.items || []
  } catch { logs.value = [] } finally { logsLoading.value = false }
  await nextTick()
  if (logContainerRef.value) {
    logContainerRef.value.scrollTop = logContainerRef.value.scrollHeight
  }
}

// ── 生命周期 ──
onMounted(async () => {
  await loadEngines()
  await loadTasks()
  onRefreshChange(autoRefresh.value)
})
onUnmounted(() => {
  if (refreshTimer) clearInterval(refreshTimer)
})
</script>

<style scoped>
.toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.toolbar-left {
  display: flex;
  align-items: center;
  gap: 10px;
}
.toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}

/* 日志 */
.log-container {
  background: var(--bg-base);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
  padding: 12px;
  max-height: 450px;
  overflow-y: auto;
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 1.6;
}
.log-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  padding: 40px 0;
  color: var(--text-muted);
}
.log-line {
  display: flex;
  gap: 10px;
  padding: 2px 0;
  border-radius: 2px;
}
.log-line:hover {
  background: var(--bg-hover);
}
.log-time {
  color: var(--text-muted);
  font-size: 12px;
  flex-shrink: 0;
  min-width: 60px;
}
.log-level {
  font-size: 11px;
  font-weight: 600;
  min-width: 40px;
  text-align: center;
  padding: 0 4px;
  border-radius: 3px;
}
.log-level-info { color: var(--color-primary); background: rgba(56, 189, 248, 0.1); }
.log-level-error { color: var(--color-danger); background: rgba(248, 113, 113, 0.1); }
.log-level-warning { color: var(--color-warning); background: rgba(251, 191, 36, 0.1); }
.log-msg {
  color: var(--text-secondary);
  word-break: break-all;
}
.log-error .log-msg { color: var(--color-danger); }
</style>
