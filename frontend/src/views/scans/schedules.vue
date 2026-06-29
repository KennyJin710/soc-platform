<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">⏰ 扫描计划</h2>
        <p class="page-header__subtitle">管理周期性扫描计划</p>
      </div>
      <div class="page-header__right">
        <el-button @click="handleRefresh" :icon="Refresh">刷新</el-button>
        <el-button type="primary" @click="openCreateDialog" :icon="Plus">创建计划</el-button>
      </div>
    </div>

    <!-- Filter Bar -->
    <div class="card search-bar">
      <el-form :inline="true" @submit.prevent="handleSearch">
        <el-form-item label="状态">
          <el-select v-model="statusFilter" placeholder="全部" style="width: 140px" @change="handleSearch">
            <el-option label="全部" value="all" />
            <el-option label="启用" value="enabled" />
            <el-option label="暂停" value="disabled" />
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
        <el-table-column prop="name" label="计划名称" min-width="180" show-overflow-tooltip />
        <el-table-column prop="template" label="关联模板" width="160">
          <template #default="{ row }">
            <el-tag size="small" effect="plain" type="info">{{ row.template }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="cron" label="Cron 表达式" width="150" show-overflow-tooltip>
          <template #default="{ row }">
            <code class="cron-code">{{ row.cron }}</code>
          </template>
        </el-table-column>
        <el-table-column prop="cronDesc" label="执行说明" width="170" />
        <el-table-column prop="nextRun" label="下次执行" width="170">
          <template #default="{ row }">
            <span :class="{ 'text-muted': row.nextRun === '-' }">{{ row.nextRun }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="enabled" label="状态" width="100" align="center">
          <template #default="{ row }">
            <el-switch
              v-model="row.enabled"
              @change="(val) => handleToggle(row, val)"
              active-color="var(--color-success)"
              inactive-color="var(--text-muted)"
            />
          </template>
        </el-table-column>
        <el-table-column prop="createdAt" label="创建时间" width="170" />
        <el-table-column label="操作" width="200" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openEditDialog(row)">编辑</el-button>
            <el-button link type="danger" size="small" @click="handleDelete(row)">删除</el-button>
            <el-button
              link type="success" size="small"
              :disabled="!row.enabled"
              @click="handleRunNow(row)"
            >立即执行</el-button>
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
    <el-dialog
      v-model="dialogVisible"
      :title="isEdit ? '编辑计划' : '创建计划'"
      width="560px"
      destroy-on-close
      @close="resetForm"
    >
      <el-form ref="formRef" :model="form" :rules="formRules" label-width="100px">
        <el-form-item label="计划名称" prop="name">
          <el-input v-model="form.name" placeholder="如 每日IDC全量扫描" />
        </el-form-item>
        <el-form-item label="关联模板" prop="template">
          <el-select v-model="form.template" placeholder="请选择扫描模板" style="width: 100%">
            <el-option
              v-for="t in templateOptions"
              :key="t.value"
              :label="t.label"
              :value="t.value"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="Cron 表达式" prop="cron">
          <el-input v-model="form.cron" placeholder="如 0 2 * * *" />
        </el-form-item>
        <el-form-item>
          <div v-if="cronDescription" class="cron-hint">
            <el-icon><InfoFilled /></el-icon>
            <span>{{ cronDescription }}</span>
          </div>
          <div v-else class="cron-hint cron-hint--muted">
            <el-icon><InfoFilled /></el-icon>
            <span>格式：分 时 日 月 周，例 "0 2 * * *" 表示每天凌晨2点</span>
          </div>
        </el-form-item>
        <el-form-item label="启用状态">
          <el-switch v-model="form.enabled" active-text="启用" inactive-text="暂停" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="handleSubmit">确定</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { reactive, ref, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Refresh, Search, InfoFilled } from '@element-plus/icons-vue'

const templateOptions = [
  { label: 'IDC Discovery', value: 'IDC Discovery' },
  { label: 'Full Assessment', value: 'Full Assessment' },
  { label: 'Store Assessment', value: 'Store Assessment' },
  { label: 'Quick Scan', value: 'Quick Scan' },
]

// --- Mock Data ---
const mockSchedules = ref([
  { id: 1, name: '每日IDC全量扫描', template: 'IDC Discovery', cron: '0 2 * * *', cronDesc: '每天凌晨 2:00', nextRun: '2026-05-26 02:00:00', enabled: true, createdAt: '2026-05-20' },
  { id: 2, name: '每周漏洞评估', template: 'Full Assessment', cron: '0 3 * * 1', cronDesc: '每周一凌晨 3:00', nextRun: '2026-05-26 03:00:00', enabled: true, createdAt: '2026-05-18' },
  { id: 3, name: '门店月度巡检', template: 'Store Assessment', cron: '0 1 1 * *', cronDesc: '每月1号凌晨 1:00', nextRun: '2026-06-01 01:00:00', enabled: true, createdAt: '2026-05-15' },
  { id: 4, name: '测试计划（已暂停）', template: 'Quick Scan', cron: '*/30 * * * *', cronDesc: '每30分钟', nextRun: '-', enabled: false, createdAt: '2026-05-10' },
  { id: 5, name: '办公网络周检', template: 'Full Assessment', cron: '0 4 * * 5', cronDesc: '每周五凌晨 4:00', nextRun: '2026-05-30 04:00:00', enabled: true, createdAt: '2026-05-08' },
  { id: 6, name: 'DMZ 区域巡检', template: 'IDC Discovery', cron: '0 0 1,15 * *', cronDesc: '每月1号和15号凌晨 0:00', nextRun: '2026-06-01 00:00:00', enabled: true, createdAt: '2026-05-05' },
])

// --- State ---
const loading = ref(false)
const tableData = ref([])
const statusFilter = ref('all')
const pagination = reactive({ page: 1, size: 20, total: 0 })

// --- Dialog ---
const dialogVisible = ref(false)
const isEdit = ref(false)
const submitting = ref(false)
const formRef = ref(null)
const form = reactive({ id: null, name: '', template: '', cron: '', enabled: true })

const formRules = {
  name: [{ required: true, message: '计划名称必填', trigger: 'blur' }],
  template: [{ required: true, message: '请选择关联模板', trigger: 'change' }],
  cron: [{ required: true, message: 'Cron 表达式必填', trigger: 'blur' }],
}

function parseCron(cron) {
  const parts = cron.trim().split(/\s+/)
  if (parts.length < 5) return ''
  const [min, hour, dom, mon, dow] = parts
  const dowNames = ['日', '一', '二', '三', '四', '五', '六']

  if (min === '0' && hour === '0' && dom === '1' && mon === '*' && dow === '*') return '每月1号凌晨 0:00'
  if (dom !== '*' && dom.includes(',')) {
    const days = dom.split(',').join('号和') + '号'
    return `每月${days}凌晨 ${hour.padStart(2, '0')}:${min.padStart(2, '0')}`
  }
  if (mon !== '*' && dom !== '*') return `每年${mon}月${dom}日 ${hour.padStart(2, '0')}:${min.padStart(2, '0')}`
  if (dow !== '*' && dom === '*') return `每星期${dowNames[parseInt(dow)]} ${hour.padStart(2, '0')}:${min.padStart(2, '0')}`
  if (dom === '*' && mon === '*' && dow === '*') {
    if (min.startsWith('*/')) return `每${min.slice(2)}分钟`
    if (hour === '*') return `每小时第 ${min} 分钟`
    if (min === '0') return `每天凌晨 ${hour.padStart(2, '0')}:00`
    return `每天 ${hour.padStart(2, '0')}:${min.padStart(2, '0')}`
  }
  return cron
}

const cronDescription = computed(() => {
  if (!form.cron) return ''
  return parseCron(form.cron)
})

// --- Functions ---
function fetchData() {
  loading.value = true
  let filtered = [...mockSchedules.value]
  if (statusFilter.value === 'enabled') filtered = filtered.filter(s => s.enabled)
  else if (statusFilter.value === 'disabled') filtered = filtered.filter(s => !s.enabled)

  pagination.total = filtered.length
  const start = (pagination.page - 1) * pagination.size
  tableData.value = filtered.slice(start, start + pagination.size)
  loading.value = false
}

function handleSearch() {
  pagination.page = 1
  fetchData()
}

function handleRefresh() {
  handleSearch()
}

function openCreateDialog() {
  isEdit.value = false
  Object.assign(form, { id: null, name: '', template: '', cron: '', enabled: true })
  dialogVisible.value = true
}

function openEditDialog(row) {
  isEdit.value = true
  Object.assign(form, { id: row.id, name: row.name, template: row.template, cron: row.cron, enabled: row.enabled })
  dialogVisible.value = true
}

function resetForm() {
  if (formRef.value) formRef.value.resetFields()
}

async function handleSubmit() {
  if (!formRef.value) return
  try { await formRef.value.validate() } catch { return }

  submitting.value = true
  const desc = parseCron(form.cron)
  if (isEdit.value) {
    const idx = mockSchedules.value.findIndex(s => s.id === form.id)
    if (idx !== -1) {
      mockSchedules.value[idx] = { ...mockSchedules.value[idx], name: form.name, template: form.template, cron: form.cron, cronDesc: desc, enabled: form.enabled }
    }
    ElMessage.success('计划已更新')
  } else {
    mockSchedules.value.push({
      id: Date.now(),
      name: form.name,
      template: form.template,
      cron: form.cron,
      cronDesc: desc,
      nextRun: form.enabled ? desc : '-',
      enabled: form.enabled,
      createdAt: new Date().toISOString().slice(0, 10),
    })
    ElMessage.success('计划创建成功')
  }
  submitting.value = false
  dialogVisible.value = false
  fetchData()
}

async function handleToggle(row, val) {
  row.nextRun = val ? row.cronDesc : '-'
  ElMessage.success(val ? '计划已启用' : '计划已暂停')
}

async function handleDelete(row) {
  try {
    await ElMessageBox.confirm(`确定要删除计划「${row.name}」吗？`, '删除确认', { type: 'warning' })
    mockSchedules.value = mockSchedules.value.filter(s => s.id !== row.id)
    ElMessage.success('删除成功')
    fetchData()
  } catch { /* cancelled */ }
}

async function handleRunNow(row) {
  try {
    await ElMessageBox.confirm(`确定要立即执行计划「${row.name}」吗？`, '立即执行', { type: 'info' })
    ElMessage.success('任务已提交执行')
  } catch { /* cancelled */ }
}

onMounted(() => { fetchData() })
</script>

<style scoped>
.page-container { padding: 0; }

.page-header {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: 20px;
}
.page-header__title {
  font-size: 20px; color: var(--text-primary); font-weight: 600;
}
.page-header__subtitle {
  font-size: 13px; color: var(--text-secondary); margin-top: 4px;
}
.page-header__right { display: flex; gap: 10px; }

.search-bar { margin-bottom: 16px; }
.search-bar :deep(.el-form-item) { margin-bottom: 0; }

.cron-code {
  background: var(--bg-darker);
  color: var(--color-medium);
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 13px;
  font-family: 'Menlo', 'Monaco', 'Consolas', monospace;
}

.text-muted { color: var(--text-muted); }

.cron-hint {
  display: flex; align-items: center; gap: 6px;
  color: var(--color-success); font-size: 13px; padding: 8px 12px;
  background: rgba(46, 213, 115, 0.08);
  border: 1px solid rgba(46, 213, 115, 0.2);
  border-radius: 6px;
}
.cron-hint--muted {
  color: var(--text-muted);
  background: var(--bg-darker);
  border-color: var(--border-color);
}

.pagination-wrap { display: flex; justify-content: flex-end; margin-top: 16px; }
</style>
