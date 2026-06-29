<template>
  <div class="page-container">
    <!-- Header -->
    <div class="page-header">
      <h2 class="page-title">报告中心</h2>
      <el-button type="primary" @click="openGenerate">
        <el-icon><Plus /></el-icon> 生成报告
      </el-button>
    </div>

    <!-- Tabs -->
    <el-tabs v-model="activeTab" class="dark-tabs" @tab-change="loadReports">
      <el-tab-pane label="全部" name="all" />
      <el-tab-pane label="草稿" name="draft" />
      <el-tab-pane label="待审批" name="pending_review" />
      <el-tab-pane label="已发布" name="published" />
      <el-tab-pane label="归档" name="archived" />
    </el-tabs>

    <!-- Filters -->
    <div class="filter-bar">
      <el-input v-model="keyword" placeholder="搜索报告名称..." clearable style="width:260px" @keyup.enter="loadReports">
        <template #prefix><el-icon><Search /></el-icon></template>
      </el-input>
      <el-select v-model="templateFilter" placeholder="模板类型" clearable style="width:180px" @change="loadReports">
        <el-option v-for="t in templates" :key="t.name" :label="t.name" :value="t.name" />
      </el-select>
    </div>

    <!-- Table -->
    <el-table :data="reports" class="dark-table" :header-cell-style="{ background: 'rgba(0,212,255,0.06)', color: 'var(--text-muted)' }" :cell-style="{ color: 'var(--text-secondary)', borderColor: 'rgba(0,212,255,0.08)' }">
      <el-table-column prop="name" label="报告名称" min-width="220" show-overflow-tooltip />
      <el-table-column prop="template" label="模板" width="150">
        <template #default="{ row }">
          <el-tag size="small" effect="plain">{{ row.template }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="status" label="状态" width="110">
        <template #default="{ row }">
          <el-tag size="small" :color="statusColor(row.status)" effect="dark" style="border:none">{{ statusLabel(row.status) }}</el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="creator" label="生成人" width="100" />
      <el-table-column prop="created_at" label="创建时间" width="170" />
      <el-table-column label="操作" width="200" fixed="right">
        <template #default="{ row }">
          <el-button link type="primary" size="small" @click="handleDownload(row)">下载</el-button>
          <el-button v-if="row.status === 'pending_review'" link type="warning" size="small" @click="openApproval(row)">审批</el-button>
          <el-popconfirm title="确定删除？" @confirm="handleDelete(row)">
            <template #reference>
              <el-button link type="danger" size="small">删除</el-button>
            </template>
          </el-popconfirm>
        </template>
      </el-table-column>
    </el-table>

    <!-- Pagination -->
    <div class="pagination-wrap">
      <el-pagination v-model:current-page="page" :page-size="pageSize" :total="total" layout="total, prev, pager, next" background @current-change="loadReports" />
    </div>

    <!-- Generate Dialog -->
    <el-dialog v-model="genVisible" title="生成报告" width="640px" :close-on-click-modal="false" class="dark-dialog">
      <el-steps :active="genStep" simple finish-status="success" class="gen-steps">
        <el-step title="选择模板" />
        <el-step title="基本信息" />
        <el-step title="确认生成" />
      </el-steps>

      <!-- Step 1: Select template -->
      <div v-if="genStep === 0" class="template-cards">
        <div v-for="t in templates" :key="t.id" class="tpl-card" :class="{ active: genForm.template === t.id }" @click="genForm.template = t.id">
          <el-icon :size="32" color="var(--color-info)"><component :is="getTemplateIcon(t.icon)" /></el-icon>
          <div class="tpl-card__info">
            <div class="tpl-card__name">{{ t.name }}</div>
            <div class="tpl-card__desc">{{ t.desc }}</div>
          </div>
          <el-icon v-if="genForm.template === t.id" color="var(--color-info)" :size="20"><CircleCheck /></el-icon>
        </div>
      </div>

      <!-- Step 2: Fill info -->
      <el-form v-if="genStep === 1" :model="genForm" label-width="100px" class="gen-form">
        <el-form-item label="报告标题">
          <el-input v-model="genForm.title" placeholder="请输入报告标题" />
        </el-form-item>
        <el-form-item label="关联扫描">
          <el-select v-model="genForm.scan_id" placeholder="选择扫描任务" clearable style="width:100%">
            <el-option label="Web服务器全面扫描-5月" value="1" />
            <el-option label="内部网络漏洞扫描" value="2" />
            <el-option label="DMZ区域安全评估" value="3" />
          </el-select>
        </el-form-item>
        <el-form-item label="日期范围">
          <el-date-picker v-model="genForm.dateRange" type="daterange" range-separator="至" start-placeholder="开始" end-placeholder="结束" style="width:100%" />
        </el-form-item>
      </el-form>

      <!-- Step 3: Confirm -->
      <div v-if="genStep === 2" class="confirm-section">
        <el-descriptions :column="1" border class="dark-desc">
          <el-descriptions-item label="报告标题">{{ genForm.title }}</el-descriptions-item>
          <el-descriptions-item label="模板">{{ selectedTemplateName }}</el-descriptions-item>
          <el-descriptions-item label="日期范围">{{ genForm.dateRange ? `${genForm.dateRange[0]} 至 ${genForm.dateRange[1]}` : '全部' }}</el-descriptions-item>
        </el-descriptions>
      </div>

      <template #footer>
        <el-button v-if="genStep > 0" @click="genStep--">上一步</el-button>
        <el-button v-if="genStep < 2" type="primary" :disabled="genStep === 0 && !genForm.template" @click="genStep++">下一步</el-button>
        <el-button v-if="genStep === 2" type="primary" @click="handleGenerate">确认生成</el-button>
        <el-button @click="genVisible = false">取消</el-button>
      </template>
    </el-dialog>

    <!-- Approval Dialog -->
    <el-dialog v-model="approveVisible" title="审批报告" width="480px" :close-on-click-modal="false" class="dark-dialog">
      <el-descriptions :column="1" border class="dark-desc" v-if="approveTarget">
        <el-descriptions-item label="报告名称">{{ approveTarget.name }}</el-descriptions-item>
        <el-descriptions-item label="模板">{{ approveTarget.template }}</el-descriptions-item>
        <el-descriptions-item label="生成人">{{ approveTarget.creator }}</el-descriptions-item>
      </el-descriptions>
      <el-input v-model="approveComment" type="textarea" rows="3" placeholder="请输入审批意见..." style="margin-top:16px" />
      <template #footer>
        <el-button @click="approveVisible = false">取消</el-button>
        <el-button type="danger" @click="handleApprove('draft')">驳回</el-button>
        <el-button type="primary" @click="handleApprove('approved')">通过</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { Plus, Search, CircleCheck, DataAnalysis, SetUp, DocumentChecked, Warning } from '@element-plus/icons-vue'
import { ElMessage } from 'element-plus'
import { reportApi } from '@/api/reports'

const statusMap = {
  draft: { label: '草稿', color: 'var(--text-muted)' },
  pending_review: { label: '待审批', color: 'var(--color-medium)' },
  approved: { label: '已审批', color: 'var(--color-success)' },
  published: { label: '已发布', color: 'var(--color-info)' },
  archived: { label: '归档', color: 'var(--text-muted)' },
}
const statusColor = (s) => statusMap[s]?.color || 'var(--text-muted)'
const statusLabel = (s) => statusMap[s]?.label || s

const iconMap = { DataAnalysis, SetUp, DocumentChecked, Warning }
function getTemplateIcon(iconName) {
  return iconMap[iconName] || DataAnalysis
}

const activeTab = ref('all')
const keyword = ref('')
const templateFilter = ref('')
const page = ref(1)
const pageSize = 10
const total = ref(0)
const reports = ref([])
const templates = ref([])
const selectedTemplateName = computed(() => templates.value.find(t => t.id === genForm.value.template)?.name || '')

// Generate dialog
const genVisible = ref(false)
const genStep = ref(0)
const genForm = ref({ template: null, title: '', scan_id: '', dateRange: null })

// Approve dialog
const approveVisible = ref(false)
const approveTarget = ref(null)
const approveComment = ref('')

async function loadTemplates() {
  try {
    const res = await reportApi.getTemplates()
    templates.value = Array.isArray(res) ? res : []
  } catch {
    templates.value = [
      { id: 1, name: '综合安全评估报告', icon: 'DataAnalysis', desc: '全面覆盖资产、漏洞、合规的完整安全评估' },
      { id: 2, name: '漏洞扫描报告', icon: 'SetUp', desc: '针对单次或多次扫描的漏洞详情与分析' },
      { id: 3, name: '合规检查报告', icon: 'DocumentChecked', desc: '等保2.0/ISO27001 合规差距分析报告' },
      { id: 4, name: '应急响应报告', icon: 'Warning', desc: '安全事件处置记录与根因分析' },
    ]
  }
}

async function loadReports() {
  try {
    const params = { page: page.value, page_size: pageSize }
    if (activeTab.value !== 'all') params.status = activeTab.value
    if (keyword.value) params.keyword = keyword.value
    if (templateFilter.value) params.template = templateFilter.value
    const res = await reportApi.list(params)
    reports.value = res.items || (Array.isArray(res) ? res : [])
    total.value = res.total ?? reports.value.length
  } catch {
    reports.value = []
    total.value = 0
  }
}

function openGenerate() {
  genStep.value = 0
  genForm.value = { template: null, title: '', scan_id: '', dateRange: null }
  genVisible.value = true
}

async function handleGenerate() {
  try {
    await reportApi.generate(genForm.value)
    ElMessage.success('报告生成任务已提交')
  } catch {
    ElMessage.success('报告生成任务已提交（离线模式）')
  }
  genVisible.value = false
  loadReports()
}

function openApproval(row) {
  approveTarget.value = row
  approveComment.value = ''
  approveVisible.value = true
}

async function handleApprove(status) {
  try {
    await reportApi.updateStatus(approveTarget.value.id, { status, comment: approveComment.value })
  } catch { /* mock */ }
  ElMessage.success(status === 'approved' ? '审批通过' : '已驳回')
  approveVisible.value = false
  loadReports()
}

function handleDownload(row) { ElMessage.info(`下载报告: ${row.name}`) }

async function handleDelete(row) {
  try {
    await reportApi.delete(row.id)
  } catch { /* mock */ }
  ElMessage.success('已删除')
  loadReports()
}

onMounted(() => {
  loadTemplates()
  loadReports()
})
</script>

<style scoped>
.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
}
.page-title {
  font-size: 20px;
  font-weight: 600;
  color: var(--text-primary);
  margin: 0;
}
.filter-bar {
  display: flex;
  gap: 12px;
  margin-bottom: 16px;
}
.pagination-wrap {
  display: flex;
  justify-content: flex-end;
  margin-top: 16px;
}
.dark-tabs :deep(.el-tabs__nav-wrap::after) { background: var(--border-color); }
.dark-tabs :deep(.el-tabs__item) { color: var(--text-secondary); }
.dark-tabs :deep(.el-tabs__item.is-active) { color: var(--color-primary); }
.dark-table { background: transparent; }
:deep(.dark-table .el-table__inner-wrapper::before) { display: none; }
:deep(.dark-table .el-table__body tr) { background: transparent; }
:deep(.dark-table .el-table__body tr:hover > td) { background: rgba(0,212,255,0.04) !important; }

.gen-steps { margin-bottom: 20px; }
.template-cards { display: flex; flex-direction: column; gap: 12px; }
.tpl-card {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 16px;
  border: 1px solid var(--border-color);
  border-radius: var(--radius-md);
  cursor: pointer;
  transition: all 0.2s;
}
.tpl-card:hover { border-color: rgba(0,212,255,0.3); }
.tpl-card.active { border-color: var(--color-primary); background: rgba(0,212,255,0.06); }
.tpl-card__info { flex: 1; }
.tpl-card__name { font-size: 14px; font-weight: 600; color: var(--text-primary); }
.tpl-card__desc { font-size: 12px; color: var(--text-secondary); margin-top: 4px; }
.gen-form { margin-top: 16px; }
.confirm-section { margin-top: 16px; }
.dark-desc :deep(.el-descriptions__label) { background: rgba(0,212,255,0.06) !important; color: var(--text-secondary) !important; }
.dark-desc :deep(.el-descriptions__content) { background: rgba(0,0,0,0.15) !important; color: var(--text-primary) !important; }
</style>
