<template>
  <div>
    <el-tabs v-model="activeTab">
      <el-tab-pane label="生成报告" name="generate">
        <el-card class="soc-card">
          <el-steps :active="wizardStep" finish-status="success" simple style="margin-bottom:24px">
            <el-step title="选择模板" />
            <el-step title="选择范围" />
            <el-step title="时间范围" />
            <el-step title="预览确认" />
          </el-steps>

          <!-- Step 1: Template Selection -->
          <div v-show="wizardStep === 0">
            <h4 style="color:#e5eaf3;margin-bottom:16px">选择报告模板</h4>
            <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:16px">
              <div v-for="t in templates" :key="t.id"
                :style="{
                  padding: '20px', borderRadius: '8px', cursor: 'pointer', textAlign: 'center',
                  border: form.template === t.id ? '2px solid #409EFF' : '1px solid #2c2e33',
                  background: form.template === t.id ? 'rgba(64,158,255,0.08)' : '#141414'
                }" @click="form.template = t.id">
                <div style="font-size:32px;margin-bottom:8px">
                  {{ { security_assessment: '🛡️', vulnerability_report: '🐛', compliance_djcp: '📋', scan_summary: '📊', store_assessment: '🏪' }[t.id] || '📄' }}
                </div>
                <div style="color:#e5eaf3;font-weight:500">{{ t.name }}</div>
                <div style="color:#888;font-size:12px;margin-top:6px">{{ t.description }}</div>
              </div>
            </div>
          </div>

          <!-- Step 2: Asset Scope -->
          <div v-show="wizardStep === 1">
            <h4 style="color:#e5eaf3;margin-bottom:16px">选择资产范围</h4>
            <el-form label-width="100px" style="max-width:500px">
              <el-form-item label="报告格式">
                <el-radio-group v-model="form.format">
                  <el-radio-button value="pdf">PDF</el-radio-button>
                  <el-radio-button value="docx">Word</el-radio-button>
                  <el-radio-button value="html">HTML</el-radio-button>
                  <el-radio-button value="markdown">Markdown</el-radio-button>
                </el-radio-group>
              </el-form-item>
              <el-form-item label="资产范围">
                <el-select v-model="form.asset_scope" style="width:100%">
                  <el-option label="全部资产" value="all" />
                  <el-option label="仅在线资产" value="online" />
                  <el-option label="自定义" value="custom" />
                </el-select>
              </el-form-item>
              <el-form-item v-if="form.asset_scope === 'custom'" label="资产ID">
                <el-input v-model="form.asset_ids" placeholder="逗号分隔的资产ID" />
              </el-form-item>
            </el-form>
          </div>

          <!-- Step 3: Time Range -->
          <div v-show="wizardStep === 2">
            <h4 style="color:#e5eaf3;margin-bottom:16px">选择时间范围</h4>
            <el-form label-width="100px" style="max-width:500px">
              <el-form-item label="报告标题">
                <el-input v-model="form.title" placeholder="输入报告标题" />
              </el-form-item>
              <el-form-item label="时间范围">
                <el-date-picker v-model="form.date_range" type="daterange" range-separator="至"
                  start-placeholder="开始" end-placeholder="结束" value-format="YYYY-MM-DD" style="width:100%" />
              </el-form-item>
            </el-form>
          </div>

          <!-- Step 4: Confirm -->
          <div v-show="wizardStep === 3">
            <h4 style="color:#e5eaf3;margin-bottom:16px">确认报告配置</h4>
            <el-descriptions :column="1" border>
              <el-descriptions-item label="报告模板">{{ selectedTemplateName }}</el-descriptions-item>
              <el-descriptions-item label="输出格式">
                <el-tag size="small">{{ { pdf: 'PDF', docx: 'Word', html: 'HTML', markdown: 'Markdown' }[form.format] }}</el-tag>
              </el-descriptions-item>
              <el-descriptions-item label="资产范围">{{ { all: '全部', online: '仅在线', custom: '自定义' }[form.asset_scope] }}</el-descriptions-item>
              <el-descriptions-item label="报告标题">{{ form.title || '默认标题' }}</el-descriptions-item>
              <el-descriptions-item label="时间范围">{{ form.date_range ? form.date_range.join(' ~ ') : '不限' }}</el-descriptions-item>
            </el-descriptions>
          </div>

          <div style="display:flex;justify-content:flex-end;margin-top:20px;gap:12px">
            <el-button v-if="wizardStep > 0" @click="wizardStep--">上一步</el-button>
            <el-button v-if="wizardStep < 3" type="primary" @click="wizardStep++">下一步</el-button>
            <el-button v-if="wizardStep === 3" type="success" :loading="generating" @click="generate">生成报告</el-button>
          </div>
        </el-card>
      </el-tab-pane>

      <el-tab-pane label="报告列表" name="list">
        <el-card class="soc-card">
          <el-table :data="reports" v-loading="loading"
             >
            <el-table-column prop="title" label="报告标题" min-width="200" />
            <el-table-column label="格式" width="80">
              <template #default="{ row }">
                <el-tag size="small" :type="{ pdf: 'danger', docx: '', html: 'success', markdown: 'info' }[row.format] || ''">
                  {{ { pdf: 'PDF', docx: 'Word', html: 'HTML', markdown: 'MD' }[row.format] || row.format }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="template" label="模板" width="120" />
            <el-table-column prop="status" label="状态" width="100">
              <template #default="{ row }">
                <el-tag :type="{ pending: 'warning', completed: 'success', failed: 'danger' }[row.status] || 'success'" size="small">
                  {{ { pending: '生成中', completed: '已完成', failed: '失败' }[row.status] || '已完成' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="大小" width="100">
              <template #default="{ row }">{{ formatSize(row.file_size) }}</template>
            </el-table-column>
            <el-table-column prop="created_at" label="生成时间" width="170" />
            <el-table-column label="操作" width="140" fixed="right">
              <template #default="{ row }">
                <el-button v-if="row.status === 'completed'" type="primary" link size="small" @click="downloadReport(row)">
                  {{ { pdf: '📄', docx: '📝', html: '🌐', markdown: '📋' }[row.format] || '⬇' }} 下载
                </el-button>
                <el-button type="danger" link size="small" @click="deleteReport(row.id)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div style="display:flex;justify-content:flex-end;margin-top:16px">
            <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="loadReports" />
          </div>
        </el-card>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { reportApi } from '../api/reports'

const activeTab = ref('generate')
const wizardStep = ref(0)
const templates = ref([])
const reports = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const generating = ref(false)
const form = reactive({ template: '', asset_scope: 'all', asset_ids: '', date_range: null, title: '', format: 'pdf' })

const selectedTemplateName = computed(() => {
  const t = templates.value.find(t => t.id === form.template)
  return t ? t.name : ''
})

function formatSize(bytes) {
  if (!bytes) return '-'
  if (bytes < 1024) return bytes + ' B'
  if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB'
  return (bytes / 1048576).toFixed(1) + ' MB'
}

async function loadTemplates() {
  try { const { data } = await reportApi.templates(); templates.value = data || [] } catch {}
}

async function loadReports() {
  loading.value = true
  try {
    const { data } = await reportApi.list({ page: page.value, page_size: pageSize.value })
    reports.value = data.items || []; total.value = data.total || 0
  } catch {} finally { loading.value = false }
}

async function generate() {
  if (!form.template) return ElMessage.warning('请选择模板')
  generating.value = true
  try {
    await reportApi.generate({ title: form.title, format: form.format, template: form.template, scan_task_id: form.asset_ids })
    ElMessage.success('报告已生成')
    activeTab.value = 'list'; loadReports()
  } catch {} finally { generating.value = false }
}

async function downloadReport(row) {
  try {
    const { data } = await reportApi.download(row.id)
    const ext = { pdf: 'pdf', docx: 'docx', html: 'html', markdown: 'md' }[row.format] || 'html'
    const mime = { pdf: 'application/pdf', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', html: 'text/html', markdown: 'text/markdown' }[row.format] || 'application/octet-stream'
    const blob = new Blob([data], { type: mime })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${row.title || 'report'}.${ext}`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  } catch { ElMessage.error('下载失败') }
}

async function deleteReport(id) {
  await ElMessageBox.confirm('确认删除？', '提示', { type: 'warning' })
  try { await reportApi.delete(id); ElMessage.success('已删除'); loadReports() } catch {}
}

onMounted(() => { loadTemplates(); loadReports() })
</script>
