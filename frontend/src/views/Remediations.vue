<template>
  <div>
    <el-row :gutter="20" style="margin-bottom:20px">
      <el-col :span="6"><StatCard title="修复建议" :value="stats.total || 0" icon="SetUp" color="#409EFF" /></el-col>
      <el-col :span="6"><StatCard title="待执行" :value="stats.pending || 0" icon="Clock" color="#E6A23C" /></el-col>
      <el-col :span="6"><StatCard title="已验证" :value="stats.verified || 0" icon="CircleCheck" color="#67C23A" /></el-col>
      <el-col :span="6"><StatCard title="失败" :value="stats.failed || 0" icon="CircleClose" color="#F56C6C" /></el-col>
    </el-row>

    <el-card class="soc-card">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span class="page-title">修复建议列表</span>
          <el-button type="primary" @click="showCreate = true"><el-icon><Plus /></el-icon> 新建方案</el-button>
        </div>
      </template>

      <div style="display:flex;gap:12px;margin-bottom:16px;flex-wrap:wrap">
        <el-select v-model="filters.severity" placeholder="严重程度" clearable style="width:120px" @change="load">
          <el-option label="严重" value="critical" /><el-option label="高危" value="high" />
          <el-option label="中危" value="medium" /><el-option label="低危" value="low" />
        </el-select>
        <el-select v-model="filters.status" placeholder="状态" clearable style="width:120px" @change="load">
          <el-option label="待执行" value="pending" /><el-option label="已验证" value="verified" /><el-option label="失败" value="failed" />
        </el-select>
      </div>

      <el-table :data="list" v-loading="loading"
         >
        <el-table-column prop="title" label="修复方案" min-width="200" />
        <el-table-column prop="vuln_type" label="漏洞类型" width="120" />
        <el-table-column prop="severity" label="严重程度" width="90">
          <template #default="{ row }"><el-tag :type="sevType(row.severity)" size="small">{{ sevLabel(row.severity) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="status" label="状态" width="90">
          <template #default="{ row }"><StatusTag :status="row.status" :map="statusMap" /></template>
        </el-table-column>
        <el-table-column prop="steps" label="步骤数" width="80">
          <template #default="{ row }">{{ row.steps?.length || 0 }}</template>
        </el-table-column>
        <el-table-column label="操作" width="150" fixed="right">
          <template #default="{ row }">
            <el-button type="primary" link size="small" @click="viewDetail(row)">详情</el-button>
            <el-button v-if="row.status === 'pending'" type="success" link size="small" @click="verify(row.id)">验证</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div style="display:flex;justify-content:flex-end;margin-top:16px">
        <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="load" />
      </div>
    </el-card>

    <el-dialog v-model="showCreate" title="新建修复方案" width="500px">
      <el-form :model="form" label-width="80px">
        <el-form-item label="标题" required><el-input v-model="form.title" /></el-form-item>
        <el-form-item label="漏洞类型"><el-input v-model="form.vuln_type" /></el-form-item>
        <el-form-item label="严重程度">
          <el-select v-model="form.severity" style="width:100%">
            <el-option label="严重" value="critical" /><el-option label="高危" value="high" />
            <el-option label="中危" value="medium" /><el-option label="低危" value="low" />
          </el-select>
        </el-form-item>
        <el-form-item label="修复步骤"><el-input v-model="form.steps_text" type="textarea" :rows="4" placeholder="每行一个步骤" /></el-form-item>
        <el-form-item label="参考链接"><el-input v-model="form.reference" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="create">确认</el-button>
      </template>
    </el-dialog>

    <el-drawer v-model="showDetail" title="修复方案详情" size="500px">
      <template v-if="detail">
        <el-descriptions :column="2" border>
          <el-descriptions-item label="标题" :span="2">{{ detail.title }}</el-descriptions-item>
          <el-descriptions-item label="漏洞类型">{{ detail.vuln_type }}</el-descriptions-item>
          <el-descriptions-item label="严重程度"><el-tag :type="sevType(detail.severity)" size="small">{{ sevLabel(detail.severity) }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="状态"><StatusTag :status="detail.status" :map="statusMap" /></el-descriptions-item>
          <el-descriptions-item label="参考链接">{{ detail.reference || '-' }}</el-descriptions-item>
        </el-descriptions>
        <h4 style="margin:16px 0 8px;color:#e5eaf3">修复步骤</h4>
        <el-steps direction="vertical" :active="detail.steps?.length || 0">
          <el-step v-for="(s, i) in (detail.steps || [])" :key="i" :title="`步骤 ${i + 1}`" :description="s" />
        </el-steps>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { remediationApi } from '../api/remediations'
import StatCard from '../components/StatCard.vue'
import StatusTag from '../components/StatusTag.vue'

const statusMap = { pending: { label: '待执行', type: 'warning' }, verified: { label: '已验证', type: 'success' }, failed: { label: '失败', type: 'danger' } }
function sevType(s) { return { critical: 'danger', high: 'warning', medium: '', low: 'info' }[s] || '' }
function sevLabel(s) { return { critical: '严重', high: '高危', medium: '中危', low: '低危' }[s] || s }

const stats = ref({})
const list = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const filters = reactive({ severity: '', status: '' })
const showCreate = ref(false)
const submitting = ref(false)
const form = reactive({ title: '', vuln_type: '', severity: 'medium', steps_text: '', reference: '' })
const showDetail = ref(false)
const detail = ref(null)

async function load() {
  loading.value = true
  try {
    const params = { page: page.value, page_size: pageSize.value, ...filters }
    Object.keys(params).forEach(k => !params[k] && delete params[k])
    const { data } = await remediationApi.list(params)
    list.value = data.items || []; total.value = data.total || 0
  } catch {} finally { loading.value = false }
}

async function loadStats() {
  try { const { data } = await remediationApi.stats(); stats.value = data } catch {}
}

async function create() {
  if (!form.title) return ElMessage.warning('请输入标题')
  submitting.value = true
  try {
    await remediationApi.create({ ...form, steps: form.steps_text.split('\n').filter(Boolean) })
    ElMessage.success('创建成功'); showCreate.value = false; load(); loadStats()
  } catch {} finally { submitting.value = false }
}

async function verify(id) {
  try { await remediationApi.verify(id); ElMessage.success('验证完成'); load(); loadStats() } catch {}
}

function viewDetail(row) { detail.value = row; showDetail.value = true }

onMounted(() => { load(); loadStats() })
</script>
