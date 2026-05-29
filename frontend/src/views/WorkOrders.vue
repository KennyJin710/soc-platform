<template>
  <div>
    <div class="stats-row">
      <StatCard title="总工单" :value="stats.total || 0" icon="Tickets" color="var(--color-primary)" />
      <StatCard title="待处理" :value="stats.pending || 0" icon="Clock" color="var(--color-warning)" />
      <StatCard title="处理中" :value="stats.in_progress || 0" icon="Loading" color="var(--color-primary)" />
      <StatCard title="已超期" :value="stats.overdue || 0" icon="Warning" color="var(--color-danger)" />
      <StatCard title="已完成" :value="stats.completed || 0" icon="CircleCheck" color="var(--color-success)" />
    </div>

    <el-card class="soc-card">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span class="page-title">工单列表</span>
          <el-button type="primary" @click="showCreate = true"><el-icon><Plus /></el-icon> 创建工单</el-button>
        </div>
      </template>

      <div style="display:flex;gap:12px;margin-bottom:16px;flex-wrap:wrap">
        <el-input v-model="filters.keyword" placeholder="搜索工单" clearable style="width:200px" @keyup.enter="load">
          <template #prefix><el-icon><Search /></el-icon></template>
        </el-input>
        <el-select v-model="filters.status" placeholder="状态" clearable style="width:120px" @change="load">
          <el-option label="待处理" value="pending" /><el-option label="处理中" value="in_progress" />
          <el-option label="已完成" value="completed" /><el-option label="已关闭" value="closed" />
        </el-select>
      </div>

      <el-table :data="list" v-loading="loading"
         >
        <el-table-column prop="id" label="ID" width="70" />
        <el-table-column prop="title" label="工单标题" min-width="200" />
        <el-table-column prop="priority" label="优先级" width="80">
          <template #default="{ row }"><el-tag :type="priType(row.priority)" size="small">{{ priLabel(row.priority) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="status" label="状态" width="90">
          <template #default="{ row }"><StatusTag :status="row.status" :map="statusMap" /></template>
        </el-table-column>
        <el-table-column prop="assigned_to" label="负责人" width="100" />
        <el-table-column prop="created_at" label="创建时间" width="170" />
        <el-table-column label="操作" width="120" fixed="right">
          <template #default="{ row }">
            <el-button type="primary" link size="small" @click="viewDetail(row)">详情</el-button>
            <el-button v-if="['pending','in_progress'].includes(row.status)" type="success" link size="small" @click="closeOrder(row.id)">关闭</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div style="display:flex;justify-content:flex-end;margin-top:16px">
        <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="load" />
      </div>
    </el-card>

    <el-dialog v-model="showCreate" title="创建工单" width="500px">
      <el-form :model="form" label-width="80px">
        <el-form-item label="标题" required><el-input v-model="form.title" /></el-form-item>
        <el-form-item label="优先级">
          <el-select v-model="form.priority" style="width:100%">
            <el-option label="紧急" value="urgent" /><el-option label="高" value="high" />
            <el-option label="中" value="medium" /><el-option label="低" value="low" />
          </el-select>
        </el-form-item>
        <el-form-item label="负责人"><el-input v-model="form.assignee" placeholder="用户名" /></el-form-item>
        <el-form-item label="描述"><el-input v-model="form.description" type="textarea" :rows="3" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="create">确认</el-button>
      </template>
    </el-dialog>

    <el-drawer v-model="showDetail" title="工单详情" size="500px">
      <template v-if="detail">
        <el-descriptions :column="2" border>
          <el-descriptions-item label="标题" :span="2">{{ detail.title }}</el-descriptions-item>
          <el-descriptions-item label="状态"><StatusTag :status="detail.status" :map="statusMap" /></el-descriptions-item>
          <el-descriptions-item label="优先级"><el-tag :type="priType(detail.priority)" size="small">{{ priLabel(detail.priority) }}</el-tag></el-descriptions-item>
          <el-descriptions-item label="负责人">{{ detail.assignee || '-' }}</el-descriptions-item>
          <el-descriptions-item label="创建时间">{{ detail.created_at }}</el-descriptions-item>
          <el-descriptions-item label="描述" :span="2">{{ detail.description || '-' }}</el-descriptions-item>
        </el-descriptions>
        <h4 style="margin:16px 0 8px;color: var(--text-primary)">操作日志</h4>
        <el-timeline>
          <el-timeline-item v-for="log in logs" :key="log.id" :timestamp="log.created_at" placement="top">
            {{ log.action }} — {{ log.operator }}
          </el-timeline-item>
          <el-timeline-item v-if="!logs.length" type="info">暂无日志</el-timeline-item>
        </el-timeline>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { workOrderApi } from '../api/workorders'
import StatCard from '../components/StatCard.vue'
import StatusTag from '../components/StatusTag.vue'

const statusMap = { pending: { label: '待处理', type: 'warning' }, in_progress: { label: '处理中', type: '' }, completed: { label: '已完成', type: 'success' }, closed: { label: '已关闭', type: 'info' } }
function priType(s) { return { urgent: 'danger', high: 'warning', medium: '', low: 'info' }[s] || '' }
function priLabel(s) { return { urgent: '紧急', high: '高', medium: '中', low: '低' }[s] || s }

const stats = ref({})
const list = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const filters = reactive({ keyword: '', status: '' })
const showCreate = ref(false)
const submitting = ref(false)
const form = reactive({ title: '', priority: 'medium', assignee: '', description: '' })
const showDetail = ref(false)
const detail = ref(null)
const logs = ref([])

async function load() {
  loading.value = true
  try {
    const params = { page: page.value, page_size: pageSize.value, ...filters }
    Object.keys(params).forEach(k => !params[k] && delete params[k])
    const { data } = await workOrderApi.list(params)
    list.value = data.items || []; total.value = data.total || 0
  } catch {} finally { loading.value = false }
}

async function loadStats() {
  try { const { data } = await workOrderApi.stats(); stats.value = data } catch {}
}

async function create() {
  if (!form.title) return ElMessage.warning('请输入标题')
  submitting.value = true
  try {
    await workOrderApi.create(form)
    ElMessage.success('创建成功'); showCreate.value = false; load(); loadStats()
  } catch {} finally { submitting.value = false }
}

async function closeOrder(id) {
  await ElMessageBox.confirm('确认关闭工单？', '提示')
  try { await workOrderApi.close(id); ElMessage.success('已关闭'); load(); loadStats() } catch {}
}

async function viewDetail(row) {
  detail.value = row
  showDetail.value = true
  try { const { data } = await workOrderApi.logs(row.id); logs.value = data || [] } catch { logs.value = [] }
}

onMounted(() => { load(); loadStats() })
</script>

<style scoped>
.stats-row { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 16px; margin-bottom: 20px; }
</style>
