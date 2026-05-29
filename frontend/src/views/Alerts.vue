<template>
  <div>
    <el-tabs v-model="activeTab">
      <el-tab-pane label="告警列表" name="list">
        <el-card class="soc-card">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
            <div style="display:flex;gap:12px;flex-wrap:wrap">
              <el-input v-model="filters.keyword" placeholder="搜索告警" clearable style="width:200px" @keyup.enter="loadAlerts">
                <template #prefix><el-icon><Search /></el-icon></template>
              </el-input>
              <el-select v-model="filters.severity" placeholder="严重程度" clearable style="width:120px" @change="loadAlerts">
                <el-option label="严重" value="critical" /><el-option label="高危" value="high" />
                <el-option label="中危" value="medium" /><el-option label="低危" value="low" />
              </el-select>
              <el-select v-model="filters.status" placeholder="状态" clearable style="width:120px" @change="loadAlerts">
                <el-option label="活跃" value="active" /><el-option label="已确认" value="acknowledged" /><el-option label="已处理" value="resolved" />
              </el-select>
            </div>
            <div style="display:flex;gap:8px">
              <el-button :disabled="!selected.length" @click="batchAction('resolved')">批量确认</el-button>
            </div>
          </div>

          <el-table :data="alerts" v-loading="loading" @selection-change="rows => selected = rows"
             >
            <el-table-column type="selection" width="40" />
            <el-table-column prop="title" label="告警标题" min-width="200" />
            <el-table-column prop="severity" label="级别" width="80">
              <template #default="{ row }"><el-tag :type="sevType(row.severity)" size="small">{{ sevLabel(row.severity) }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="source" label="来源" width="120" />
            <el-table-column prop="status" label="状态" width="80">
              <template #default="{ row }"><StatusTag :status="row.status" :map="statusMap" /></template>
            </el-table-column>
            <el-table-column prop="created_at" label="时间" width="170" />
            <el-table-column label="操作" width="120" fixed="right">
              <template #default="{ row }">
                <el-button v-if="row.status === 'active'" type="primary" link size="small" @click="handleAlert(row.id, 'resolved')">确认</el-button>
                <el-button v-if="row.status === 'active'" link size="small" @click="handleAlert(row.id, 'ignored')">忽略</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div style="display:flex;justify-content:flex-end;margin-top:16px">
            <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="loadAlerts" />
          </div>
        </el-card>
      </el-tab-pane>

      <el-tab-pane label="告警规则" name="rules">
        <el-card class="soc-card">
          <div style="display:flex;justify-content:flex-end;margin-bottom:16px">
            <el-button type="primary" @click="showRuleDialog = true">新建规则</el-button>
          </div>
          <el-table :data="rules" v-loading="rulesLoading"
             >
            <el-table-column prop="name" label="规则名称" min-width="180" />
            <el-table-column prop="condition" label="触发条件" min-width="200" />
            <el-table-column prop="severity" label="告警级别" width="100">
              <template #default="{ row }"><el-tag :type="sevType(row.severity)" size="small">{{ sevLabel(row.severity) }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="enabled" label="状态" width="80">
              <template #default="{ row }">
                <el-switch v-model="row.enabled" size="small" @change="toggleRule(row)" />
              </template>
            </el-table-column>
            <el-table-column label="操作" width="120">
              <template #default="{ row }">
                <el-button type="danger" link size="small" @click="deleteRule(row.id)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="showRuleDialog" title="新建告警规则" width="500px">
      <el-form :model="ruleForm" label-width="80px">
        <el-form-item label="规则名称" required><el-input v-model="ruleForm.name" /></el-form-item>
        <el-form-item label="触发条件"><el-input v-model="ruleForm.condition" placeholder="如: vulnerability.severity=critical" /></el-form-item>
        <el-form-item label="告警级别">
          <el-select v-model="ruleForm.severity" style="width:100%">
            <el-option label="严重" value="critical" /><el-option label="高危" value="high" />
            <el-option label="中危" value="medium" /><el-option label="低危" value="low" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showRuleDialog = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="createRule">确认</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { alertsApi, alertRulesApi } from '../api/alerts'
import StatusTag from '../components/StatusTag.vue'

const activeTab = ref('list')
const alerts = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const selected = ref([])
const filters = reactive({ keyword: '', severity: '', status: '' })
const rules = ref([])
const rulesLoading = ref(false)
const showRuleDialog = ref(false)
const submitting = ref(false)
const ruleForm = reactive({ name: '', condition: '', severity: 'high' })

const statusMap = { active: { label: '活跃', type: 'danger' }, acknowledged: { label: '已确认', type: 'warning' }, resolved: { label: '已处理', type: 'success' } }
function sevType(s) { return { critical: 'danger', high: 'warning', medium: '', low: 'info' }[s] || '' }
function sevLabel(s) { return { critical: '严重', high: '高危', medium: '中危', low: '低危' }[s] || s }

async function loadAlerts() {
  loading.value = true
  try {
    const params = { page: page.value, page_size: pageSize.value, ...filters }
    Object.keys(params).forEach(k => !params[k] && delete params[k])
    const { data } = await alertsApi.list(params)
    alerts.value = data.items || []
    total.value = data.total || 0
  } catch {} finally { loading.value = false }
}

async function handleAlert(id, status) {
  const action = status === 'resolved' ? 'resolve' : 'acknowledge'
  try { await alertsApi.patch(id, action); loadAlerts() } catch {}
}

async function batchAction(status) {
  const label = status === 'resolved' ? '已处理' : '已确认'
  await ElMessageBox.confirm(`确认将 ${selected.value.length} 条告警标记为${label}？`)
  const action = status === 'resolved' ? 'resolve' : 'acknowledge'
  try {
    await Promise.all(selected.value.map(r => alertsApi.patch(r.id, action)))
    ElMessage.success('操作成功'); loadAlerts()
  } catch {}
}

async function loadRules() {
  rulesLoading.value = true
  try { const { data } = await alertRulesApi.list(); rules.value = data.items || [] } catch {} finally { rulesLoading.value = false }
}

async function createRule() {
  if (!ruleForm.name) return ElMessage.warning('请输入名称')
  submitting.value = true
  try {
    await alertRulesApi.create(ruleForm)
    ElMessage.success('创建成功'); showRuleDialog.value = false; loadRules()
  } catch {} finally { submitting.value = false }
}

async function toggleRule(row) {
  try { await alertRulesApi.enable(row.id, row.enabled) } catch { row.enabled = !row.enabled }
}

async function deleteRule(id) {
  await ElMessageBox.confirm('确认删除？', '提示', { type: 'warning' })
  try { await alertRulesApi.delete(id); ElMessage.success('已删除'); loadRules() } catch {}
}

onMounted(() => { loadAlerts(); loadRules() })
</script>
