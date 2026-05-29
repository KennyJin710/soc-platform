<template>
  <div>
    <el-row :gutter="20" class="comp-stats">
      <el-col :span="6">
        <StatCard title="总体达标率" :value="dashboard.overall_rate || 0" icon="CircleCheck" color="#67C23A" suffix="%" />
      </el-col>
      <el-col :span="6">
        <StatCard title="通过项" :value="dashboard.total_passed || 0" icon="Select" color="#67C23A" />
      </el-col>
      <el-col :span="6">
        <StatCard title="不通过项" :value="totalFailed" icon="CloseBold" color="#F56C6C" />
      </el-col>
      <el-col :span="6">
        <StatCard title="安全评分" :value="metrics.security_score || 0" icon="TrendCharts" color="#409EFF" />
      </el-col>
    </el-row>

    <!-- Compliance Rate per Standard -->
    <el-card shadow="never" style="background:#1d1d1d;border-color:#2c2e33;margin-bottom:20px">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span style="color:#e5eaf3;font-weight:500">合规标准达标率</span>
          <el-select v-model="currentStandard" style="width:240px" @change="loadItems">
            <el-option v-for="s in standards" :key="s.id" :label="s.name" :value="s.id" />
          </el-select>
        </div>
      </template>

      <!-- Per-standard compliance bars -->
      <div v-if="dashboard.items" style="display:flex;flex-direction:column;gap:12px;margin-bottom:20px">
        <div v-for="s in dashboard.items" :key="s.standard" style="display:flex;align-items:center;gap:12px">
          <span style="width:200px;color:#cfd3dc;font-size:13px;flex-shrink:0">{{ s.name }}</span>
          <el-progress :percentage="s.compliance_rate" :color="progressColor(s.compliance_rate)"
            :stroke-width="16" style="flex:1" :format="(p) => `${p}% (${s.passed}/${s.total})`" />
          <el-tag size="small" :type="s.compliance_rate >= 80 ? 'success' : s.compliance_rate >= 60 ? 'warning' : 'danger'">
            {{ s.pending || 0 }} 待检查
          </el-tag>
        </div>
      </div>

      <!-- Control domain breakdown for DJCP -->
      <div v-if="domainBreakdown.length" style="margin-top:16px">
        <h4 style="color:#e5eaf3;margin-bottom:12px">控制域明细</h4>
        <el-collapse>
          <el-collapse-item v-for="domain in domainBreakdown" :key="domain.name" :title="domain.name">
            <template #title>
              <div style="display:flex;align-items:center;gap:12px;width:100%">
                <span class="page-title">{{ domain.name }}</span>
                <el-tag size="small" type="success">{{ domain.passed }} 通过</el-tag>
                <el-tag size="small" type="danger">{{ domain.failed }} 不通过</el-tag>
                <el-tag size="small" type="warning">{{ domain.pending }} 待检查</el-tag>
              </div>
            </template>
            <el-table :data="domain.items" size="small"
               >
              <el-table-column prop="requirement_id" label="编号" width="120" />
              <el-table-column prop="requirement_name" label="检查项" min-width="250" />
              <el-table-column prop="check_type" label="检查类型" width="90">
                <template #default="{ row }">
                  <el-tag size="small" :type="row.check_type === 'automated' ? '' : 'warning'">
                    {{ row.check_type === 'automated' ? '自动' : '人工' }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="status" label="结果" width="90">
                <template #default="{ row }">
                  <el-tag size="small" :type="{ pass: 'success', fail: 'danger', pending: 'warning' }[row.status] || 'warning'">
                    {{ { pass: '通过', fail: '不通过', pending: '待检查' }[row.status] || '待检查' }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="related_vuln_count" label="关联漏洞" width="90" />
              <el-table-column label="操作" width="90">
                <template #default="{ row }">
                  <el-button v-if="row.related_vulnerabilities?.length" type="primary" link size="small" @click="showEvidence(row)">证据</el-button>
                </template>
              </el-table-column>
            </el-table>
          </el-collapse-item>
        </el-collapse>
      </div>

      <!-- Check items table (fallback for non-DJCP) -->
      <el-table v-if="!domainBreakdown.length && items.length" :data="items" v-loading="loading"
         >
        <el-table-column prop="requirement_id" label="控制项编号" width="140" />
        <el-table-column prop="requirement_name" label="检查项名称" min-width="250" />
        <el-table-column prop="result" label="评估结果" width="100">
          <template #default="{ row }"><StatusTag :status="row.result || 'pending'" :map="resultMap" /></template>
        </el-table-column>
        <el-table-column prop="evidence" label="证据" min-width="200" show-overflow-tooltip />
        <el-table-column label="操作" width="100" fixed="right">
          <template #default="{ row }">
            <el-button type="primary" link size="small" @click="evaluate(row.id)">评估</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:16px">
        <el-button v-if="currentStandard === 'dip_level3'" type="primary" @click="evaluateAll" :loading="evaluating">
          一键评估
        </el-button>
        <el-button type="success" @click="generateComplianceReport">
          📋 生成合规报告 (PDF)
        </el-button>
        <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="loadItems" />
      </div>
    </el-card>

    <!-- Evidence Dialog -->
    <el-dialog v-model="evidenceVisible" title="关联扫描证据" width="600px" :style="{ '--el-bg-color': '#1d1d1d' }">
      <el-table :data="currentEvidence" size="small"
         >
        <el-table-column prop="title" label="漏洞标题" min-width="200" />
        <el-table-column prop="severity" label="严重级别" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="{ critical: 'danger', high: 'warning', medium: '', low: 'success', info: 'info' }[row.severity]">
              {{ { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' }[row.severity] }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="risk_score" label="风险分" width="80" />
      </el-table>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { complianceApi } from '../api/compliance'
import { reportApi } from '../api/reports'
import StatCard from '../components/StatCard.vue'
import StatusTag from '../components/StatusTag.vue'

const resultMap = { pass: { label: '通过', type: 'success' }, fail: { label: '不通过', type: 'danger' }, pending: { label: '待检查', type: 'warning' }, na: { label: '不适用', type: 'info' } }

function progressColor(rate) { return rate >= 80 ? '#67C23A' : rate >= 60 ? '#E6A23C' : '#F56C6C' }

const dashboard = ref({})
const metrics = ref({})
const standards = ref([])
const currentStandard = ref('')
const items = ref([])
const domainBreakdown = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const evaluating = ref(false)
const evidenceVisible = ref(false)
const currentEvidence = ref([])

const totalFailed = computed(() => {
  if (!dashboard.value.items) return 0
  return dashboard.value.items.reduce((sum, s) => sum + (s.failed || 0), 0)
})

async function loadDashboard() {
  try {
    const [{ data: dash }, { data: met }] = await Promise.all([complianceApi.dashboard(), complianceApi.metrics()])
    dashboard.value = dash
    metrics.value = met
  } catch {}
}

async function loadStandards() {
  try {
    const { data } = await complianceApi.standards()
    standards.value = data || []
    if (standards.value.length && !currentStandard.value) currentStandard.value = standards.value[0].id
  } catch {}
}

async function loadItems() {
  if (!currentStandard.value) return
  loading.value = true
  domainBreakdown.value = []
  try {
    const { data } = await complianceApi.assessment(currentStandard.value)
    items.value = data.non_compliant || []
    total.value = data.total || 0

    if (data.results) {
      const domains = {}
      for (const item of data.results) {
        const reqId = item.requirement_id || ''
        let domain = '通用'
        const domainMap = {
          'DJCP-3.1': '安全物理环境', 'DJCP-3.2': '安全通信网络',
          'DJCP-3.3': '安全区域边界', 'DJCP-3.4': '安全计算环境',
          'DJCP-3.5': '安全管理中心', 'DJCP-3.6': '安全建设管理', 'DJCP-3.7': '安全运维管理',
        }
        for (const [prefix, name] of Object.entries(domainMap)) {
          if (reqId.startsWith(prefix)) { domain = name; break }
        }
        if (!domains[domain]) domains[domain] = { name: domain, passed: 0, failed: 0, pending: 0, items: [] }
        if (item.status === 'pass') domains[domain].passed++
        else if (item.status === 'fail') domains[domain].failed++
        else domains[domain].pending++
        domains[domain].items.push(item)
      }
      domainBreakdown.value = Object.values(domains)
    }
  } catch {} finally { loading.value = false }
}

async function evaluate(itemId) {
  try {
    const { data } = await complianceApi.evaluate({ standard: currentStandard.value, item_id: itemId })
    ElMessage.success(data.result === 'pass' ? '评估通过' : '评估不通过')
    loadItems(); loadDashboard()
  } catch {}
}

async function evaluateAll() {
  evaluating.value = true
  try {
    const { data } = await complianceApi.evaluateAll({ standard: currentStandard.value })
    ElMessage.success(`评估完成：通过 ${data.passed}，不通过 ${data.failed}，待检查 ${data.pending}`)
    loadItems(); loadDashboard()
  } catch {} finally { evaluating.value = false }
}

function showEvidence(row) {
  currentEvidence.value = row.related_vulnerabilities || []
  evidenceVisible.value = true
}

async function generateComplianceReport() {
  try {
    await reportApi.generate({
      template: 'compliance_djcp',
      format: 'pdf',
      title: `等保合规检查报告 - ${new Date().toISOString().slice(0, 10)}`,
    })
    ElMessage.success('合规报告已生成，请在报告列表中下载')
  } catch { ElMessage.error('生成失败') }
}

onMounted(async () => { await loadStandards(); loadDashboard(); loadItems() })
</script>

<style scoped>
.comp-stats { margin-bottom: 20px; }
</style>
