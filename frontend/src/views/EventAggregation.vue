<template>
  <div>
    <!-- 统计卡片 -->
    <el-row :gutter="16" style="margin-bottom:20px">
      <el-col :span="4" v-for="s in statCards" :key="s.label">
        <el-card shadow="never" style="background:#1d1d1d;border-color:#2c2e33;height:90px">
          <div style="display:flex;align-items:center;height:100%">
            <div :style="{ fontSize:'32px', color: s.color, marginRight:'16px' }">
              <el-icon><component :is="s.icon" /></el-icon>
            </div>
            <div>
              <div style="font-size:26px;font-weight:bold;color:#e0e0e0">{{ s.value }}</div>
              <div style="font-size:13px;color:#8b8fa3">{{ s.label }}</div>
            </div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- 趋势图 -->
    <el-card shadow="never" style="background:#1d1d1d;border-color:#2c2e33;margin-bottom:20px">
      <template #header><span style="color:#e0e0e0">事件趋势（最近30天）</span></template>
      <v-chart :option="trendOption" autoresize style="height:280px" />
    </el-card>

    <el-tabs v-model="activeTab" @tab-change="onTabChange">
      <!-- 聚合事件列表 -->
      <el-tab-pane label="聚合事件" name="list">
        <el-card class="soc-card">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
            <div style="display:flex;gap:12px;flex-wrap:wrap">
              <el-select v-model="filters.aggregation_type" placeholder="聚合类型" clearable style="width:130px" @change="loadAggregations">
                <el-option label="规则聚合" value="rule" />
                <el-option label="时间窗口" value="time_window" />
                <el-option label="关联聚合" value="correlation" />
                <el-option label="AI聚合" value="ai" />
              </el-select>
              <el-select v-model="filters.status" placeholder="状态" clearable style="width:120px" @change="loadAggregations">
                <el-option label="活跃" value="active" />
                <el-option label="已确认" value="acknowledged" />
                <el-option label="已解决" value="resolved" />
              </el-select>
              <el-select v-model="filters.severity" placeholder="严重程度" clearable style="width:120px" @change="loadAggregations">
                <el-option label="严重" value="critical" />
                <el-option label="高危" value="high" />
                <el-option label="中危" value="medium" />
                <el-option label="低危" value="low" />
              </el-select>
            </div>
            <div style="display:flex;gap:8px">
              <el-button type="primary" :loading="aggregating" @click="manualAggregate">
                <el-icon><Refresh /></el-icon>手动聚合
              </el-button>
              <el-button @click="loadAggregations">
                <el-icon><Search /></el-icon>刷新
              </el-button>
            </div>
          </div>

          <el-table :data="aggregations" v-loading="loading" @row-click="showDetail"
             >
            <el-table-column prop="title" label="标题" min-width="220" show-overflow-tooltip />
            <el-table-column prop="aggregation_type" label="类型" width="110">
              <template #default="{ row }">
                <el-tag size="small" :type="aggTypeTag(row.aggregation_type)">{{ aggTypeLabel(row.aggregation_type) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="severity" label="级别" width="80">
              <template #default="{ row }">
                <el-tag size="small" :type="sevType(row.severity)">{{ sevLabel(row.severity) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="status" label="状态" width="90">
              <template #default="{ row }">
                <el-tag size="small" :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="event_count" label="事件数" width="80" />
            <el-table-column prop="noise_reduction" label="降噪率" width="100">
              <template #default="{ row }">
                <span v-if="row.noise_reduction != null" style="color:#67c23a">{{ row.noise_reduction }}%</span>
                <span v-else style="color:#606266">-</span>
              </template>
            </el-table-column>
            <el-table-column prop="created_at" label="创建时间" width="170" />
            <el-table-column label="操作" width="160" fixed="right">
              <template #default="{ row }">
                <el-button v-if="row.status === 'active'" type="warning" link size="small" @click.stop="ackAgg(row.id)">确认</el-button>
                <el-button v-if="row.status === 'acknowledged'" type="success" link size="small" @click.stop="resolveAgg(row.id)">解决</el-button>
                <el-button type="primary" link size="small" @click.stop="showDetail(row)">详情</el-button>
              </template>
            </el-table-column>
          </el-table>

          <div style="display:flex;justify-content:flex-end;margin-top:16px">
            <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="loadAggregations" />
          </div>
        </el-card>
      </el-tab-pane>

      <!-- 聚合规则管理 -->
      <el-tab-pane label="聚合规则" name="rules">
        <el-card class="soc-card">
          <div style="display:flex;justify-content:flex-end;margin-bottom:16px">
            <el-button type="primary" @click="showRuleDialog = true">新建规则</el-button>
          </div>
          <el-table :data="rules" v-loading="rulesLoading"
             >
            <el-table-column prop="name" label="规则名称" min-width="160" />
            <el-table-column prop="aggregation_type" label="聚合类型" width="120">
              <template #default="{ row }">
                <el-tag size="small">{{ aggTypeLabel(row.aggregation_type) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="condition" label="匹配条件" min-width="200" show-overflow-tooltip />
            <el-table-column prop="time_window" label="时间窗口" width="120" />
            <el-table-column prop="is_active" label="状态" width="80">
              <template #default="{ row }">
                <el-tag size="small" :type="row.is_active !== false ? 'success' : 'info'">
                  {{ row.is_active !== false ? '启用' : '禁用' }}
                </el-tag>
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-tab-pane>
    </el-tabs>

    <!-- 聚合详情抽屉 -->
    <el-drawer v-model="detailDrawer" :title="detailData?.title || '聚合详情'" size="60%" :with-header="true">
      <div v-if="detailData" style="padding:0 8px">
        <el-descriptions :column="2" border style="margin-bottom:20px">
          <el-descriptions-item label="标题">{{ detailData.title }}</el-descriptions-item>
          <el-descriptions-item label="聚合类型">
            <el-tag size="small">{{ aggTypeLabel(detailData.aggregation_type) }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="严重程度">
            <el-tag size="small" :type="sevType(detailData.severity)">{{ sevLabel(detailData.severity) }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag size="small" :type="statusType(detailData.status)">{{ statusLabel(detailData.status) }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="事件数">{{ detailData.event_count }}</el-descriptions-item>
          <el-descriptions-item label="降噪率">
            <span v-if="detailData.noise_reduction != null" style="color:#67c23a;font-weight:bold">{{ detailData.noise_reduction }}%</span>
            <span v-else>-</span>
          </el-descriptions-item>
          <el-descriptions-item label="创建时间">{{ detailData.created_at }}</el-descriptions-item>
          <el-descriptions-item label="更新时间">{{ detailData.updated_at }}</el-descriptions-item>
          <el-descriptions-item label="描述" :span="2">{{ detailData.description || '-' }}</el-descriptions-item>
        </el-descriptions>

        <div style="display:flex;gap:8px;margin-bottom:20px">
          <el-button v-if="detailData.status === 'active'" type="warning" @click="ackAgg(detailData.id); detailData.status = 'acknowledged'">确认</el-button>
          <el-button v-if="detailData.status === 'acknowledged'" type="success" @click="resolveAgg(detailData.id); detailData.status = 'resolved'">解决</el-button>
        </div>

        <!-- 关联告警 -->
        <el-card shadow="never" style="background:#1d1d1d;border-color:#2c2e33;margin-bottom:16px">
          <template #header><span style="color:#e0e0e0">关联告警 ({{ detailData.related_alerts?.length || 0 }})</span></template>
          <el-table :data="detailData.related_alerts || []" size="small"
             >
            <el-table-column prop="alert_id" label="告警ID" width="120" />
            <el-table-column prop="title" label="标题" min-width="180" show-overflow-tooltip />
            <el-table-column prop="severity" label="级别" width="80">
              <template #default="{ row }">
                <el-tag size="small" :type="sevType(row.severity)">{{ sevLabel(row.severity) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="source" label="来源" width="100" />
            <el-table-column prop="status" label="状态" width="80">
              <template #default="{ row }">
                <el-tag size="small" :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="created_at" label="时间" width="150" />
          </el-table>
        </el-card>

        <!-- 聚合结果 -->
        <el-card class="soc-card">
          <template #header><span style="color:#e0e0e0">聚合结果</span></template>
          <el-descriptions :column="2" border v-if="detailData.aggregation_result">
            <el-descriptions-item v-for="(val, key) in detailData.aggregation_result" :key="key" :label="key">{{ val }}</el-descriptions-item>
          </el-descriptions>
          <el-empty v-else description="暂无聚合结果" :image-size="60" />
        </el-card>
      </div>
    </el-drawer>

    <!-- 新建规则对话框 -->
    <el-dialog v-model="showRuleDialog" title="新建聚合规则" width="520px">
      <el-form :model="ruleForm" label-width="90px">
        <el-form-item label="规则名称" required>
          <el-input v-model="ruleForm.name" placeholder="输入规则名称" />
        </el-form-item>
        <el-form-item label="聚合类型">
          <el-select v-model="ruleForm.aggregation_type" style="width:100%">
            <el-option label="规则聚合" value="rule" />
            <el-option label="时间窗口" value="time_window" />
            <el-option label="关联聚合" value="correlation" />
            <el-option label="AI聚合" value="ai" />
          </el-select>
        </el-form-item>
        <el-form-item label="匹配条件">
          <el-input v-model="ruleForm.condition" type="textarea" :rows="3" placeholder="如: source=WAF && severity=high" />
        </el-form-item>
        <el-form-item label="时间窗口">
          <el-input v-model="ruleForm.time_window" placeholder="如: 300 (秒)" />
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
import { ref, reactive, computed, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { DataLine, Warning, CircleCheck, SuccessFilled, TrendCharts, Refresh, Search } from '@element-plus/icons-vue'
import api from '../api/index'

// ECharts
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { LineChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

use([LineChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])

const activeTab = ref('list')
const loading = ref(false)
const aggregations = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const filters = reactive({ aggregation_type: '', status: '', severity: '' })
const aggregating = ref(false)

const rules = ref([])
const rulesLoading = ref(false)
const showRuleDialog = ref(false)
const submitting = ref(false)
const ruleForm = reactive({ name: '', aggregation_type: 'rule', condition: '', time_window: '300' })

const detailDrawer = ref(false)
const detailData = ref(null)

const stats = ref({ total: 0, active: 0, acknowledged: 0, resolved: 0, noise_reduction: '0' })
const trendData = ref({ dates: [], critical: [], high: [], medium: [], low: [] })

const statCards = computed(() => [
  { label: '总聚合数', value: stats.value.total, icon: DataLine, color: '#409eff' },
  { label: '活跃', value: stats.value.active, icon: Warning, color: '#f56c6c' },
  { label: '已确认', value: stats.value.acknowledged, icon: CircleCheck, color: '#e6a23c' },
  { label: '已解决', value: stats.value.resolved, icon: SuccessFilled, color: '#67c23a' },
  { label: '降噪率', value: stats.value.noise_reduction + '%', icon: TrendCharts, color: '#9b59b6' },
])

const trendOption = computed(() => ({
  tooltip: { trigger: 'axis' },
  legend: { data: ['严重', '高危', '中危', '低危'], textStyle: { color: '#8b8fa3' }, top: 0 },
  grid: { left: 50, right: 20, top: 35, bottom: 30 },
  xAxis: { type: 'category', data: trendData.value.dates, axisLine: { lineStyle: { color: '#2c2e33' } }, axisLabel: { color: '#8b8fa3', fontSize: 11 } },
  yAxis: { type: 'value', splitLine: { lineStyle: { color: '#2c2e33' } }, axisLabel: { color: '#8b8fa3' } },
  series: [
    { name: '严重', type: 'line', data: trendData.value.critical, smooth: true, itemStyle: { color: '#f56c6c' }, areaStyle: { color: 'rgba(245,108,108,0.08)' } },
    { name: '高危', type: 'line', data: trendData.value.high, smooth: true, itemStyle: { color: '#e6a23c' }, areaStyle: { color: 'rgba(230,162,60,0.08)' } },
    { name: '中危', type: 'line', data: trendData.value.medium, smooth: true, itemStyle: { color: '#409eff' }, areaStyle: { color: 'rgba(64,158,255,0.08)' } },
    { name: '低危', type: 'line', data: trendData.value.low, smooth: true, itemStyle: { color: '#67c23a' }, areaStyle: { color: 'rgba(103,194,58,0.08)' } },
  ],
}))

function sevType(s) { return { critical: 'danger', high: 'warning', medium: '', low: 'info' }[s] || '' }
function sevLabel(s) { return { critical: '严重', high: '高危', medium: '中危', low: '低危' }[s] || s }
function statusType(s) { return { active: 'danger', acknowledged: 'warning', resolved: 'success' }[s] || '' }
function statusLabel(s) { return { active: '活跃', acknowledged: '已确认', resolved: '已解决' }[s] || s }
function aggTypeTag(t) { return { rule: '', time_window: 'warning', correlation: 'success', ai: 'danger' }[t] || '' }
function aggTypeLabel(t) { return { rule: '规则聚合', time_window: '时间窗口', correlation: '关联聚合', ai: 'AI聚合' }[t] || t }

async function loadStats() {
  try {
    const { data } = await api.get('/events/statistics')
    stats.value = {
      total: data.total_aggregations || data.total || 0,
      active: data.active || 0,
      acknowledged: data.acknowledged || 0,
      resolved: data.resolved || 0,
      noise_reduction: data.noise_reduction ?? '0',
    }
  } catch {}
}

async function loadTrends() {
  try {
    const { data } = await api.get('/events/trends', { params: { days: 30 } })
    trendData.value = data.dates
      ? { dates: data.dates, critical: data.critical || [], high: data.high || [], medium: data.medium || [], low: data.low || [] }
      : (Array.isArray(data) ? data.reduce((acc, d) => { acc.dates.push(d.date || d.key); acc.critical.push(d.critical || 0); acc.high.push(d.high || 0); acc.medium.push(d.medium || 0); acc.low.push(d.low || 0); return acc }, { dates: [], critical: [], high: [], medium: [], low: [] }) : { dates: [], critical: [], high: [], medium: [], low: [] })
  } catch {}
}

async function loadAggregations() {
  loading.value = true
  try {
    const params = { limit: pageSize.value, offset: (page.value - 1) * pageSize.value }
    if (filters.aggregation_type) params.aggregation_type = filters.aggregation_type
    if (filters.status) params.status = filters.status
    if (filters.severity) params.severity = filters.severity
    const { data } = await api.get('/events/aggregations', { params })
    aggregations.value = data.items || data.results || []
    total.value = data.total || 0
  } catch {} finally { loading.value = false }
}

async function showDetail(row) {
  try {
    const { data } = await api.get(`/events/aggregations/${row.id}`)
    detailData.value = data
    detailDrawer.value = true
  } catch {}
}

async function manualAggregate() {
  aggregating.value = true
  try {
    const { data } = await api.post('/events/aggregate')
    ElMessage.success(data.message || '聚合完成')
    loadStats()
    loadAggregations()
  } catch {} finally { aggregating.value = false }
}

async function ackAgg(id) {
  try { await api.post(`/events/aggregations/${id}/acknowledge`); ElMessage.success('已确认'); loadAggregations() } catch {}
}

async function resolveAgg(id) {
  try { await api.post(`/events/aggregations/${id}/resolve`); ElMessage.success('已解决'); loadAggregations() } catch {}
}

async function loadRules() {
  rulesLoading.value = true
  try {
    const { data } = await api.get('/events/aggregation/rules')
    rules.value = data.items || data.results || []
  } catch {} finally { rulesLoading.value = false }
}

async function createRule() {
  if (!ruleForm.name) return ElMessage.warning('请输入规则名称')
  submitting.value = true
  try {
    await api.post('/events/aggregation/rules', ruleForm)
    ElMessage.success('创建成功')
    showRuleDialog.value = false
    ruleForm.name = ''; ruleForm.condition = ''; ruleForm.time_window = '300'; ruleForm.aggregation_type = 'rule'
    loadRules()
  } catch {} finally { submitting.value = false }
}

function onTabChange(tab) {
  if (tab === 'rules') loadRules()
}

onMounted(() => { loadStats(); loadTrends(); loadAggregations() })
</script>
