<template>
  <div class="siem-center">
    <!-- 顶部标题 -->
    <div class="page-header">
      <h2>SIEM 中心</h2>
      <div>
        <el-button :icon="Refresh" @click="loadSummary" :loading="loading">刷新</el-button>
      </div>
    </div>

    <!-- 统计卡片 -->
    <el-row :gutter="16" class="stat-row">
      <el-col :span="4">
        <el-card shadow="hover" class="stat-card blue">
          <div class="stat-value">{{ summary.total_alerts_today?.toLocaleString() || 0 }}</div>
          <div class="stat-label">今日告警</div>
        </el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="hover" class="stat-card red">
          <div class="stat-value">{{ summary.critical_count || 0 }}</div>
          <div class="stat-label">🔴 Critical</div>
        </el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="hover" class="stat-card orange">
          <div class="stat-value">{{ summary.high_count || 0 }}</div>
          <div class="stat-label">🟠 High</div>
        </el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="hover" class="stat-card green">
          <div class="stat-value">{{ summary.resolved_count || 0 }}</div>
          <div class="stat-label">已处理 ({{ summary.resolve_rate || 0 }}%)</div>
        </el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="hover" class="stat-card purple">
          <div class="stat-value">{{ summary.agent_online_rate || 0 }}%</div>
          <div class="stat-label">Agent 在线 ({{ summary.agent_active || 0 }}/{{ summary.agent_total || 0 }})</div>
        </el-card>
      </el-col>
      <el-col :span="4">
        <el-card shadow="hover" class="stat-card teal">
          <div class="stat-value">{{ summary.medium_count || 0 }}</div>
          <div class="stat-label">🟡 Medium</div>
        </el-card>
      </el-col>
    </el-row>

    <!-- 图表行 -->
    <el-row :gutter="16" class="chart-row">
      <el-col :span="14">
        <el-card shadow="hover">
          <template #header><span>告警趋势（近7天）</span></template>
          <v-chart :option="trendOption" autoresize style="height: 280px" />
        </el-card>
      </el-col>
      <el-col :span="10">
        <el-card shadow="hover">
          <template #header><span>Top5 告警类型</span></template>
          <div class="top-types">
            <div v-for="(t, i) in summary.top5_alert_types || []" :key="i" class="top-type-item">
              <div class="type-info">
                <span class="type-rank">{{ i + 1 }}</span>
                <span class="type-name">{{ t.name }}</span>
              </div>
              <div class="type-bar-wrap">
                <div class="type-bar" :style="{ width: t.percentage + '%', background: barColors[i] }"></div>
              </div>
              <span class="type-count">{{ t.count }} ({{ t.percentage }}%)</span>
            </div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <!-- Top10 源 IP -->
    <el-card shadow="hover" class="ip-row">
      <template #header><span>Top10 告警源 IP</span></template>
      <div class="ip-bars">
        <div v-for="(ip, i) in summary.top10_source_ips || []" :key="i" class="ip-item">
          <span class="ip-rank">{{ i + 1 }}</span>
          <span class="ip-addr">{{ ip.ip }}</span>
          <div class="ip-bar-wrap">
            <div class="ip-bar" :style="{ width: (ip.count / maxIpCount * 100) + '%' }"></div>
          </div>
          <span class="ip-count">{{ ip.count }} alerts</span>
        </div>
      </div>
    </el-card>

    <!-- 告警列表 -->
    <el-card shadow="hover" class="alert-table-card">
      <template #header>
        <div class="alert-header">
          <span>最近告警</span>
          <div class="alert-filters">
            <el-select v-model="filters.level" placeholder="级别" clearable size="small" style="width:110px" @change="loadAlerts">
              <el-option label="Critical" value="critical" />
              <el-option label="High" value="high" />
              <el-option label="Medium" value="medium" />
              <el-option label="Low" value="low" />
            </el-select>
            <el-select v-model="filters.status" placeholder="状态" clearable size="small" style="width:120px" @change="loadAlerts">
              <el-option label="新告警" value="new" />
              <el-option label="已确认" value="acknowledged" />
              <el-option label="已处理" value="resolved" />
            </el-select>
            <el-input v-model="filters.search" placeholder="搜索" clearable size="small" style="width:160px" @clear="loadAlerts" @keyup.enter="loadAlerts">
              <template #prefix><el-icon><Search /></el-icon></template>
            </el-input>
          </div>
        </div>
      </template>
      <el-table :data="alerts.items" stripe size="small" v-loading="alertLoading" @sort-change="onSortChange">
        <el-table-column label="时间" width="100">
          <template #default="{ row }">{{ formatTime(row.timestamp) }}</template>
        </el-table-column>
        <el-table-column label="级别" width="90" align="center">
          <template #default="{ row }">
            <el-tag :type="levelType(row.rule_level_label)" size="small" effect="dark">{{ levelLabel(row.rule_level_label) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="agent_name" label="Agent" width="140" />
        <el-table-column prop="rule_description" label="规则描述" min-width="280" show-overflow-tooltip />
        <el-table-column prop="source_ip" label="源 IP" width="140" />
        <el-table-column label="状态" width="90" align="center">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="120" fixed="right">
          <template #default="{ row }">
            <el-button type="primary" link size="small">查看</el-button>
            <el-button v-if="row.status === 'new'" type="success" link size="small" @click="ackAlert(row)">确认</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div class="pagination-wrap">
        <el-pagination background layout="total, prev, pager, next" :total="alerts.total" :page-size="20" v-model:current-page="currentPage" @current-change="loadAlerts" />
      </div>
    </el-card>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { BarChart, LineChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { Refresh, Search } from '@element-plus/icons-vue'
import { siemApi } from '../api'

use([BarChart, LineChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])

const summary = ref({})
const alerts = ref({ total: 0, items: [] })
const loading = ref(false)
const alertLoading = ref(false)
const currentPage = ref(1)
const filters = ref({ level: '', status: '', search: '' })
const barColors = ['#409EFF', '#E6A23C', '#67C23A', '#F56C6C', '#909399']

const maxIpCount = computed(() => {
  const ips = summary.value.top10_source_ips || []
  return ips.length ? Math.max(...ips.map(i => i.count)) : 1
})

const trendOption = computed(() => {
  const trend = summary.value.trend_7d || []
  return {
    tooltip: { trigger: 'axis' },
    legend: { data: ['Critical', 'High', 'Medium', 'Low'], bottom: 0 },
    grid: { left: 50, right: 20, top: 20, bottom: 40 },
    xAxis: { type: 'category', data: trend.map(t => t.date.slice(5)) },
    yAxis: { type: 'value' },
    series: [
      { name: 'Critical', type: 'bar', stack: 'a', data: trend.map(t => t.critical), itemStyle: { color: '#F56C6C' } },
      { name: 'High', type: 'bar', stack: 'a', data: trend.map(t => t.high), itemStyle: { color: '#E6A23C' } },
      { name: 'Medium', type: 'bar', stack: 'a', data: trend.map(t => t.medium), itemStyle: { color: '#FAD33C' } },
      { name: 'Low', type: 'bar', stack: 'a', data: trend.map(t => t.low), itemStyle: { color: '#409EFF' } },
    ],
  }
})

function formatTime(ts) {
  if (!ts) return ''
  const d = new Date(ts)
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}

function levelType(label) {
  return { critical: 'danger', high: 'warning', medium: '', low: 'info' }[label] || 'info'
}
function levelLabel(label) {
  return { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }[label] || label
}
function statusType(s) {
  return { new: 'danger', acknowledged: 'warning', resolved: 'success' }[s] || 'info'
}
function statusLabel(s) {
  return { new: '新告警', acknowledged: '已确认', resolved: '已处理' }[s] || s
}

async function loadSummary() {
  loading.value = true
  try {
    const { data } = await siemApi.summary()
    summary.value = data
  } finally {
    loading.value = false
  }
}

async function loadAlerts() {
  alertLoading.value = true
  try {
    const params = { offset: (currentPage.value - 1) * 20, limit: 20 }
    if (filters.value.level) params.level = filters.value.level
    if (filters.value.status) params.status = filters.value.status
    if (filters.value.search) params.search = filters.value.search
    const { data } = await siemApi.alerts(params)
    alerts.value = data
  } finally {
    alertLoading.value = false
  }
}

function ackAlert(row) {
  row.status = 'acknowledged'
}

function onSortChange() { loadAlerts() }

onMounted(() => {
  loadSummary()
  loadAlerts()
})
</script>

<style scoped>
.siem-center { padding: 0; }
.page-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
.page-header h2 { margin: 0; font-size: 20px; color: #303133; }

.stat-row { margin-bottom: 16px; }
.stat-card { text-align: center; cursor: pointer; transition: transform 0.2s; }
.stat-card:hover { transform: translateY(-2px); }
.stat-value { font-size: 28px; font-weight: 700; line-height: 1.2; }
.stat-label { font-size: 13px; color: #909399; margin-top: 4px; }
.stat-card.blue .stat-value { color: #409EFF; }
.stat-card.red .stat-value { color: #F56C6C; }
.stat-card.orange .stat-value { color: #E6A23C; }
.stat-card.green .stat-value { color: #67C23A; }
.stat-card.purple .stat-value { color: #9B59B6; }
.stat-card.teal .stat-value { color: #13C2C2; }

.chart-row { margin-bottom: 16px; }
.top-types { padding: 4px 0; }
.top-type-item { display: flex; align-items: center; margin-bottom: 12px; gap: 10px; }
.type-rank { width: 20px; height: 20px; border-radius: 50%; background: #409EFF; color: #fff; display: flex; align-items: center; justify-content: center; font-size: 12px; flex-shrink: 0; }
.type-name { width: 100px; flex-shrink: 0; font-size: 13px; }
.type-bar-wrap { flex: 1; height: 16px; background: #f5f7fa; border-radius: 8px; overflow: hidden; }
.type-bar { height: 100%; border-radius: 8px; transition: width 0.5s; }
.type-count { width: 90px; text-align: right; font-size: 12px; color: #909399; flex-shrink: 0; }

.ip-row { margin-bottom: 16px; }
.ip-item { display: flex; align-items: center; margin-bottom: 8px; gap: 10px; }
.ip-rank { width: 18px; text-align: center; font-size: 12px; color: #909399; flex-shrink: 0; }
.ip-addr { width: 120px; font-family: monospace; font-size: 13px; flex-shrink: 0; }
.ip-bar-wrap { flex: 1; height: 12px; background: #f5f7fa; border-radius: 6px; overflow: hidden; }
.ip-bar { height: 100%; background: linear-gradient(90deg, #409EFF, #F56C6C); border-radius: 6px; transition: width 0.5s; }
.ip-count { width: 90px; text-align: right; font-size: 12px; color: #909399; flex-shrink: 0; }

.alert-table-card { margin-bottom: 16px; }
.alert-header { display: flex; justify-content: space-between; align-items: center; }
.alert-filters { display: flex; gap: 8px; }
.pagination-wrap { display: flex; justify-content: flex-end; margin-top: 12px; }
</style>
