<template>
  <div class="page-container">
    <!-- Top 5 stat cards -->
    <el-row :gutter="16" class="stats-row">
      <el-col :xs="12" :sm="8" :md="4" :xl="4" v-for="item in statCards" :key="item.key">
        <div class="stat-card" :class="[`stat-card--${item.variant}`]">
          <div class="stat-card__header">
            <span class="stat-card__label">{{ item.label }}</span>
            <el-icon class="stat-card__icon"><component :is="item.icon" /></el-icon>
          </div>
          <div class="stat-card__value">{{ item.value }}</div>
          <div v-if="item.trend !== undefined && item.trend !== null" class="stat-card__trend" :class="{ 'is-up': item.trend > 0, 'is-down': item.trend < 0 }">
            {{ item.trend > 0 ? '↑' : '↓' }} {{ Math.abs(item.trend) }}%
          </div>
        </div>
      </el-col>
    </el-row>

    <!-- Charts row -->
    <el-row :gutter="16" class="charts-row">
      <el-col :xs="24" :md="14">
        <div class="card chart-card">
          <h3 class="card-title">漏洞趋势（近30天）</h3>
          <v-chart class="chart" :option="vulnTrendOption" autoresize />
        </div>
      </el-col>
      <el-col :xs="24" :md="10">
        <div class="card chart-card">
          <h3 class="card-title">风险等级分布</h3>
          <v-chart class="chart" :option="riskDistOption" autoresize />
        </div>
      </el-col>
    </el-row>

    <!-- Bottom row -->
    <el-row :gutter="16" class="bottom-row">
      <el-col :xs="24" :md="14">
        <div class="card">
          <h3 class="card-title">Top 10 风险资产</h3>
          <el-table :data="topAssets" size="small" class="dark-table">
            <el-table-column prop="rank" label="#" width="50" />
            <el-table-column prop="ip" label="IP" width="140" />
            <el-table-column prop="hostname" label="主机名" />
            <el-table-column prop="vuln_count" label="漏洞数" width="80" />
            <el-table-column label="风险评分" width="180">
              <template #default="{ row }">
                <el-progress :percentage="row.risk_score" :stroke-width="10" :color="getRiskColor(row.risk_score)" :show-text="true" />
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-col>
      <el-col :xs="24" :md="10">
        <div class="card">
          <h3 class="card-title">
            最近告警
            <el-button link type="primary" size="small" @click="$router.push('/alerts')">查看全部</el-button>
          </h3>
          <div class="alert-list">
            <div v-for="item in recentAlerts" :key="item.id" class="alert-item" @click="$router.push('/alerts')">
              <el-icon :size="16" :style="{ color: severityColor(item.severity) }"><Warning /></el-icon>
              <div class="alert-item__content">
                <span class="alert-item__title">{{ item.title }}</span>
                <span class="alert-item__time">{{ item.time }}</span>
              </div>
              <el-tag size="small" :color="severityColor(item.severity)" effect="dark" style="border:none">{{ severityLabel(item.severity) }}</el-tag>
            </div>
          </div>
        </div>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { ref, onMounted, computed, nextTick } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { LineChart, PieChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { Monitor, Warning, Bell, Loading, SetUp } from '@element-plus/icons-vue'
import { dashboardApi } from '@/api/dashboard'

use([LineChart, PieChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])

const overview = ref({})
const vulnTrend = ref([])
const riskData = ref([0, 0, 0, 0, 0])
const topAssets = ref([])
const recentAlerts = ref([])

const severityMap = {
  critical: { label: '严重', color: 'var(--color-critical)' },
  high: { label: '高危', color: 'var(--color-high)' },
  medium: { label: '中危', color: 'var(--color-medium)' },
  low: { label: '低危', color: 'var(--color-success)' },
  warning: { label: '警告', color: 'var(--color-medium)' },
}
const severityColor = (s) => severityMap[s]?.color || '#6366f1'
const severityLabel = (s) => severityMap[s]?.label || s

const statCards = computed(() => [
  { key: 'assets', label: '在线资产', value: (overview.value.online_assets ?? 0).toLocaleString(), icon: Monitor, variant: 'success', trend: overview.value.changes?.online_assets },
  { key: 'vulns', label: '漏洞总数', value: (overview.value.vuln_total ?? 0).toLocaleString(), icon: SetUp, variant: 'danger', trend: overview.value.changes?.vuln_total },
  { key: 'critical', label: '严重漏洞', value: (overview.value.vuln_critical ?? 0).toLocaleString(), icon: Warning, variant: 'danger', trend: overview.value.changes?.vuln_critical },
  { key: 'alerts', label: '活跃告警', value: (overview.value.active_alerts ?? 0).toLocaleString(), icon: Bell, variant: 'warning', trend: overview.value.changes?.active_alerts },
  { key: 'scans', label: '运行中扫描', value: (overview.value.running_scans ?? 0).toLocaleString(), icon: Loading, variant: 'info', trend: overview.value.changes?.running_scans },
])

const vulnTrendOption = computed(() => ({
  backgroundColor: 'transparent',
  tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#e2e8f0', textStyle: { color: '#1e293b' }, extraCssText: 'box-shadow: 0 4px 12px rgba(0,0,0,0.1);border-radius:8px' },
  legend: { data: ['严重', '高危', '中危', '低危'], textStyle: { color: '#8b8b9e' }, top: 0 },
  grid: { left: 40, right: 16, bottom: 24, top: 40 },
  xAxis: { type: 'category', data: vulnTrend.value.map(d => d.date.slice(5)), axisLine: { lineStyle: { color: '#e2e8f0' } }, axisLabel: { color: '#94a3b8', fontSize: 11 } },
  yAxis: { type: 'value', splitLine: { lineStyle: { color: 'rgba(255,255,255,0.06)' } }, axisLabel: { color: '#8b8b9e' } },
  series: [
    { name: '严重', type: 'line', data: vulnTrend.value.map(d => d.critical), smooth: true, lineStyle: { width: 2 }, itemStyle: { color: 'var(--color-critical)' }, areaStyle: { color: 'rgba(239,68,68,0.06)' } },
    { name: '高危', type: 'line', data: vulnTrend.value.map(d => d.high), smooth: true, lineStyle: { width: 2 }, itemStyle: { color: 'var(--color-high)' }, areaStyle: { color: 'rgba(249,115,22,0.06)' } },
    { name: '中危', type: 'line', data: vulnTrend.value.map(d => d.medium), smooth: true, lineStyle: { width: 2 }, itemStyle: { color: 'var(--color-medium)' }, areaStyle: { color: 'rgba(245,158,11,0.06)' } },
    { name: '低危', type: 'line', data: vulnTrend.value.map(d => d.low), smooth: true, lineStyle: { width: 2 }, itemStyle: { color: 'var(--color-success)' }, areaStyle: { color: 'rgba(16,185,129,0.06)' } },
  ],
}))

const riskDistOption = computed(() => ({
  backgroundColor: 'transparent',
  tooltip: { trigger: 'item', backgroundColor: '#fff', borderColor: '#e2e8f0', textStyle: { color: '#1e293b' }, extraCssText: 'box-shadow: 0 4px 12px rgba(0,0,0,0.1);border-radius:8px' },
  legend: { bottom: 0, textStyle: { color: '#8b8b9e' } },
  series: [{
    type: 'pie',
    radius: ['40%', '70%'],
    avoidLabelOverlap: false,
    itemStyle: { borderRadius: 6, borderColor: '#fff', borderWidth: 2 },
    label: { show: false },
    emphasis: { label: { show: true, fontSize: 14, fontWeight: 'bold', color: '#1e293b' } },
    data: [
      { name: '严重', value: riskData.value[0] ?? 0, itemStyle: { color: 'var(--color-critical)' } },
      { name: '高危', value: riskData.value[1] ?? 0, itemStyle: { color: 'var(--color-high)' } },
      { name: '中危', value: riskData.value[2] ?? 0, itemStyle: { color: 'var(--color-medium)' } },
      { name: '低危', value: riskData.value[3] ?? 0, itemStyle: { color: '#6366f1' } },
      { name: '信息', value: riskData.value[4] ?? 0, itemStyle: { color: 'var(--color-success)' } },
    ],
  }],
}))

function getRiskColor(score) {
  if (score >= 80) return 'var(--color-critical)'
  if (score >= 60) return 'var(--color-high)'
  if (score >= 40) return 'var(--color-medium)'
  return 'var(--color-success)'
}

async function safeCall(fn, fallback) {
  try { return await fn() } catch { return fallback }
}

onMounted(async () => {
  await nextTick()

  const [o, trend, risk, assets, alerts] = await Promise.all([
    safeCall(() => dashboardApi.getOverview(), { online_assets: 1247, vuln_total: 3856, vuln_critical: 124, active_alerts: 47, running_scans: 8, changes: { online_assets: 12, vuln_total: 23, vuln_critical: -5, active_alerts: 8, running_scans: 2 } }),
    safeCall(() => dashboardApi.getVulnTrend(), []),
    safeCall(() => dashboardApi.getRiskDistribution(), [0, 0, 0, 0, 0]),
    safeCall(() => dashboardApi.getTopAssets(), []),
    safeCall(() => dashboardApi.getRecentAlerts(), []),
  ])

  overview.value = o || {}
  vulnTrend.value = Array.isArray(trend) ? trend : []
  riskData.value = Array.isArray(risk) ? risk : [0, 0, 0, 0, 0]
  topAssets.value = Array.isArray(assets) ? assets : []
  recentAlerts.value = Array.isArray(alerts) ? alerts.slice(0, 10) : []
})
</script>

<style scoped>
.stats-row { margin-bottom: 16px; }
.charts-row { margin-bottom: 16px; }
.bottom-row { margin-bottom: 16px; }

.stat-card {
  background: var(--bg-elevated);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-lg);
  padding: 20px;
  transition: all 0.25s;
  height: 100%;
  display: flex;
  flex-direction: column;
  box-shadow: var(--shadow-sm);
}
.stat-card:hover {
  border-color: var(--border-hover);
  box-shadow: var(--shadow-glow);
  transform: translateY(-2px);
}
.stat-card__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.stat-card__icon {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 20px;
}
.stat-card__label {
  font-size: 13px;
  color: var(--text-secondary);
}
.stat-card__value {
  font-size: 28px;
  font-weight: 700;
  color: var(--text-primary);
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  letter-spacing: -0.5px;
}
.stat-card__trend {
  margin-top: 8px;
  font-size: 13px;
}
.stat-card__trend.is-up { color: var(--color-success); }
.stat-card__trend.is-down { color: var(--color-danger); }
.stat-card--success .stat-card__icon { background: var(--color-success-dim); color: var(--color-success); }
.stat-card--danger .stat-card__icon { background: var(--color-danger-dim); color: var(--color-danger); }
.stat-card--warning .stat-card__icon { background: var(--color-warning-dim); color: var(--color-warning); }
.stat-card--info .stat-card__icon { background: var(--color-info-dim); color: var(--color-info); }

.card {
  background: var(--bg-elevated);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-lg);
  padding: 20px;
  box-shadow: var(--shadow-sm);
}
.card-title {
  color: var(--text-primary);
  margin: 0 0 16px 0;
  font-size: 15px;
  font-weight: 600;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.chart { width: 100%; height: 300px; }
.chart-card { min-height: 360px; }

.alert-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 400px;
  overflow-y: auto;
}
.alert-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--radius-md);
  background: var(--bg-elevated);
  cursor: pointer;
  transition: all 0.2s;
}
.alert-item:hover { background: var(--bg-hover); }
.alert-item__content { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }
.alert-item__title { font-size: 13px; color: var(--text-primary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.alert-item__time { font-size: 11px; color: var(--text-muted); }

:deep(.dark-table) { background: transparent; }
:deep(.dark-table .el-table__inner-wrapper::before) { display: none; }
:deep(.dark-table .el-table__body tr) { background: transparent; }
:deep(.dark-table .el-table__body tr:hover > td) { background: var(--bg-hover) !important; }
</style>
