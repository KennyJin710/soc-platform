<template>
  <div class="dashboard" v-loading="loading">
    <!-- 统计卡片 -->
    <div class="stats-grid">
      <StatCard title="资产总数" :value="data.assets?.total || 0" icon="Monitor" color="var(--color-primary)" />
      <StatCard title="在线资产" :value="data.assets?.online || 0" icon="CircleCheck" color="var(--color-success)" />
      <StatCard title="离线资产" :value="data.assets?.offline || 0" icon="CircleClose" color="var(--color-danger)" />
      <StatCard title="漏洞总数" :value="data.vulnerabilities?.total || 0" icon="Warning" color="var(--color-warning)" />
      <StatCard title="严重漏洞" :value="data.vulnerabilities?.critical || 0" icon="Lightning" color="var(--color-danger)" />
      <StatCard title="安全评分" :value="data.security_score ?? 100" icon="Shield" color="var(--color-primary)" suffix="分" />
    </div>

    <!-- 安全评分仪表盘 + 漏洞趋势 -->
    <el-row :gutter="16" class="chart-row">
      <el-col :span="8">
        <RiskChart title="安全评分" :data="[{ name: 'score', value: data.security_score ?? 100 }]" type="gauge" style="--chart-h: 320px" />
      </el-col>
      <el-col :span="16">
        <RiskChart title="漏洞趋势（30天）" :data="trendData" type="line" style="--chart-h: 320px" />
      </el-col>
    </el-row>

    <!-- 分布图表 -->
    <el-row :gutter="16" class="chart-row">
      <el-col :span="12">
        <RiskChart title="资产类型分布" :data="typeChartData" style="--chart-h: 300px" />
      </el-col>
      <el-col :span="12">
        <RiskChart title="风险资产 Top 5" :data="topAssetData" type="bar" style="--chart-h: 300px" />
      </el-col>
    </el-row>

    <!-- 列表区 -->
    <el-row :gutter="16">
      <el-col :span="12">
        <div class="soc-card list-card">
          <div class="list-card__header">
            <span class="list-card__title">最近资产</span>
            <el-button text size="small" @click="$router.push('/assets')">查看全部 →</el-button>
          </div>
          <el-table
            :data="data.recent_assets || []"
            style="width: 100%"
            
            
            size="small"
          >
            <el-table-column prop="name" label="名称" show-overflow-tooltip />
            <el-table-column prop="type" label="类型" width="110" />
            <el-table-column prop="status" label="状态" width="80" align="center">
              <template #default="{ row }">
                <div class="status-cell">
                  <span class="glow-dot" :class="row.status"></span>
                  {{ { online: '在线', offline: '离线', unknown: '未知' }[row.status] || '未知' }}
                </div>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-col>
      <el-col :span="12">
        <div class="soc-card list-card">
          <div class="list-card__header">
            <span class="list-card__title">近期告警</span>
            <el-badge :value="recentAlerts.length" :hidden="recentAlerts.length === 0" type="danger" />
          </div>
          <div class="alert-feed">
            <div v-for="a in recentAlerts" :key="a.id" class="alert-feed__item">
              <div class="alert-feed__dot" :class="sevClass(a.severity)"></div>
              <div class="alert-feed__body">
                <span class="alert-feed__text">{{ a.title }}</span>
                <span class="alert-feed__time">{{ fmtTime(a.triggered_at) }}</span>
              </div>
              <el-tag :type="sevType(a.severity)" size="small" effect="plain" round>{{ a.severity }}</el-tag>
            </div>
            <el-empty v-if="!recentAlerts.length" description="暂无告警" :image-size="40">
              <template #description><span style="color: var(--text-muted); font-size: 13px">一切正常</span></template>
            </el-empty>
          </div>
        </div>
      </el-col>
    </el-row>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import dayjs from 'dayjs'
import relativeTime from 'dayjs/plugin/relativeTime'
import 'dayjs/locale/zh-cn'
import StatCard from '../components/StatCard.vue'
import RiskChart from '../components/RiskChart.vue'
import { dashboardApi } from '../api'

dayjs.extend(relativeTime)
dayjs.locale('zh-cn')

const loading = ref(true)
const data = ref({})
const recentAlerts = ref([])

const typeLabels = {
  physical_server: '物理服务器', virtual_machine: '虚拟机', network_device: '网络设备',
  security_device: '安全设备', storage_device: '存储设备', store_terminal: '门店终端',
  cloud_resource: '云资源', web_application: 'Web 应用',
}

const typeChartData = computed(() => {
  const byType = data.value.assets?.by_type || {}
  return Object.entries(byType).map(([k, v]) => ({ name: typeLabels[k] || k, value: v }))
})

const topAssetData = computed(() => {
  const top = data.value.top_risk_assets || []
  return top.map(a => ({ name: a.name, value: a.risk_score }))
})

const trendData = computed(() => {
  const trend = data.value.trend || {}
  return (trend.dates || []).map((d, i) => ({
    name: d,
    value: trend.vulnerabilities?.[i] || 0,
  }))
})

function sevType(s) { return { critical: 'danger', high: 'warning', medium: '', low: 'info' }[s] || 'info' }
function sevClass(s) { return { critical: 'severity-critical', high: 'severity-high', medium: 'severity-medium', low: 'severity-low' }[s] || '' }

function fmtTime(t) {
  if (!t) return ''
  return dayjs(t).fromNow()
}

onMounted(async () => {
  try {
    const [ov, al] = await Promise.all([
      dashboardApi.overview(),
      dashboardApi.alerts().catch(() => ({ data: [] })),
    ])
    data.value = ov.data || {}
    recentAlerts.value = al.data || []
  } catch (e) {
    console.error(e)
  } finally {
    loading.value = false
  }
})
</script>

<style scoped>
.dashboard {
  max-width: 1440px;
}

/* ── 统计卡片网格 ── */
.stats-grid {
  display: grid;
  grid-template-columns: repeat(6, 1fr);
  gap: 16px;
  margin-bottom: 20px;
}
@media (max-width: 1200px) {
  .stats-grid { grid-template-columns: repeat(3, 1fr); }
}
@media (max-width: 768px) {
  .stats-grid { grid-template-columns: repeat(2, 1fr); }
}

/* ── 图表行 ── */
.chart-row {
  margin-bottom: 16px;
}

/* ── 列表卡片 ── */
.list-card {
  padding: 0;
  display: flex;
  flex-direction: column;
  min-height: 320px;
}

.list-card__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 14px 20px;
  border-bottom: 1px solid var(--border-subtle);
  flex-shrink: 0;
}

.list-card__title {
  font-size: 14px;
  font-weight: 600;
  color: var(--text-primary);
}

/* 状态指示 */
.status-cell {
  display: flex;
  align-items: center;
  gap: 6px;
  justify-content: center;
}

/* 告警流 */
.alert-feed {
  flex: 1;
  overflow-y: auto;
  padding: 8px 12px;
}

.alert-feed__item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 8px;
  border-radius: var(--radius-sm);
  transition: background var(--transition-fast);
}
.alert-feed__item:hover {
  background: var(--bg-hover);
}

.alert-feed__dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  flex-shrink: 0;
}
.alert-feed__dot.severity-critical { background: var(--color-danger); box-shadow: 0 0 6px var(--color-danger); }
.alert-feed__dot.severity-high     { background: var(--color-warning); }
.alert-feed__dot.severity-medium   { background: var(--color-primary); }
.alert-feed__dot.severity-low      { background: var(--color-success); }

.alert-feed__body {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.alert-feed__text {
  font-size: 13px;
  color: var(--text-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.alert-feed__time {
  font-size: 11px;
  color: var(--text-muted);
}
</style>
