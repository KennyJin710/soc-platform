<template>
  <div class="bigscreen" ref="screenRef">
    <div class="top-bar">
      <h1>安全态势感知大屏</h1>
      <div class="clock">{{ clock }}</div>
      <el-button type="primary" link style="color:var(--color-info)" @click="toggleFullscreen">
        <el-icon><FullScreen v-if="!isFullscreen" /><Close v-else /></el-icon>
        {{ isFullscreen ? '退出全屏' : '全屏' }}
      </el-button>
    </div>

    <div class="bs-grid">
      <!-- Left 24% -->
      <div class="bs-col bs-left">
        <div class="bs-card">
          <h3>漏洞趋势 (近30天)</h3>
          <v-chart :option="trendOption" autoresize style="height:100%;min-height:160px" />
        </div>
        <div class="bs-card">
          <h3>风险等级分布</h3>
          <v-chart :option="riskPieOption" autoresize style="height:100%;min-height:160px" />
        </div>
        <div class="bs-card">
          <h3>高危漏洞趋势 (周)</h3>
          <v-chart :option="weeklyTrendOption" autoresize style="height:100%;min-height:160px" />
        </div>
      </div>

      <!-- Center 52% -->
      <div class="bs-col bs-center">
        <div class="bs-card" style="flex:1.2">
          <h3>攻击链路图</h3>
          <v-chart :option="chainOption" autoresize style="height:100%;min-height:200px" />
        </div>
        <div class="bs-card" style="flex:1.5">
          <h3>攻击地理分布</h3>
          <v-chart :option="mapOption" autoresize style="height:100%;min-height:260px" />
        </div>
      </div>

      <!-- Right 24% -->
      <div class="bs-col bs-right">
        <div class="bs-card">
          <h3>安全度量</h3>
          <v-chart :option="metricsOption" autoresize style="height:100%;min-height:200px" />
        </div>
        <div class="bs-card">
          <h3>等保合规率</h3>
          <v-chart :option="complianceOption" autoresize style="height:100%;min-height:160px" />
        </div>
        <div class="bs-card">
          <h3>实时告警</h3>
          <div class="alert-list" ref="alertListRef">
            <div v-for="a in recentAlerts" :key="a.id" class="alert-item">
              <el-tag :type="sevType(a.severity)" size="small">{{ a.severity }}</el-tag>
              <span class="alert-text">{{ a.title }}</span>
              <span class="alert-time">{{ formatTime(a.triggered_at) }}</span>
            </div>
            <el-empty v-if="!recentAlerts.length" description="暂无告警" :image-size="40" />
          </div>
        </div>
      </div>
    </div>

    <!-- 实时状态条 -->
    <div class="status-bar">
      <span class="status-dot online"></span>
      <span>在线资产: <b>{{ realtimeData.active_assets || overview.assets?.online || 0 }}</b></span>
      <span>|</span>
      <span>活跃告警: <b>{{ realtimeData.active_alerts || 0 }}</b></span>
      <span>|</span>
      <span>严重告警: <b style="color:#F56C6C">{{ realtimeData.critical_alerts || 0 }}</b></span>
      <span>|</span>
      <span>运行中扫描: <b>{{ realtimeData.running_scans || 0 }}</b></span>
      <span class="ws-status" :class="{ connected: wsConnected }">
        {{ wsConnected ? '● WebSocket 已连接' : '○ WebSocket 未连接' }}
      </span>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, onUnmounted, computed, nextTick } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { PieChart, LineChart, BarChart, GaugeChart, GraphChart, ScatterChart, EffectScatterChart, MapChart, HeatmapChart } from 'echarts/charts'
import { TitleComponent, TooltipComponent, LegendComponent, GridComponent, VisualMapComponent, GeoComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { registerMap } from 'echarts'
import { dashboardApi } from '../api'
import { complianceApi } from '../api/compliance'
import chinaGeo from '../utils/china-geo.json'

use([PieChart, LineChart, BarChart, GaugeChart, GraphChart, ScatterChart, EffectScatterChart, MapChart, HeatmapChart, TitleComponent, TooltipComponent, LegendComponent, GridComponent, VisualMapComponent, GeoComponent, CanvasRenderer])

registerMap('china', chinaGeo)

const screenRef = ref()
const alertListRef = ref()
const isFullscreen = ref(false)
const clock = ref('')
const recentAlerts = ref([])
const overview = ref({})
const secMetrics = ref({})
const attackChains = ref([])
const geoAttacks = ref([])
const realtimeData = ref({})
const wsConnected = ref(false)
let timer, ws = null

function updateClock() {
  const now = new Date()
  clock.value = now.toLocaleString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function toggleFullscreen() {
  if (!document.fullscreenElement) {
    screenRef.value?.requestFullscreen()
    isFullscreen.value = true
  } else {
    document.exitFullscreen()
    isFullscreen.value = false
  }
}

function onFullscreenChange() { isFullscreen.value = !!document.fullscreenElement }

function formatTime(t) {
  if (!t) return ''
  const d = new Date(t)
  return `${d.getMonth()+1}/${d.getDate()} ${String(d.getHours()).padStart(2,'0')}:${String(d.getMinutes()).padStart(2,'0')}`
}

function sevType(s) { return { critical: 'danger', high: 'warning', medium: '', low: 'info' }[s] || 'info' }

const trendOption = computed(() => {
  const days = overview.value.trend?.dates || []
  const vulnCounts = overview.value.trend?.vulnerabilities || []
  return {
    tooltip: { trigger: 'axis' },
    grid: { left: 40, right: 20, bottom: 30, top: 10 },
    xAxis: { type: 'category', data: days, axisLabel: { color: '#5a7a9a', fontSize: 10 }, axisLine: { lineStyle: { color: '#1a3a5c' } } },
    yAxis: { type: 'value', axisLabel: { color: '#5a7a9a' }, splitLine: { lineStyle: { color: '#1a3a5c' } } },
    series: [{ type: 'line', data: vulnCounts, smooth: true, lineStyle: { color: 'var(--color-info)' }, areaStyle: { color: { type: 'linear', x: 0, y: 0, x2: 0, y2: 1, colorStops: [{ offset: 0, color: 'rgba(0,212,255,0.3)' }, { offset: 1, color: 'rgba(0,212,255,0)' }] } }, itemStyle: { color: 'var(--color-info)' } }],
  }
})

const riskPieOption = computed(() => {
  const data = overview.value.vulnerabilities || {}
  return {
    tooltip: { trigger: 'item' },
    series: [{ type: 'pie', radius: ['45%', '70%'], label: { color: '#cfd3dc', fontSize: 11 }, data: [
      { name: '严重', value: data.critical || 0, itemStyle: { color: '#F56C6C' } },
      { name: '高危', value: data.high || 0, itemStyle: { color: '#E6A23C' } },
      { name: '中危', value: data.medium || 0, itemStyle: { color: '#409EFF' } },
      { name: '低危', value: data.low || 0, itemStyle: { color: '#67C23A' } },
    ] }],
  }
})

const weeklyTrendOption = computed(() => {
  const trend = secMetrics.value.weekly_high_trend || []
  return {
    tooltip: { trigger: 'axis' },
    grid: { left: 60, right: 10, bottom: 30, top: 10 },
    xAxis: { type: 'category', data: trend.map(t => t.week), axisLabel: { color: '#5a7a9a', fontSize: 9, rotate: 15 }, axisLine: { lineStyle: { color: '#1a3a5c' } } },
    yAxis: { type: 'value', axisLabel: { color: '#5a7a9a' }, splitLine: { lineStyle: { color: '#1a3a5c' } } },
    series: [{ type: 'bar', data: trend.map(t => t.count), itemStyle: { color: '#E6A23C', borderRadius: [4, 4, 0, 0] }, barWidth: '40%' }],
  }
})

const metricsOption = computed(() => {
  const m = secMetrics.value
  return {
    series: [
      { type: 'gauge', center: ['25%', '50%'], radius: '60%', startAngle: 200, endAngle: -20, min: 0, max: 100,
        progress: { show: true, width: 10, itemStyle: { color: '#409EFF' } },
        axisLine: { lineStyle: { width: 10, color: [[1, '#1a3a5c']] } },
        axisTick: { show: false }, splitLine: { show: false }, axisLabel: { show: false },
        pointer: { show: false }, anchor: { show: false },
        title: { show: true, offsetCenter: [0, '70%'], color: '#5a7a9a', fontSize: 11 },
        detail: { valueAnimation: true, offsetCenter: [0, '40%'], color: 'var(--color-info)', fontSize: 22, fontWeight: 'bold', formatter: '{value}%' },
        data: [{ value: m.vuln_fix_rate || 0, name: '修复率' }],
      },
      { type: 'gauge', center: ['75%', '50%'], radius: '60%', startAngle: 200, endAngle: -20, min: 0, max: 100,
        progress: { show: true, width: 10, itemStyle: { color: (m.security_score || 0) > 80 ? '#67C23A' : (m.security_score || 0) > 50 ? '#E6A23C' : '#F56C6C' } },
        axisLine: { lineStyle: { width: 10, color: [[1, '#1a3a5c']] } },
        axisTick: { show: false }, splitLine: { show: false }, axisLabel: { show: false },
        pointer: { show: false }, anchor: { show: false },
        title: { show: true, offsetCenter: [0, '70%'], color: '#5a7a9a', fontSize: 11 },
        detail: { valueAnimation: true, offsetCenter: [0, '40%'], color: 'var(--color-success)', fontSize: 22, fontWeight: 'bold', formatter: '{value}' },
        data: [{ value: m.security_score || 0, name: '安全评分' }],
      },
    ],
  }
})

const complianceOption = computed(() => {
  const rate = overview.value.compliance_rate || 0
  return {
    series: [{ type: 'gauge', startAngle: 200, endAngle: -20, min: 0, max: 100,
      progress: { show: true, width: 14, itemStyle: { color: rate > 80 ? '#67C23A' : rate > 60 ? '#E6A23C' : '#F56C6C' } },
      axisLine: { lineStyle: { width: 14, color: [[1, '#1a3a5c']] } },
      axisTick: { show: false }, splitLine: { show: false }, axisLabel: { show: false },
      pointer: { show: false }, anchor: { show: false },
      title: { show: true, offsetCenter: [0, '70%'], color: '#5a7a9a', fontSize: 14 },
      detail: { valueAnimation: true, offsetCenter: [0, '40%'], color: 'var(--color-info)', fontSize: 32, fontWeight: 'bold', formatter: '{value}%' },
      data: [{ value: rate, name: '合规率' }],
    }],
  }
})

const chainOption = computed(() => {
  const chains = attackChains.value.slice(0, 5)
  if (!chains.length) {
    return { title: { text: '暂无攻击链数据', left: 'center', top: 'center', textStyle: { color: '#5a7a9a', fontSize: 14 } } }
  }
  const nodes = []
  const links = []
  const seen = new Set()

  chains.forEach(chain => {
    if (!seen.has(chain.source_ip)) {
      nodes.push({ id: chain.source_ip, name: chain.source_ip, category: 0, symbolSize: 20, itemStyle: { color: '#F56C6C' } })
      seen.add(chain.source_ip)
    }
    chain.steps.forEach((step, i) => {
      const assetId = step.asset || `target-${chain.id}-${i}`
      if (!seen.has(assetId)) {
        nodes.push({ id: assetId, name: step.asset || `步骤${i+1}`, category: 1, symbolSize: 15, itemStyle: { color: '#E6A23C' } })
        seen.add(assetId)
      }
      links.push({ source: chain.source_ip, target: assetId, lineStyle: { color: chain.severity === 'critical' ? '#F56C6C' : chain.severity === 'high' ? '#E6A23C' : '#409EFF', width: 2 }, label: { show: false } })
    })
  })

  return {
    tooltip: { formatter: '{b}' },
    legend: { data: ['攻击源', '目标资产'], textStyle: { color: '#5a7a9a' }, top: 5 },
    series: [{
      type: 'graph', layout: 'force', roam: true,
      categories: [{ name: '攻击源' }, { name: '目标资产' }],
      nodes, links,
      force: { repulsion: 200, edgeLength: [80, 160] },
      label: { show: true, color: '#cfd3dc', fontSize: 10 },
      lineStyle: { curveness: 0.2 },
      emphasis: { focus: 'adjacency', lineStyle: { width: 4 } },
    }],
  }
})

const mapOption = computed(() => {
  const attacks = geoAttacks.value
  const scatterData = attacks.map(a => ({ name: a.location, value: [a.lng, a.lat, a.count], itemStyle: { color: a.type === 'critical' ? '#F56C6C' : a.type === 'high' ? '#E6A23C' : '#409EFF' } }))
  const topCities = [...new Set(attacks.map(a => a.location))].slice(0, 10)

  return {
    tooltip: { trigger: 'item', formatter: (p) => {
      if (p.seriesType === 'effectScatter') return `${p.name}<br/>攻击次数: ${p.value[2]}<br/>类型: ${attacks.find(a => a.location === p.name)?.type || '-'}`
      return p.name
    }},
    visualMap: { min: 0, max: Math.max(...attacks.map(a => a.count), 1), left: 10, bottom: 10, text: ['高', '低'], textStyle: { color: '#5a7a9a' }, inRange: { color: ['#0d1b30', '#1a4a6c', 'var(--color-info)'] }, calculable: true },
    geo: { map: 'china', roam: true, label: { show: false }, itemStyle: { areaColor: '#0d1b30', borderColor: '#1a3a5c' }, emphasis: { itemStyle: { areaColor: '#1a3a5c' } } },
    series: [
      { type: 'map', map: 'china', geoIndex: 0, data: topCities.map(city => ({ name: city, value: attacks.filter(a => a.location === city).reduce((s, a) => s + a.count, 0) })) },
      { type: 'effectScatter', coordinateSystem: 'geo', data: scatterData, symbolSize: (val) => Math.min(val[2] * 3, 25), showEffectOn: 'render', rippleEffect: { brushType: 'stroke' }, label: { show: false } },
    ],
  }
})

function connectWS() {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const wsUrl = `${protocol}//${window.location.host}/api/v1/dashboard/ws/dashboard`
  try {
    ws = new WebSocket(wsUrl)
    ws.onopen = () => { wsConnected.value = true }
    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data)
        if (msg.type === 'realtime_update' && msg.data) {
          realtimeData.value = msg.data.stats || {}
          if (msg.data.alerts && msg.data.alerts.length) {
            recentAlerts.value = msg.data.alerts
          }
        }
      } catch (e) { /* ignore parse errors */ }
    }
    ws.onclose = () => { wsConnected.value = false; setTimeout(connectWS, 10000) }
    ws.onerror = () => { wsConnected.value = false }
  } catch (e) { wsConnected.value = false; setTimeout(connectWS, 15000) }
}

onMounted(async () => {
  updateClock()
  timer = setInterval(updateClock, 1000)
  document.addEventListener('fullscreenchange', onFullscreenChange)
  try {
    const [ov, al, met, comp, chainRes, geoRes] = await Promise.all([
      dashboardApi.overview(),
      dashboardApi.alerts().catch(() => ({ data: [] })),
      complianceApi.metrics().catch(() => ({ data: {} })),
      complianceApi.dashboard().catch(() => ({ data: {} })),
      dashboardApi.attackChain().then(r => r.data || { chains: [] }).catch(() => ({ chains: [] })),
      dashboardApi.geoAttacks().then(r => r.data || { attacks: [] }).catch(() => ({ attacks: [] })),
    ])
    overview.value = ov.data || {}
    overview.value.compliance_rate = comp.data?.overall_rate || 0
    recentAlerts.value = al.data || []
    secMetrics.value = met.data || {}
    attackChains.value = chainRes.chains || []
    geoAttacks.value = geoRes.attacks || []
  } catch (e) { console.error(e) }
  connectWS()
})

onUnmounted(() => {
  clearInterval(timer)
  document.removeEventListener('fullscreenchange', onFullscreenChange)
  if (ws) { ws.onclose = null; ws.close() }
})
</script>

<style scoped>
.bigscreen {
  min-height: 100vh;
  background: #0a1628;
  color: #e5eaf3;
  padding: 12px;
  font-family: 'PingFang SC', 'Microsoft YaHei', sans-serif;
  overflow-x: hidden;
}
.top-bar {
  display: flex;
  align-items: center;
  justify-content: center;
  position: relative;
  height: 50px;
  border-bottom: 1px solid #1a3a5c;
  margin-bottom: 12px;
}
.top-bar h1 {
  margin: 0;
  font-size: clamp(16px, 2.5vw, 26px);
  letter-spacing: 4px;
  background: linear-gradient(90deg, var(--color-primary), var(--color-success));
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
}
.top-bar .clock { position: absolute; right: 20px; color: #5a7a9a; font-size: 13px; }
.top-bar .el-button { position: absolute; left: 20px; }
.bs-grid {
  display: grid;
  grid-template-columns: 1fr 1.8fr 1fr;
  gap: 12px;
  height: calc(100vh - 110px);
  min-height: 400px;
}
.bs-col { display: flex; flex-direction: column; gap: 12px; min-height: 0; }
.bs-card {
  flex: 1;
  min-height: 120px;
  background: rgba(13, 27, 48, 0.8);
  border: 1px solid #1a3a5c;
  border-radius: 8px;
  padding: 12px;
  overflow: auto;
}
.bs-card h3 { margin: 0 0 8px; font-size: clamp(11px, 1.2vw, 14px); color: var(--color-info); letter-spacing: 1px; }
.alert-list, .scan-list { display: flex; flex-direction: column; gap: 6px; }
.alert-item, .scan-item {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 4px 8px;
  background: rgba(0, 212, 255, 0.05);
  border-radius: 4px;
  font-size: clamp(11px, 1.1vw, 13px);
}
.alert-text { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.alert-time { color: #5a7a9a; font-size: 11px; white-space: nowrap; }
.status-bar {
  position: fixed;
  bottom: 0;
  left: 0;
  right: 0;
  height: 28px;
  background: rgba(13, 27, 48, 0.95);
  border-top: 1px solid #1a3a5c;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 0 20px;
  font-size: 12px;
  color: #5a7a9a;
  z-index: 100;
}
.status-bar b { color: var(--color-info); }
.status-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.status-dot.online { background: #67C23A; box-shadow: 0 0 6px #67C23A; }
.ws-status { margin-left: auto; font-size: 11px; }
.ws-status.connected { color: #67C23A; }
.bs-card :deep(.echarts) { width: 100% !important; height: 100% !important; min-height: inherit; }
@media (max-width: 1200px) {
  .bs-grid { grid-template-columns: 1fr 1fr; height: auto; }
  .bs-left { grid-column: 1; }
  .bs-center { grid-column: 2; }
  .bs-right { grid-column: 1 / -1; }
  .bs-right .bs-card { flex: none; min-height: 150px; }
}
@media (max-width: 768px) {
  .bigscreen { padding: 8px; }
  .bs-grid { grid-template-columns: 1fr; height: auto; }
  .bs-left, .bs-center, .bs-right { grid-column: auto; }
  .bs-card { flex: none; min-height: 200px; }
  .top-bar h1 { font-size: 16px; letter-spacing: 2px; }
}
</style>
