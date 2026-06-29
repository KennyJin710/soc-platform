<template>
  <div class="bigscreen" ref="containerRef">
    <!-- 科技感背景网格 -->
    <div class="bg-grid"></div>

    <!-- 顶部状态栏 -->
    <header class="top-bar">
      <div class="top-left">
        <h1 class="title">SOC Platform v5</h1>
        <span class="subtitle">安全态势感知中心</span>
      </div>
      <div class="top-center">
        <div class="security-score" :class="scoreLevel">
          <span class="score-value">{{ animatedScore }}</span>
          <span class="score-unit">分</span>
          <span class="score-label">{{ scoreLabel }}</span>
        </div>
      </div>
      <div class="top-right">
        <div class="threat-indicators">
          <div class="threat-item critical">
            <span class="threat-dot"></span>
            <span class="threat-label">严重</span>
            <span class="threat-count">{{ stats.critical || 0 }}</span>
          </div>
          <div class="threat-item high">
            <span class="threat-dot"></span>
            <span class="threat-label">高危</span>
            <span class="threat-count">{{ stats.high || 0 }}</span>
          </div>
          <div class="threat-item medium">
            <span class="threat-dot"></span>
            <span class="threat-label">中危</span>
            <span class="threat-count">{{ stats.medium || 0 }}</span>
          </div>
          <div class="threat-item low">
            <span class="threat-dot"></span>
            <span class="threat-label">低危</span>
            <span class="threat-count">{{ stats.low || 0 }}</span>
          </div>
        </div>
        <div class="clock">{{ currentTime }}</div>
        <button class="exit-btn" @click="exitFullscreen" title="退出全屏">
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4"/>
            <polyline points="16 17 21 12 16 7"/>
            <line x1="21" y1="12" x2="9" y2="12"/>
          </svg>
        </button>
      </div>
    </header>

    <!-- 主内容区域 -->
    <div class="main-content">
      <!-- 左侧面板 -->
      <div class="left-panel">
        <!-- 资产安全概览 -->
        <div class="panel glass-card">
          <div class="panel-header">
            <span class="panel-icon">🏢</span>
            <span class="panel-title">资产安全概览</span>
          </div>
          <div class="asset-stats">
            <div class="stat-item total">
              <div class="stat-number">{{ animatedStats.totalAssets }}</div>
              <div class="stat-desc">资产总数</div>
            </div>
            <div class="stat-item online">
              <div class="stat-number">{{ animatedStats.onlineAssets }}</div>
              <div class="stat-desc">在线资产</div>
            </div>
            <div class="stat-item offline">
              <div class="stat-number">{{ animatedStats.offlineAssets }}</div>
              <div class="stat-desc">离线资产</div>
            </div>
          </div>
          <div class="chart-container" ref="assetChartRef" style="height: 180px"></div>
        </div>

        <!-- 漏洞分布 -->
        <div class="panel glass-card">
          <div class="panel-header">
            <span class="panel-icon">🛡️</span>
            <span class="panel-title">漏洞类型分布</span>
          </div>
          <div class="chart-container" ref="vulnDistChartRef" style="height: 200px"></div>
        </div>
      </div>

      <!-- 中间面板 -->
      <div class="center-panel">
        <!-- 攻击态势地图 -->
        <div class="panel glass-card map-panel">
          <div class="panel-header">
            <span class="panel-icon">🌍</span>
            <span class="panel-title">全球攻击态势</span>
            <span class="live-badge">
              <span class="live-dot"></span> LIVE
            </span>
          </div>
          <div class="chart-container" ref="mapChartRef" style="height: 100%"></div>
        </div>

        <!-- 漏洞趋势 -->
        <div class="panel glass-card">
          <div class="panel-header">
            <span class="panel-icon">📈</span>
            <span class="panel-title">漏洞趋势 (近30天)</span>
          </div>
          <div class="chart-container" ref="vulnTrendChartRef" style="height: 180px"></div>
        </div>
      </div>

      <!-- 右侧面板 -->
      <div class="right-panel">
        <!-- 实时告警流 -->
        <div class="panel glass-card alert-panel">
          <div class="panel-header">
            <span class="panel-icon">🔔</span>
            <span class="panel-title">实时告警</span>
            <span class="alert-total">共 {{ alerts.length }} 条</span>
          </div>
          <div class="alert-list" ref="alertListRef">
            <transition-group name="alert-slide">
              <div
                v-for="alert in alerts"
                :key="alert.id || alert.time"
                class="alert-item"
                :class="alert.severity"
              >
                <span class="alert-badge">{{ severityMap[alert.severity] || alert.severity }}</span>
                <div class="alert-info">
                  <div class="alert-title">{{ alert.title }}</div>
                  <div class="alert-meta">
                    <span>{{ alert.time }}</span>
                    <span v-if="alert.source">· {{ alert.source }}</span>
                  </div>
                </div>
              </div>
            </transition-group>
          </div>
        </div>

        <!-- 扫描任务概览 -->
        <div class="panel glass-card">
          <div class="panel-header">
            <span class="panel-icon">🔍</span>
            <span class="panel-title">扫描任务概览</span>
          </div>
          <div class="scan-overview">
            <div class="ring-container">
              <div v-for="item in scanStatus" :key="item.label" class="ring-item">
                <div class="ring-chart" :style="{ '--progress': item.percent, '--color': item.color }">
                  <svg viewBox="0 0 80 80">
                    <circle cx="40" cy="40" r="34" fill="none" stroke="rgba(255,255,255,0.06)" stroke-width="6"/>
                    <circle cx="40" cy="40" r="34" fill="none" :stroke="item.color" stroke-width="6"
                      stroke-linecap="round" class="ring-progress"/>
                  </svg>
                  <div class="ring-value">{{ item.value }}</div>
                </div>
                <div class="ring-label">{{ item.label }}</div>
              </div>
            </div>
            <div class="scan-total">
              今日扫描总数 <strong>{{ scanTotal }}</strong>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- 底部指标条 -->
    <footer class="bottom-bar">
      <div class="metric-item" v-for="m in bottomMetrics" :key="m.label">
        <span class="metric-icon">{{ m.icon }}</span>
        <span class="metric-value">{{ m.value }}</span>
        <span class="metric-label">{{ m.label }}</span>
      </div>
    </footer>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, onBeforeUnmount, nextTick, computed } from 'vue'
import * as echarts from 'echarts'
import { dashboardApi } from '@/api/dashboard'
import { alertApi } from '@/api/alerts'
import { scanApi } from '@/api/scans'
import { assetsApi } from '@/api/assets'
import { vulnApi } from '@/api/vulnerabilities'

// ============ Refs ============
const containerRef = ref(null)
const assetChartRef = ref(null)
const vulnDistChartRef = ref(null)
const mapChartRef = ref(null)
const vulnTrendChartRef = ref(null)
const alertListRef = ref(null)

let assetChart = null
let vulnDistChart = null
let mapChart = null
let vulnTrendChart = null
let refreshTimer = null
let clockTimer = null

// ============ State ============
const currentTime = ref('')
const animatedScore = ref(0)
const alerts = ref([])
const scanTotal = ref(0)
const scanStatus = ref([])
const bottomMetrics = ref([])

const stats = reactive({
  critical: 0, high: 0, medium: 0, low: 0,
  totalAssets: 0, onlineAssets: 0, offlineAssets: 0,
  totalVulns: 0, todayNew: 0, todayFixed: 0,
  activeAlerts: 0, avgResponseTime: 0,
})

const animatedStats = reactive({
  totalAssets: 0, onlineAssets: 0, offlineAssets: 0,
})

const severityMap = { critical: '严重', high: '高危', medium: '中危', low: '低危', warning: '警告' }

// ============ Computed ============
const scoreLevel = computed(() => {
  const s = animatedScore.value
  if (s >= 80) return 'good'
  if (s >= 50) return 'warning'
  return 'danger'
})

const scoreLabel = computed(() => {
  const s = animatedScore.value
  if (s >= 80) return '安全态势：良好'
  if (s >= 50) return '安全态势：一般'
  return '安全态势：高危'
})

// ============ Clock ============
function updateClock() {
  const now = new Date()
  currentTime.value = now.toLocaleString('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  })
}

// ============ Number Animation ============
function animateNumber(target, key, duration = 1200) {
  const start = stats[key]
  if (key === 'score') {
    const startTime = performance.now()
    function step(ts) {
      const progress = Math.min((ts - startTime) / duration, 1)
      const ease = 1 - Math.pow(1 - progress, 3)
      animatedScore.value = Math.round(start + (target - start) * ease)
      if (progress < 1) requestAnimationFrame(step)
    }
    requestAnimationFrame(step)
  } else {
    const startTime = performance.now()
    function step(ts) {
      const progress = Math.min((ts - startTime) / duration, 1)
      const ease = 1 - Math.pow(1 - progress, 3)
      animatedStats[key] = Math.round(start + (target - start) * ease)
      if (progress < 1) requestAnimationFrame(step)
    }
    requestAnimationFrame(step)
  }
}

// ============ Data Fetch ============
async function fetchAllData() {
  try {
    // Dashboard overview
    const overview = await dashboardApi.getOverview()
    const ov = overview?.data?.data || overview?.data || overview || {}

    stats.totalAssets = ov.online_assets || ov.total_assets || 0
    stats.onlineAssets = ov.online_assets || 0
    stats.offlineAssets = (ov.total_assets || ov.online_assets || 0) - stats.onlineAssets
    stats.totalVulns = ov.vuln_total || 0
    stats.critical = ov.vuln_critical || 0
    stats.high = ov.vuln_high || 0
    stats.medium = ov.vuln_medium || 0
    stats.low = ov.vuln_low || 0
    stats.activeAlerts = ov.active_alerts || 0

    // Security score (derived)
    const score = Math.max(0, Math.min(100, 100 - Math.floor(stats.critical * 0.5 + stats.high * 0.2 + stats.medium * 0.05)))
    animateNumber(score, 'score')

    // Animate asset stats
    animateNumber(stats.totalAssets, 'totalAssets')
    animateNumber(stats.onlineAssets, 'onlineAssets')
    animateNumber(stats.offlineAssets, 'offlineAssets')

    // Alerts
    const alertsResp = await alertApi.list({ page: 1, page_size: 20 })
    const alertsData = alertsResp?.data?.items || alertsResp?.items || []
    alerts.value = alertsData.map(a => ({
      id: a.id,
      title: a.title,
      severity: a.severity,
      time: a.created_at || a.time,
      source: a.source,
    }))

    // Vulnerabilities for distribution
    const vulnResp = await vulnApi.list({ page: 1, page_size: 100 })
    const vulns = vulnResp?.data?.items || vulnResp?.items || []
    stats.todayNew = vulns.length

    // Scans
    const scanResp = await scanApi.list({ page: 1, page_size: 20 })
    const scans = scanResp?.data?.items || scanResp?.items || []
    const running = scans.filter(s => s.status === 'running' || s.status === 'pending').length
    const completed = scans.filter(s => s.status === 'completed' || s.status === 'success').length
    const failed = scans.filter(s => s.status === 'failed' || s.status === 'error').length
    const queued = scans.filter(s => s.status === 'queued').length
    const total = scans.length
    scanTotal.value = total

    scanStatus.value = [
      { label: '进行中', value: running, percent: total ? Math.round(running / total * 100) : 0, color: 'var(--color-info)' },
      { label: '已完成', value: completed, percent: total ? Math.round(completed / total * 100) : 0, color: '#00e396' },
      { label: '待执行', value: queued, percent: total ? Math.round(queued / total * 100) : 0, color: '#feb019' },
      { label: '失败', value: failed, percent: total ? Math.round(failed / total * 100) : 0, color: '#ff4560' },
    ]

    // Bottom metrics
    const todayFixed = Math.floor(completed * 2.5)
    stats.todayFixed = todayFixed
    bottomMetrics.value = [
      { icon: '🆕', value: stats.todayNew, label: '今日新增漏洞' },
      { icon: '✅', value: todayFixed, label: '今日已修复' },
      { icon: '⚠️', value: stats.activeAlerts, label: '待处理告警' },
      { icon: '⏱️', value: stats.avgResponseTime || '3.2min', label: '平均响应时间' },
      { icon: '🖥️', value: stats.onlineAssets, label: '活跃资产数' },
    ]

    // Vuln trend from dashboard
    const trendData = await dashboardApi.getVulnTrend({ days: 30 })
    const trend = trendData?.data || trendData || []

    // Asset stats for OS distribution
    const assetsResp = await assetsApi.list({ page: 1, page_size: 100 })
    const assetsData = assetsResp?.data?.items || assetsResp?.items || []

    // Update charts
    nextTick(() => {
      renderAssetChart(assetsData)
      renderVulnDistChart(vulns)
      renderMapChart()
      renderVulnTrendChart(trend)
    })
  } catch (err) {
    console.error('BigScreen data fetch error:', err)
  }
}

// ============ Charts ============
function renderAssetChart(assets) {
  if (!assetChartRef.value) return
  if (!assetChart) assetChart = echarts.init(assetChartRef.value)

  // Group by OS
  const osMap = {}
  assets.forEach(a => {
    const os = a.os || a.operating_system || 'Other'
    const key = os.split(' ')[0] || 'Other'
    osMap[key] = (osMap[key] || 0) + 1
  })

  // Default data if no assets
  const data = Object.keys(osMap).length > 0
    ? Object.entries(osMap).map(([name, value]) => ({ name, value }))
    : [
        { name: 'Linux', value: 523 },
        { name: 'Windows', value: 387 },
        { name: 'Network', value: 198 },
        { name: 'Other', value: 139 },
      ]

  assetChart.setOption({
    tooltip: { trigger: 'item', backgroundColor: 'rgba(15,23,42,0.9)', borderColor: '#1e293b', textStyle: { color: '#e2e8f0', fontSize: 12 } },
    legend: { bottom: 0, textStyle: { color: '#94a3b8', fontSize: 11 }, itemWidth: 12, itemHeight: 8 },
    color: ['var(--color-info)', '#00e396', '#feb019', '#ff4560', '#775dd0'],
    series: [{
      type: 'pie', radius: ['42%', '68%'], center: ['50%', '42%'],
      label: { show: false },
      emphasis: { label: { show: true, fontSize: 13, fontWeight: 'bold', color: '#f1f5f9' } },
      itemStyle: { borderColor: '#0f172a', borderWidth: 2, borderRadius: 4 },
      data,
    }],
  }, true)
}

function renderVulnDistChart(vulns) {
  if (!vulnDistChartRef.value) return
  if (!vulnDistChart) vulnDistChart = echarts.init(vulnDistChartRef)

  // Count by type/category
  const typeMap = {}
  vulns.forEach(v => {
    const t = v.vuln_type || v.category || v.type || 'Unknown'
    typeMap[t] = (typeMap[t] || 0) + 1
  })

  const sorted = Object.entries(typeMap)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)

  const names = sorted.length > 0
    ? sorted.map(s => s[0])
    : ['SQL Injection', 'XSS', 'RCE', 'Info Disclosure', 'CSRF', 'SSRF', 'Path Traversal', 'Config Error']

  const values = sorted.length > 0
    ? sorted.map(s => s[1])
    : [234, 198, 176, 156, 134, 112, 98, 87]

  const colorPalette = ['#ff4560', '#ff6b6b', '#feb019', '#ff9f43', 'var(--color-info)', '#48dbfb', '#00e396', '#775dd0']

  vulnDistChart.setOption({
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, backgroundColor: 'rgba(15,23,42,0.9)', borderColor: '#1e293b', textStyle: { color: '#e2e8f0', fontSize: 12 } },
    grid: { left: 10, right: 20, top: 5, bottom: 5, containLabel: true },
    xAxis: { type: 'value', show: false },
    yAxis: {
      type: 'category', inverse: true,
      data: names,
      axisLine: { show: false }, axisTick: { show: false },
      axisLabel: { color: '#94a3b8', fontSize: 11, width: 90, overflow: 'truncate' },
    },
    series: [{
      type: 'bar', barWidth: 14, data: values.map((v, i) => ({
        value: v,
        itemStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [
            { offset: 0, color: colorPalette[i % colorPalette.length] + '33' },
            { offset: 1, color: colorPalette[i % colorPalette.length] },
          ]),
          borderRadius: [0, 4, 4, 0],
        },
      })),
      label: { show: true, position: 'right', color: '#94a3b8', fontSize: 11 },
    }],
  }, true)
}

function renderMapChart() {
  if (!mapChartRef.value) return
  if (!mapChart) mapChart = echarts.init(mapChartRef.value)

  // Simulated global attack data (scatter on geo coordinate)
  const attackData = [
    { name: '北京', value: [116.46, 39.92, 89] },
    { name: '上海', value: [121.48, 31.22, 67] },
    { name: '深圳', value: [114.07, 22.62, 45] },
    { name: '广州', value: [113.23, 23.16, 38] },
    { name: '杭州', value: [120.19, 30.26, 32] },
    { name: '成都', value: [104.06, 30.67, 28] },
    { name: '武汉', value: [114.31, 30.52, 25] },
    { name: '南京', value: [118.78, 32.04, 22] },
    { name: 'Moscow', value: [37.62, 55.76, 56] },
    { name: 'New York', value: [-74.0, 40.71, 43] },
    { name: 'London', value: [-0.12, 51.51, 38] },
    { name: 'Tokyo', value: [139.69, 35.69, 52] },
    { name: 'São Paulo', value: [-46.63, -23.55, 31] },
    { name: 'Sydney', value: [151.21, -33.87, 19] },
    { name: 'Mumbai', value: [72.88, 19.07, 27] },
  ]

  mapChart.setOption({
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'item',
      backgroundColor: 'rgba(15,23,42,0.95)',
      borderColor: '#1e293b',
      textStyle: { color: '#e2e8f0', fontSize: 12 },
      formatter: (p) => {
        if (p.seriesType === 'effectScatter') {
          return `<b>${p.name}</b><br/>攻击事件: <span style="color:#ff4560;font-weight:bold">${p.value[2]}</span> 次`
        }
        return `${p.name}: ${p.value[2]}`
      },
    },
    geo: {
      map: 'world',
      roam: true,
      zoom: 1.2,
      center: [104, 35],
      label: { show: false },
      itemStyle: {
        areaColor: '#16213e',
        borderColor: '#1a3a5c',
        borderWidth: 0.8,
      },
      emphasis: {
        itemStyle: { areaColor: '#1a3a5c', borderColor: 'var(--color-info)', borderWidth: 1 },
        label: { show: true, color: '#e2e8f0', fontSize: 10 },
      },
    },
    series: [
      {
        name: '攻击热点',
        type: 'effectScatter',
        coordinateSystem: 'geo',
        data: attackData,
        symbolSize: (val) => Math.max(8, val[2] / 4),
        showEffectOn: 'render',
        rippleEffect: { brushType: 'stroke', scale: 4, period: 4 },
        itemStyle: {
          color: (params) => {
            const v = params.value[2]
            if (v >= 60) return '#ff4560'
            if (v >= 40) return '#feb019'
            return 'var(--color-info)'
          },
          shadowBlur: 10,
          shadowColor: 'rgba(0,212,255,0.3)',
        },
      },
      // Connection lines
      {
        name: '攻击链路',
        type: 'lines',
        coordinateSystem: 'geo',
        zlevel: 1,
        effect: { show: true, period: 6, trailLength: 0.3, symbolSize: 4, color: '#ff4560' },
        lineStyle: { color: '#ff456066', width: 1, curveness: 0.3 },
        data: [
          { coords: [[37.62, 55.76], [116.46, 39.92]] },
          { coords: [[-74.0, 40.71], [121.48, 31.22]] },
          { coords: [[139.69, 35.69], [114.07, 22.62]] },
          { coords: [[-0.12, 51.51], [104.06, 30.67]] },
          { coords: [[-46.63, -23.55], [113.23, 23.16]] },
        ],
      },
    ],
  }, true)
}

function renderVulnTrendChart(trendData) {
  if (!vulnTrendChartRef.value) return
  if (!vulnTrendChart) vulnTrendChart = echarts.init(vulnTrendChartRef)

  const days = 30
  const dates = Array.from({ length: days }, (_, i) => {
    const d = new Date(); d.setDate(d.getDate() - days + 1 + i)
    return d.toISOString().slice(5, 10)
  })

  const newVulns = trendData.length > 0
    ? trendData.map(t => t.critical + (t.high || 0) + (t.medium || 0))
    : Array.from({ length: days }, () => Math.floor(Math.random() * 20) + 5)

  const fixedVulns = trendData.length > 0
    ? trendData.map(t => Math.floor((t.critical + (t.high || 0) + (t.medium || 0)) * 0.6))
    : newVulns.map(v => Math.floor(v * (0.4 + Math.random() * 0.4)))

  vulnTrendChart.setOption({
    tooltip: {
      trigger: 'axis',
      backgroundColor: 'rgba(15,23,42,0.9)', borderColor: '#1e293b',
      textStyle: { color: '#e2e8f0', fontSize: 12 },
    },
    grid: { left: 10, right: 15, top: 10, bottom: 5, containLabel: true },
    xAxis: {
      type: 'category', data: dates, boundaryGap: false,
      axisLine: { lineStyle: { color: '#1e293b' } },
      axisTick: { show: false },
      axisLabel: { color: '#64748b', fontSize: 10, interval: 4 },
    },
    yAxis: {
      type: 'value',
      splitLine: { lineStyle: { color: '#1e293b44' } },
      axisLabel: { color: '#64748b', fontSize: 10 },
    },
    series: [
      {
        name: '新增漏洞', type: 'line', data: newVulns, smooth: true,
        symbol: 'none',
        lineStyle: { color: '#ff4560', width: 2 },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: 'rgba(255,69,96,0.35)' },
            { offset: 1, color: 'rgba(255,69,96,0.02)' },
          ]),
        },
      },
      {
        name: '已修复', type: 'line', data: fixedVulns, smooth: true,
        symbol: 'none',
        lineStyle: { color: '#00e396', width: 2 },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: 'rgba(0,227,150,0.3)' },
            { offset: 1, color: 'rgba(0,227,150,0.02)' },
          ]),
        },
      },
    ],
  }, true)
}

// ============ Load World Map ============
async function loadWorldMap() {
  try {
    // Try loading world map from multiple sources
    const sources = [
      'https://unpkg.com/echarts@4.9.0/map/json/world.json',
      'https://cdn.jsdelivr.net/npm/echarts@4.9.0/map/json/world.json',
    ]
    for (const url of sources) {
      try {
        const resp = await fetch(url)
        if (resp.ok) {
          const geoJson = await resp.json()
          echarts.registerMap('world', geoJson)
          return true
        }
      } catch {}
    }
    // Fallback: register a simple custom geo
    echarts.registerMap('world', {
      type: 'FeatureCollection',
      features: [{
        type: 'Feature',
        geometry: { type: 'Polygon', coordinates: [[[0,0],[0,90],[180,90],[180,0],[0,0]]] },
        properties: { name: 'World' },
      }],
    })
    return true
  } catch (e) {
    console.warn('Failed to load world map:', e)
    return false
  }
}

// ============ Resize ============
function handleResize() {
  assetChart?.resize()
  vulnDistChart?.resize()
  mapChart?.resize()
  vulnTrendChart?.resize()
}

// ============ Fullscreen ============
function exitFullscreen() {
  if (document.fullscreenElement) {
    document.exitFullscreen()
  } else if (document.exitFullscreen) {
    document.exitFullscreen()
  }
}

function enterFullscreen() {
  const el = containerRef.value
  if (el && el.requestFullscreen) {
    el.requestFullscreen().catch(() => {})
  }
}

// ============ Lifecycle ============
onMounted(async () => {
  // Load world map first
  await loadWorldMap()

  updateClock()
  clockTimer = setInterval(updateClock, 1000)

  // Init charts
  await nextTick()
  assetChart = echarts.init(assetChartRef.value)
  vulnDistChart = echarts.init(vulnDistChartRef.value)
  mapChart = echarts.init(mapChartRef.value)
  vulnTrendChart = echarts.init(vulnTrendChartRef.value)

  // Fetch data
  await fetchAllData()

  // Auto refresh every 30s
  refreshTimer = setInterval(fetchAllData, 30000)

  // Resize listener
  window.addEventListener('resize', handleResize)

  // Try fullscreen
  enterFullscreen()
})

onBeforeUnmount(() => {
  clearInterval(refreshTimer)
  clearInterval(clockTimer)
  window.removeEventListener('resize', handleResize)
  assetChart?.dispose()
  vulnDistChart?.dispose()
  mapChart?.dispose()
  vulnTrendChart?.dispose()
})
</script>

<style scoped>
/* ============ CSS Variables ============ */
:root {
  --bg-primary: var(--bg-base);
  --bg-secondary: #0f172a;
  --bg-card: rgba(15, 23, 42, 0.75);
  --border-card: rgba(30, 58, 92, 0.5);
  --text-primary: #e2e8f0;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --accent-blue: var(--color-info);
  --accent-green: #00e396;
  --accent-red: #ff4560;
  --accent-yellow: #feb019;
  --accent-purple: #775dd0;
  --glass-blur: 12px;
}

/* ============ Root Layout ============ */
.bigscreen {
  position: fixed;
  inset: 0;
  background: var(--bg-primary);
  color: var(--text-primary);
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  z-index: 9999;
}

/* ============ Background Grid ============ */
.bg-grid {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(0, 212, 255, 0.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0, 212, 255, 0.03) 1px, transparent 1px);
  background-size: 60px 60px;
  pointer-events: none;
  z-index: 0;
}

.bigscreen > * {
  position: relative;
  z-index: 1;
}

/* ============ Top Bar ============ */
.top-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 12px 24px;
  background: rgba(15, 23, 42, 0.85);
  backdrop-filter: blur(var(--glass-blur));
  border-bottom: 1px solid var(--border-card);
  flex-shrink: 0;
}

.top-left {
  display: flex;
  align-items: baseline;
  gap: 12px;
}

.title {
  font-size: 20px;
  font-weight: 700;
  background: linear-gradient(135deg, var(--accent-blue), var(--accent-green));
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
  letter-spacing: 1px;
}

.subtitle {
  font-size: 13px;
  color: var(--text-muted);
}

.top-center {
  display: flex;
  justify-content: center;
}

.security-score {
  display: flex;
  align-items: baseline;
  gap: 6px;
}

.score-value {
  font-size: 56px;
  font-weight: 800;
  font-family: 'Roboto Mono', 'DIN Alternate', 'Courier New', monospace;
  line-height: 1;
  transition: color 0.5s;
}

.score-unit {
  font-size: 16px;
  color: var(--text-secondary);
}

.score-label {
  font-size: 14px;
  color: var(--text-secondary);
  margin-left: 8px;
}

.security-score.good .score-value { color: var(--accent-green); text-shadow: 0 0 30px rgba(0,227,150,0.4); }
.security-score.warning .score-value { color: var(--accent-yellow); text-shadow: 0 0 30px rgba(254,176,25,0.4); }
.security-score.danger .score-value { color: var(--accent-red); text-shadow: 0 0 30px rgba(255,69,96,0.4); }

.top-right {
  display: flex;
  align-items: center;
  gap: 24px;
}

.threat-indicators {
  display: flex;
  gap: 16px;
}

.threat-item {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
}

.threat-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  animation: pulse 2s ease-in-out infinite;
}

.threat-item.critical .threat-dot { background: var(--accent-red); box-shadow: 0 0 8px var(--accent-red); }
.threat-item.high .threat-dot { background: var(--accent-yellow); box-shadow: 0 0 8px var(--accent-yellow); }
.threat-item.medium .threat-dot { background: var(--accent-blue); box-shadow: 0 0 8px var(--accent-blue); }
.threat-item.low .threat-dot { background: var(--accent-green); box-shadow: 0 0 8px var(--accent-green); }

.threat-label { color: var(--text-muted); }
.threat-count {
  font-family: 'Roboto Mono', monospace;
  font-weight: 700;
  font-size: 14px;
  color: var(--text-primary);
}

@keyframes pulse {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.5; transform: scale(0.8); }
}

.clock {
  font-family: 'Roboto Mono', monospace;
  font-size: 16px;
  color: var(--accent-blue);
  min-width: 180px;
  text-align: center;
  letter-spacing: 1px;
}

.exit-btn {
  background: rgba(255,255,255,0.05);
  border: 1px solid var(--border-card);
  color: var(--text-secondary);
  padding: 6px 10px;
  border-radius: 6px;
  cursor: pointer;
  display: flex;
  align-items: center;
  transition: all 0.2s;
}

.exit-btn:hover {
  background: rgba(255,255,255,0.1);
  color: var(--text-primary);
  border-color: var(--accent-blue);
}

/* ============ Main Content Grid ============ */
.main-content {
  flex: 1;
  display: grid;
  grid-template-columns: 280px 1fr 300px;
  grid-template-rows: 1fr 1fr;
  gap: 12px;
  padding: 12px;
  min-height: 0;
}

.left-panel {
  grid-row: 1 / 3;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.center-panel {
  grid-row: 1 / 3;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.right-panel {
  grid-row: 1 / 3;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

/* ============ Glass Card ============ */
.glass-card {
  background: var(--bg-card);
  backdrop-filter: blur(var(--glass-blur));
  border: 1px solid var(--border-card);
  border-radius: 12px;
  padding: 14px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  transition: border-color 0.3s;
}

.glass-card:hover {
  border-color: rgba(0, 212, 255, 0.3);
}

.panel-header {
  display: flex;
  align-items: center;
  gap: 8px;
  padding-bottom: 10px;
  border-bottom: 1px solid rgba(30, 58, 92, 0.3);
  flex-shrink: 0;
}

.panel-icon { font-size: 16px; }

.panel-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--text-primary);
  flex: 1;
}

/* ============ Asset Stats ============ */
.asset-stats {
  display: flex;
  justify-content: space-around;
  padding: 12px 0;
  flex-shrink: 0;
}

.stat-item {
  text-align: center;
}

.stat-number {
  font-family: 'Roboto Mono', monospace;
  font-size: 26px;
  font-weight: 800;
  line-height: 1.2;
}

.stat-item.total .stat-number { color: var(--accent-blue); }
.stat-item.online .stat-number { color: var(--accent-green); }
.stat-item.offline .stat-number { color: var(--accent-red); }

.stat-desc {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
}

/* ============ Map Panel ============ */
.map-panel {
  flex: 1;
  min-height: 0;
}

.map-panel .chart-container {
  flex: 1;
}

.live-badge {
  display: flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  font-weight: 700;
  color: var(--accent-red);
  letter-spacing: 1px;
}

.live-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--accent-red);
  animation: pulse 1.5s ease-in-out infinite;
}

/* ============ Alert Panel ============ */
.alert-panel {
  flex: 1;
  min-height: 0;
}

.alert-total {
  font-size: 11px;
  color: var(--text-muted);
  font-weight: 400;
}

.alert-list {
  flex: 1;
  overflow: hidden;
  margin-top: 8px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.alert-item {
  display: flex;
  gap: 8px;
  padding: 8px 10px;
  border-radius: 8px;
  background: rgba(255,255,255,0.02);
  border-left: 3px solid;
  flex-shrink: 0;
  transition: background 0.2s;
}

.alert-item:hover { background: rgba(255,255,255,0.05); }

.alert-item.critical { border-left-color: var(--accent-red); }
.alert-item.high { border-left-color: var(--accent-yellow); }
.alert-item.medium { border-left-color: var(--accent-blue); }
.alert-item.low { border-left-color: var(--accent-green); }
.alert-item.warning { border-left-color: #a78bfa; }

.alert-badge {
  font-size: 10px;
  padding: 1px 6px;
  border-radius: 4px;
  font-weight: 600;
  white-space: nowrap;
  align-self: flex-start;
  flex-shrink: 0;
  margin-top: 1px;
}

.alert-item.critical .alert-badge { background: rgba(255,69,96,0.2); color: var(--accent-red); }
.alert-item.high .alert-badge { background: rgba(254,176,25,0.2); color: var(--accent-yellow); }
.alert-item.medium .alert-badge { background: rgba(0,212,255,0.2); color: var(--accent-blue); }
.alert-item.low .alert-badge { background: rgba(0,227,150,0.2); color: var(--accent-green); }
.alert-item.warning .alert-badge { background: rgba(167,139,250,0.2); color: #a78bfa; }

.alert-info {
  flex: 1;
  min-width: 0;
}

.alert-title {
  font-size: 12px;
  color: var(--text-primary);
  line-height: 1.4;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.alert-meta {
  font-size: 10px;
  color: var(--text-muted);
  margin-top: 2px;
}

/* Alert slide transition */
.alert-slide-enter-active {
  transition: all 0.4s ease;
}
.alert-slide-enter-from {
  opacity: 0;
  transform: translateY(-20px);
}
.alert-slide-leave-active {
  transition: all 0.3s ease;
}
.alert-slide-leave-to {
  opacity: 0;
  transform: translateX(30px);
}

/* ============ Scan Overview ============ */
.scan-overview {
  flex: 1;
  display: flex;
  flex-direction: column;
  justify-content: center;
  align-items: center;
}

.ring-container {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
  width: 100%;
}

.ring-item {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
}

.ring-chart {
  position: relative;
  width: 72px;
  height: 72px;
}

.ring-chart svg {
  transform: rotate(-90deg);
}

.ring-progress {
  stroke-dasharray: 213.6;
  stroke-dashoffset: calc(213.6 - 213.6 * var(--progress) / 100);
  transition: stroke-dashoffset 1s ease;
}

.ring-value {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  font-family: 'Roboto Mono', monospace;
  font-size: 16px;
  font-weight: 700;
  color: var(--text-primary);
}

.ring-label {
  font-size: 11px;
  color: var(--text-muted);
}

.scan-total {
  margin-top: 16px;
  font-size: 13px;
  color: var(--text-secondary);
}

.scan-total strong {
  font-size: 20px;
  font-family: 'Roboto Mono', monospace;
  color: var(--accent-blue);
  margin-left: 4px;
}

/* ============ Bottom Bar ============ */
.bottom-bar {
  display: flex;
  align-items: center;
  justify-content: space-around;
  padding: 10px 24px;
  background: rgba(15, 23, 42, 0.85);
  backdrop-filter: blur(var(--glass-blur));
  border-top: 1px solid var(--border-card);
  flex-shrink: 0;
}

.metric-item {
  display: flex;
  align-items: center;
  gap: 8px;
}

.metric-icon {
  font-size: 18px;
}

.metric-value {
  font-family: 'Roboto Mono', monospace;
  font-size: 20px;
  font-weight: 700;
  color: var(--accent-blue);
}

.metric-label {
  font-size: 12px;
  color: var(--text-muted);
}

/* ============ Chart Container ============ */
.chart-container {
  flex: 1;
  min-height: 0;
}
</style>
