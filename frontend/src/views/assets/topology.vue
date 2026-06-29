<template>
  <div class="page-container topology-page">
    <div class="topology-header">
      <PageHeader title="资产拓扑" subtitle="可视化资产关系" />
      <el-button type="primary" :icon="Refresh" circle @click="refreshGraph" :loading="loading" />
    </div>
    <div class="topology-body">
      <div class="graph-container">
        <v-chart class="force-graph" :option="graphOption" autoresize @click="onNodeClick" />
      </div>
      <transition name="slide">
        <div v-if="selectedNode" class="detail-panel">
          <div class="panel-header">
            <span class="panel-title">节点详情</span>
            <el-button type="info" :icon="Close" circle size="small" @click="selectedNode = null" />
          </div>
          <div class="panel-body">
            <div class="detail-item">
              <span class="detail-label">名称</span>
              <span class="detail-value">{{ selectedNode.hostName }}</span>
            </div>
            <div class="detail-item">
              <span class="detail-label">IP 地址</span>
              <span class="detail-value">{{ selectedNode.ip }}</span>
            </div>
            <div class="detail-item">
              <span class="detail-label">类型</span>
              <el-tag :color="categoryColors[selectedNode.category]" effect="dark" size="small">
                {{ categories[selectedNode.category].name }}
              </el-tag>
            </div>
            <div class="detail-item">
              <span class="detail-label">连接数</span>
              <span class="detail-value">{{ selectedNode.connections }}</span>
            </div>
            <div class="detail-item">
              <span class="detail-label">状态</span>
              <el-tag type="success" size="small">在线</el-tag>
            </div>
          </div>
        </div>
      </transition>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { Refresh, Close } from '@element-plus/icons-vue'
import VChart from 'vue-echarts'
import PageHeader from '@/components/common/PageHeader.vue'

const loading = ref(false)
const selectedNode = ref(null)

const categories = [
  { name: '服务器', itemStyle: { color: 'var(--color-info)' } },
  { name: '数据库', itemStyle: { color: 'var(--color-medium)' } },
  { name: '网络设备', itemStyle: { color: 'var(--color-success)' } },
  { name: '防火墙', itemStyle: { color: 'var(--color-critical)' } },
  { name: '终端', itemStyle: { color: 'var(--color-info)' } },
]

const categoryColors = ['var(--color-info)', 'var(--color-medium)', 'var(--color-success)', 'var(--color-critical)', 'var(--color-info)']

const categoryNames = ['服务器', '数据库', '网络设备', '防火墙', '终端']

const rawData = [
  { hostName: 'Core Router', ip: '10.0.0.1', category: 2, symbolSize: 40 },
  { hostName: 'Web Server', ip: '10.0.1.10', category: 0, symbolSize: 30 },
  { hostName: 'DB Master', ip: '10.0.2.5', category: 1, symbolSize: 35 },
  { hostName: 'Firewall', ip: '10.0.0.254', category: 3, symbolSize: 38 },
  { hostName: 'App Server', ip: '10.0.1.20', category: 0, symbolSize: 28 },
  { hostName: 'DB Slave', ip: '10.0.2.6', category: 1, symbolSize: 28 },
  { hostName: 'Switch A', ip: '10.0.0.2', category: 2, symbolSize: 25 },
  { hostName: 'Monitor', ip: '10.0.3.1', category: 4, symbolSize: 22 },
  { hostName: 'NAS', ip: '10.0.2.100', category: 1, symbolSize: 25 },
  { hostName: 'Dev Server', ip: '10.0.1.50', category: 0, symbolSize: 20 },
]

const rawLinks = [
  { source: 0, target: 3 }, { source: 0, target: 6 }, { source: 0, target: 1 },
  { source: 3, target: 1 }, { source: 3, target: 4 }, { source: 3, target: 9 },
  { source: 1, target: 4 }, { source: 1, target: 2 }, { source: 4, target: 2 },
  { source: 2, target: 5 }, { source: 2, target: 8 }, { source: 6, target: 7 },
  { source: 6, target: 9 }, { source: 5, target: 8 }, { source: 0, target: 4 },
]

function buildGraph() {
  const connCount = new Array(rawData.length).fill(0)
  rawLinks.forEach(l => { connCount[l.source]++; connCount[l.target]++ })
  const nodes = rawData.map((d, i) => ({
    ...d,
    id: i,
    name: `${d.hostName}\n${d.ip}`,
    connections: connCount[i],
    symbolSize: Math.max(20, d.symbolSize + connCount[i] * 2),
  }))
  const links = rawLinks.map(l => ({ ...l, lineStyle: { color: 'rgba(0,212,255,0.3)', width: 1.5 } }))
  return { nodes, links }
}

const { nodes: graphNodes, links: graphLinks } = buildGraph()

const graphOption = reactive({
  tooltip: {
    trigger: 'item',
    backgroundColor: 'rgba(10,14,39,0.9)',
    borderColor: 'var(--color-info)',
    textStyle: { color: '#ccc' },
    formatter: (params) => {
      if (params.dataType !== 'node') return ''
      const d = params.data
      return `<b>${d.hostName}</b><br/>IP: ${d.ip}<br/>类型: ${categoryNames[d.category]}<br/>连接数: ${d.connections}`
    },
  },
  legend: {
    data: categories.map(c => c.name),
    textStyle: { color: '#ccc' },
    top: 10,
    right: 10,
    orient: 'vertical',
  },
  series: [{
    type: 'graph',
    layout: 'force',
    animation: true,
    animationDuration: 1500,
    draggable: true,
    roam: true,
    categories,
    data: graphNodes.map(n => ({
      ...n,
      itemStyle: { borderColor: categoryColors[n.category], borderWidth: 2 },
      label: {
        show: true,
        color: '#ccc',
        fontSize: 11,
        formatter: (p) => p.data.hostName,
      },
    })),
    links: graphLinks,
    force: {
      repulsion: 300,
      edgeLength: [80, 200],
      gravity: 0.1,
    },
    emphasis: {
      focus: 'adjacency',
      lineStyle: { width: 3 },
      itemStyle: { borderWidth: 3 },
    },
    lineStyle: { curveness: 0.15 },
  }],
  backgroundColor: 'transparent',
})

function onNodeClick(params) {
  if (params.dataType === 'node' && params.data) {
    selectedNode.value = params.data
  }
}

function refreshGraph() {
  loading.value = true
  setTimeout(() => { loading.value = false }, 800)
}
</script>

<style scoped>
.topology-page {
  height: calc(100vh - 120px);
  display: flex;
  flex-direction: column;
  overflow: hidden;
  padding: 0 !important;
}

.topology-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 20px 8px;
  flex-shrink: 0;
}

.topology-body {
  flex: 1;
  display: flex;
  position: relative;
  overflow: hidden;
}

.graph-container {
  flex: 1;
  min-width: 0;
}

.force-graph {
  width: 100%;
  height: 100%;
}

.detail-panel {
  width: 280px;
  flex-shrink: 0;
  background: rgba(15, 20, 40, 0.95);
  border-left: 1px solid rgba(0, 212, 255, 0.2);
  display: flex;
  flex-direction: column;
  overflow-y: auto;
}

.panel-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px;
  border-bottom: 1px solid rgba(0, 212, 255, 0.15);
}

.panel-title {
  color: var(--color-info);
  font-size: 15px;
  font-weight: 600;
}

.panel-body {
  padding: 16px;
}

.detail-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 0;
  border-bottom: 1px solid rgba(255, 255, 255, 0.06);
}

.detail-item:last-child {
  border-bottom: none;
}

.detail-label {
  color: var(--text-muted);
  font-size: 13px;
}

.detail-value {
  color: #e0e6ed;
  font-size: 13px;
  font-weight: 500;
}

.slide-enter-active,
.slide-leave-active {
  transition: transform 0.3s ease, opacity 0.3s ease;
}

.slide-enter-from,
.slide-leave-to {
  transform: translateX(40px);
  opacity: 0;
}
</style>
