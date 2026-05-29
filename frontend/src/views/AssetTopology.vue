<template>
  <div class="asset-topology">
    <div class="topology-main">
      <div class="filter-panel">
        <h3>筛选条件</h3>
        <el-form label-position="top" size="small">
          <el-form-item label="业务单元">
            <el-select v-model="filters.business_unit" placeholder="全部" clearable @change="loadGraph">
              <el-option v-for="u in businessUnits" :key="u" :label="u" :value="u" />
            </el-select>
          </el-form-item>
          <el-form-item label="资产类型">
            <el-select v-model="filters.asset_type" placeholder="全部" clearable @change="loadGraph">
              <el-option v-for="t in assetTypes" :key="t" :label="t" :value="t" />
            </el-select>
          </el-form-item>
          <el-form-item label="评级">
            <el-select v-model="filters.rating" placeholder="全部" clearable @change="loadGraph">
              <el-option label="低" value="low" />
              <el-option label="中" value="medium" />
              <el-option label="高" value="high" />
              <el-option label="极高" value="critical" />
            </el-select>
          </el-form-item>
        </el-form>
        <el-divider />
        <h3>评级分布</h3>
        <div ref="pieChartRef" style="width: 100%; height: 200px" />
        <el-divider />
        <div class="stat-item" v-for="s in stats" :key="s.label">
          <span class="stat-label">{{ s.label }}</span>
          <span class="stat-value">{{ s.value }}</span>
        </div>
      </div>
      <div class="graph-area">
        <div class="graph-toolbar">
          <el-button type="primary" :icon="Refresh" @click="loadGraph" :loading="loading">刷新</el-button>
          <el-button @click="loadGraph" :icon="FullScreen">全屏</el-button>
        </div>
        <div ref="graphRef" class="graph-container" />
      </div>
    </div>

    <el-dialog v-model="detailVisible" :title="detailData?.name || '资产详情'" width="680px" destroy-on-close>
      <template v-if="detailData">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="IP">{{ detailData.ip }}</el-descriptions-item>
          <el-descriptions-item label="类型">{{ detailData.type }}</el-descriptions-item>
          <el-descriptions-item label="业务单元">{{ detailData.business_unit }}</el-descriptions-item>
          <el-descriptions-item label="关键性评分">
            <el-tag :type="ratingTagType(detailData.rating)">{{ detailData.criticality }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="漏洞数">{{ detailData.vulnerabilities }}</el-descriptions-item>
          <el-descriptions-item label="开放端口">{{ detailData.open_ports }}</el-descriptions-item>
          <el-descriptions-item label="连接数">{{ detailData.connections }}</el-descriptions-item>
        </el-descriptions>
        <h4 style="margin: 16px 0 8px">关联漏洞</h4>
        <el-table v-if="detailVulns.length" :data="detailVulns" size="small" max-height="240">
          <el-table-column prop="title" label="标题" show-overflow-tooltip />
          <el-table-column prop="severity" label="严重性" width="80">
            <template #default="{ row }">
              <el-tag :type="severityType(row.severity)" size="small">{{ row.severity }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="cvss_score" label="CVSS" width="70" align="center" />
        </el-table>
        <el-empty v-else description="无关联漏洞" :image-size="60" />
      </template>
    </el-dialog>
  </div>
</template>

<script>
import { Refresh, FullScreen } from '@element-plus/icons-vue'
import * as echarts from 'echarts'
import { topologyApi, criticalityApi } from '../api/topology'

export default {
  name: 'AssetTopology',
  components: { Refresh, FullScreen },
  data() {
    return {
      loading: false,
      filters: { business_unit: '', asset_type: '', rating: '' },
      businessUnits: [],
      assetTypes: ['server', 'database', 'network_device', 'workstation', 'terminal', 'iot', 'application', 'storage', 'firewall', 'router', 'switch'],
      graphData: { nodes: [], edges: [] },
      detailVisible: false,
      detailData: null,
      detailVulns: [],
      distribution: { low: 0, medium: 0, high: 0, critical: 0 },
      stats: [],
      graphChart: null,
      pieChart: null,
    }
  },
  mounted() {
    this.loadGraph()
    this.loadDistribution()
    this.loadStatistics()
  },
  beforeUnmount() {
    this.graphChart?.dispose()
    this.pieChart?.dispose()
  },
  methods: {
    async loadGraph() {
      this.loading = true
      try {
        const params = {}
        if (this.filters.business_unit) params.business_unit = this.filters.business_unit
        if (this.filters.asset_type) params.asset_type = this.filters.asset_type
        if (this.filters.rating) params.rating = this.filters.rating
        const res = await topologyApi.graph(params)
        const d = res.data.data || res.data
        this.graphData = d
        this.businessUnits = [...new Set((d.nodes || []).map(n => n.business_unit).filter(Boolean))]
        this.$nextTick(() => this.renderGraph())
      } catch (e) {
        console.error(e)
      } finally {
        this.loading = false
      }
    },
    async loadDistribution() {
      try {
        const res = await criticalityApi.distribution()
        this.distribution = res.data.data?.distribution || res.data.distribution || {}
        this.$nextTick(() => this.renderPie())
      } catch (e) {
        console.error(e)
      }
    },
    async loadStatistics() {
      try {
        const res = await topologyApi.statistics()
        const sd = res.data.data || res.data
        this.stats = [
          { label: '资产节点', value: sd.node_count || 0 },
          { label: '连接关系', value: sd.edge_count || 0 },
          { label: '低风险', value: sd.rating_distribution?.low || 0 },
          { label: '中风险', value: sd.rating_distribution?.medium || 0 },
          { label: '高风险', value: sd.rating_distribution?.high || 0 },
          { label: '极高风险', value: sd.rating_distribution?.critical || 0 },
        ]
      } catch (e) {
        console.error(e)
      }
    },
    renderGraph() {
      if (!this.graphRef) return
      if (this.graphChart) this.graphChart.dispose()
      this.graphChart = echarts.init(this.graphRef)

      const { nodes, edges } = this.graphData
      const categoryMap = {}
      const categories = []
      const types = [...new Set(nodes.map(n => n.type))]
      types.forEach((t, i) => {
        categories.push({ name: t })
        categoryMap[t] = i
      })

      const graphNodes = nodes.map(n => ({
        id: n.id,
        name: n.name,
        symbolSize: n.symbolSize || 30,
        category: categoryMap[n.type] ?? 0,
        itemStyle: { color: n.rating_color || '#409EFF' },
        label: { show: true, color: '#ccc', fontSize: 10 },
        _raw: n,
      }))
      const graphEdges = edges.map(e => ({
        source: e.source, target: e.target,
        lineStyle: { width: Math.max(1, (e.weight || 1) * 1.5), color: 'rgba(100,150,200,0.3)', curveness: 0.15 },
      }))

      this.graphChart.setOption({
        backgroundColor: 'transparent',
        tooltip: {
          trigger: 'item',
          backgroundColor: 'rgba(20,30,50,0.9)',
          borderColor: '#333',
          textStyle: { color: '#eee', fontSize: 12 },
          formatter: (params) => {
            if (params.dataType === 'node') {
              const d = params.data._raw
              if (!d) return params.name
              return `<b>${d.name}</b><br/>IP: ${d.ip}<br/>类型: ${d.type}<br/>评级: ${d.rating} (${d.criticality})<br/>漏洞: ${d.vulnerabilities}<br/>连接: ${d.connections}`
            }
            return `${params.data.source} → ${params.data.target}`
          },
        },
        legend: { data: categories.map(c => c.name), textStyle: { color: '#aaa' }, top: 10, right: 10 },
        series: [{
          type: 'graph',
          layout: 'force',
          data: graphNodes,
          links: graphEdges,
          categories,
          roam: true,
          draggable: true,
          force: { repulsion: 300, gravity: 0.08, edgeLength: [80, 200] },
          emphasis: { focus: 'adjacency', lineStyle: { width: 4 } },
          lineStyle: { opacity: 0.6 },
          animationDuration: 1000,
        }],
      })
      this.graphChart.off('click')
      this.graphChart.on('click', (params) => {
        if (params.dataType === 'node' && params.data._raw) {
          this.showDetail(params.data._raw)
        }
      })
      this._resizeHandler = () => this.graphChart?.resize()
      window.addEventListener('resize', this._resizeHandler)
    },
    renderPie() {
      if (!this.pieChartRef) return
      if (this.pieChart) this.pieChart.dispose()
      this.pieChart = echarts.init(this.pieChartRef)
      const d = this.distribution
      this.pieChart.setOption({
        backgroundColor: 'transparent',
        tooltip: { trigger: 'item', backgroundColor: 'rgba(20,30,50,0.9)', textStyle: { color: '#eee' } },
        series: [{
          type: 'pie', radius: ['40%', '70%'], center: ['50%', '50%'],
          data: [
            { value: d.low || 0, name: '低', itemStyle: { color: '#67C23A' } },
            { value: d.medium || 0, name: '中', itemStyle: { color: '#409EFF' } },
            { value: d.high || 0, name: '高', itemStyle: { color: '#E6A23C' } },
            { value: d.critical || 0, name: '极高', itemStyle: { color: '#F56C6C' } },
          ],
          label: { color: '#aaa', fontSize: 11 },
          itemStyle: { borderColor: '#1a1a2e', borderWidth: 2 },
        }],
      })
    },
    async showDetail(node) {
      this.detailData = node
      this.detailVulns = []
      this.detailVisible = true
      try {
        const res = await criticalityApi.scoreDetail(node.id)
        const dd = res.data.data || res.data
        if (dd.details?.critical_vulns) {
          this.detailVulns = dd.details.critical_vulns
        }
      } catch (e) {
        console.error(e)
      }
    },
    ratingTagType(r) {
      return { low: 'success', medium: '', high: 'warning', critical: 'danger' }[r] || ''
    },
    severityType(s) {
      return { critical: 'danger', high: 'warning', medium: '', low: 'info' }[s] || 'info'
    },
  },
}
</script>

<style scoped>
.asset-topology {
  height: calc(100vh - 120px);
  display: flex;
  flex-direction: column;
}
.topology-main {
  flex: 1;
  display: flex;
  gap: 16px;
  min-height: 0;
}
.filter-panel {
  width: 240px;
  flex-shrink: 0;
  background: var(--el-bg-color-overlay, #1a1a2e);
  border-radius: 8px;
  padding: 16px;
  overflow-y: auto;
}
.filter-panel h3 {
  color: #e0e0e0;
  font-size: 14px;
  margin: 0 0 12px;
}
.filter-panel .el-select {
  width: 100%;
}
.stat-item {
  display: flex;
  justify-content: space-between;
  padding: 6px 0;
  border-bottom: 1px solid rgba(255,255,255,0.06);
}
.stat-label { color: #999; font-size: 13px; }
.stat-value { color: #e0e0e0; font-size: 13px; font-weight: 600; }
.graph-area {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
}
.graph-toolbar {
  display: flex;
  gap: 8px;
  margin-bottom: 8px;
}
.graph-container {
  flex: 1;
  border-radius: 8px;
  background: var(--el-bg-color-overlay, #16162a);
  min-height: 400px;
}
</style>
