<template>
  <div class="correlation-dashboard">
    <el-row :gutter="16" class="stats-row">
      <el-col :span="6">
        <el-card class="stat-card" shadow="hover" @click="refreshStats">
          <div class="stat-content">
            <div class="stat-icon blue"><el-icon><Share /></el-icon></div>
            <div class="stat-info">
              <div class="stat-number">{{ stats.total_results }}</div>
              <div class="stat-label">关联总数</div>
            </div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card class="stat-card" shadow="hover">
          <div class="stat-content">
            <div class="stat-icon red"><el-icon><Warning /></el-icon></div>
            <div class="stat-info">
              <div class="stat-number">{{ stats.score_distribution?.high || 0 }}</div>
              <div class="stat-label">高关联</div>
            </div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card class="stat-card" shadow="hover">
          <div class="stat-content">
            <div class="stat-icon orange"><el-icon><SetUp /></el-icon></div>
            <div class="stat-info">
              <div class="stat-number">{{ stats.active_rules || 0 }}</div>
              <div class="stat-label">活跃规则</div>
            </div>
          </div>
        </el-card>
      </el-col>
      <el-col :span="6">
        <el-card class="stat-card" shadow="hover">
          <div class="stat-content">
            <div class="stat-icon green"><el-icon><TrendCharts /></el-icon></div>
            <div class="stat-info">
              <div class="stat-number">{{ stats.attack_chains || 0 }}</div>
              <div class="stat-label">攻击链</div>
            </div>
          </div>
        </el-card>
      </el-col>
    </el-row>

    <el-tabs v-model="activeTab" class="main-tabs" @tab-click="onTabClick">
      <el-tab-pane label="关联图谱" name="graph">
        <el-row :gutter="16">
          <el-col :span="24">
            <el-card class="graph-card">
              <template #header>
                <div class="card-header">
                  <span>关联图谱</span>
                  <div class="header-actions">
                    <el-slider v-model="minScore" :min="0" :max="0.9" :step="0.1"
                      :format-tooltip="v => `最低分数: ${v}`" style="width: 200px;" />
                    <el-button type="primary" :loading="graphLoading" @click="loadGraph">
                      <el-icon><Refresh /></el-icon> 刷新图谱
                    </el-button>
                  </div>
                </div>
              </template>
              <div ref="graphChartRef" class="graph-chart"></div>
              <div v-if="!graphData.nodes?.length && !graphLoading" class="empty-tip">
                暂无关联数据，请先执行关联分析
              </div>
            </el-card>
          </el-col>
        </el-row>
        <el-row :gutter="16" style="margin-top: 16px;">
          <el-col :span="16">
            <el-card>
              <template #header><span>关联分析控制</span></template>
              <el-form :inline="true">
                <el-form-item label="资产ID">
                  <el-input v-model="filterAssetId" placeholder="可选" clearable style="width: 240px;" />
                </el-form-item>
                <el-form-item label="时间范围">
                  <el-date-picker v-model="dateRange" type="datetimerange" range-separator="至"
                    start-placeholder="开始" end-placeholder="结束" value-format="YYYY-MM-DDTHH:mm:ss"
                    style="width: 360px;" />
                </el-form-item>
                <el-form-item>
                  <el-button type="primary" :loading="analysisLoading" @click="runAnalysis">
                    <el-icon><Search /></el-icon> 执行分析
                  </el-button>
                </el-form-item>
              </el-form>
            </el-card>
          </el-col>
          <el-col :span="8">
            <el-card v-if="analysisResult.statistics">
              <template #header><span>分析统计</span></template>
              <el-descriptions :column="1" size="small" border>
                <el-descriptions-item label="关联总数">{{ analysisResult.statistics.total_correlations }}</el-descriptions-item>
                <el-descriptions-item label="平均分数">{{ analysisResult.statistics.avg_score }}</el-descriptions-item>
                <el-descriptions-item label="高关联">
                  <el-tag type="danger" size="small">{{ analysisResult.statistics.high_score_count }}</el-tag>
                </el-descriptions-item>
                <el-descriptions-item label="中关联">
                  <el-tag type="warning" size="small">{{ analysisResult.statistics.medium_score_count }}</el-tag>
                </el-descriptions-item>
                <el-descriptions-item label="攻击链">
                  <el-tag type="success" size="small">{{ analysisResult.statistics.attack_chains_detected }}</el-tag>
                </el-descriptions-item>
              </el-descriptions>
            </el-card>
          </el-col>
        </el-row>
        <el-card v-if="analysisResult.attack_chains?.length" style="margin-top: 16px;">
          <template #header><span>检测到的攻击链模式</span></template>
          <el-row :gutter="12">
            <el-col v-for="(chain, idx) in analysisResult.attack_chains" :key="idx" :span="8">
              <el-card shadow="hover" class="chain-card">
                <div class="chain-name">{{ chain.pattern_name }}</div>
                <el-progress :percentage="chain.match_ratio * 100" :stroke-width="8"
                  :color="chain.match_ratio > 0.6 ? '#F56C6C' : '#E6A23C'" />
                <div class="chain-steps">
                  <el-tag v-for="(step, si) in chain.matched_steps" :key="si" size="small" type="info"
                    style="margin: 2px;">
                    {{ step.title?.substring(0, 20) }}
                  </el-tag>
                </div>
              </el-card>
            </el-col>
          </el-row>
        </el-card>
        <el-card v-if="analysisResult.results?.length" style="margin-top: 16px;">
          <template #header>
            <span>关联结果 ({{ analysisResult.results.length }})</span>
          </template>
          <el-table :data="pagedResults" stripe size="small" max-height="400" style="width: 100%;">
            <el-table-column prop="source_type" label="源类型" width="100">
              <template #default="{ row }">
                <el-tag :type="tagType(row.source_type)" size="small">{{ typeLabel(row.source_type) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="源" min-width="160">
              <template #default="{ row }">
                <span class="link-text" @click="onNodeClick(row.source_type, row.source_id)">
                  {{ entityLabel(row.source_type, row) }}
                </span>
              </template>
            </el-table-column>
            <el-table-column prop="target_type" label="目标类型" width="100">
              <template #default="{ row }">
                <el-tag :type="tagType(row.target_type)" size="small">{{ typeLabel(row.target_type) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="目标" min-width="160">
              <template #default="{ row }">
                <span class="link-text" @click="onNodeClick(row.target_type, row.target_id)">
                  {{ entityLabel(row.target_type, row) }}
                </span>
              </template>
            </el-table-column>
            <el-table-column prop="correlation_score" label="关联分数" width="100" sortable>
              <template #default="{ row }">
                <el-progress :percentage="row.correlation_score * 100" :stroke-width="6"
                  :color="scoreColor(row.correlation_score)" />
              </template>
            </el-table-column>
            <el-table-column label="共享属性" min-width="140">
              <template #default="{ row }">
                <el-tag v-for="(attr, ai) in row.shared_attributes?.slice(0, 2)" :key="ai" size="small"
                  type="info" style="margin: 2px;">
                  {{ attr.attr }}
                </el-tag>
              </template>
            </el-table-column>
          </el-table>
          <el-pagination v-if="analysisResult.results.length > 20" small layout="prev, pager, next"
            :total="analysisResult.results.length" :page-size="20" v-model:current-page="currentPage"
            style="margin-top: 12px; justify-content: center;" />
        </el-card>
      </el-tab-pane>

      <el-tab-pane label="规则管理" name="rules">
        <el-card>
          <template #header>
            <div class="card-header">
              <span>关联规则</span>
              <el-button type="primary" @click="showRuleDialog()">
                <el-icon><Plus /></el-icon> 新建规则
              </el-button>
            </div>
          </template>
          <el-table :data="rules" stripe size="small">
            <el-table-column prop="name" label="规则名称" min-width="160" />
            <el-table-column prop="rule_type" label="类型" width="120">
              <template #default="{ row }">
                <el-tag size="small">{{ ruleTypeLabel(row.rule_type) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="description" label="描述" min-width="200" show-overflow-tooltip />
            <el-table-column prop="weight" label="权重" width="80" align="center" />
            <el-table-column prop="is_active" label="状态" width="80" align="center">
              <template #default="{ row }">
                <el-switch v-model="row.is_active" size="small" @change="toggleRule(row)" />
              </template>
            </el-table-column>
            <el-table-column label="操作" width="140" fixed="right">
              <template #default="{ row }">
                <el-button size="small" @click="showRuleDialog(row)">编辑</el-button>
                <el-button size="small" type="danger" @click="deleteRule(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-card>
      </el-tab-pane>

      <el-tab-pane label="事件时间线" name="timeline">
        <el-card>
          <template #header>
            <div class="card-header">
              <span>资产事件时间线</span>
              <div class="header-actions">
                <el-select v-model="timelineAssetId" placeholder="选择资产" filterable clearable
                  style="width: 280px; margin-right: 12px;" @change="loadTimeline">
                  <el-option v-for="a in assetList" :key="a.id" :value="a.id"
                    :label="`${a.ip_address} — ${a.hostname || a.asset_type}`" />
                </el-select>
                <el-button type="primary" :loading="timelineLoading" @click="loadTimeline" :disabled="!timelineAssetId">
                  <el-icon><Search /></el-icon> 查询
                </el-button>
              </div>
            </div>
          </template>
          <el-timeline v-if="timelineEvents.length">
            <el-timeline-item v-for="(evt, idx) in timelineEvents" :key="idx"
              :timestamp="evt.time" placement="top"
              :type="timelineType(evt.severity)" :hollow="false" size="large">
              <el-card shadow="hover" class="timeline-card">
                <div class="timeline-title">
                  <el-tag :type="tagType(evt.event_type)" size="small" style="margin-right: 8px;">
                    {{ typeLabel(evt.event_type) }}
                  </el-tag>
                  {{ evt.title }}
                </div>
                <div class="timeline-detail">{{ evt.detail }}</div>
              </el-card>
            </el-timeline-item>
          </el-timeline>
          <div v-else-if="!timelineLoading" class="empty-tip">
            请选择资产查看事件时间线
          </div>
        </el-card>
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="ruleDialogVisible" :title="editingRule ? '编辑规则' : '新建规则'" width="640px"
      :close-on-click-modal="false" destroy-on-close>
      <el-form :model="ruleForm" label-width="100px" label-position="top">
        <el-form-item label="规则名称" required>
          <el-input v-model="ruleForm.name" placeholder="输入规则名称" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="ruleForm.description" type="textarea" :rows="2" />
        </el-form-item>
        <el-form-item label="关联类型" required>
          <el-select v-model="ruleForm.rule_type" style="width: 100%;">
            <el-option label="资产 ↔ 漏洞" value="asset_vuln" />
            <el-option label="资产 ↔ 告警" value="asset_alert" />
            <el-option label="漏洞 ↔ 告警" value="vuln_alert" />
            <el-option label="时序分析" value="temporal" />
          </el-select>
        </el-form-item>
        <el-form-item label="权重">
          <el-slider v-model="ruleForm.weight" :min="0.1" :max="5" :step="0.1" show-input />
        </el-form-item>
        <el-form-item label="匹配条件">
          <div v-for="(cond, ci) in ruleForm.conditions" :key="ci" style="display: flex; gap: 8px; margin-bottom: 8px;">
            <el-input v-model="cond.field" placeholder="字段名" style="width: 160px;" />
            <el-select v-model="cond.op" style="width: 120px;">
              <el-option label="等于" value="eq" />
              <el-option label="包含" value="contains" />
              <el-option label="属于" value="in" />
              <el-option label="≥" value="gte" />
              <el-option label="≤" value="lte" />
            </el-select>
            <el-input v-model="cond.value" placeholder="值" style="width: 160px;" />
            <el-button type="danger" :icon="Delete" circle @click="ruleForm.conditions.splice(ci, 1)" />
          </div>
          <el-button size="small" @click="ruleForm.conditions.push({ field: '', op: 'eq', value: '' })">
            <el-icon><Plus /></el-icon> 添加条件
          </el-button>
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="ruleForm.is_active" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="ruleDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="ruleSaving" @click="saveRule">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="nodeDetailVisible" :title="nodeDetailTitle" width="700px" destroy-on-close>
      <div v-if="nodeDetail.type === 'asset'">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="IP">{{ nodeDetail.data?.ip_address }}</el-descriptions-item>
          <el-descriptions-item label="主机名">{{ nodeDetail.data?.hostname || 'N/A' }}</el-descriptions-item>
          <el-descriptions-item label="类型">{{ nodeDetail.data?.asset_type }}</el-descriptions-item>
          <el-descriptions-item label="操作系统">{{ nodeDetail.data?.os || 'N/A' }}</el-descriptions-item>
          <el-descriptions-item label="业务单元">{{ nodeDetail.data?.business_unit || 'N/A' }}</el-descriptions-item>
          <el-descriptions-item label="关键等级">
            <el-tag :type="criticalityType(nodeDetail.data?.criticality)" size="small">
              {{ nodeDetail.data?.criticality }}
            </el-tag>
          </el-descriptions-item>
        </el-descriptions>
      </div>
      <div v-else-if="nodeDetail.type === 'vulnerability'">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="标题">{{ nodeDetail.data?.title }}</el-descriptions-item>
          <el-descriptions-item label="CVE">{{ nodeDetail.data?.cve_id || 'N/A' }}</el-descriptions-item>
          <el-descriptions-item label="CVSS">{{ nodeDetail.data?.cvss_score }}</el-descriptions-item>
          <el-descriptions-item label="严重程度">
            <el-tag :type="criticalityType(nodeDetail.data?.severity)" size="small">
              {{ nodeDetail.data?.severity }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="状态">{{ nodeDetail.data?.status }}</el-descriptions-item>
          <el-descriptions-item label="风险评分">{{ nodeDetail.data?.risk_score }}</el-descriptions-item>
        </el-descriptions>
      </div>
      <div v-else-if="nodeDetail.type === 'alert'">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="标题" :span="2">{{ nodeDetail.data?.title }}</el-descriptions-item>
          <el-descriptions-item label="严重程度">
            <el-tag :type="criticalityType(nodeDetail.data?.severity)" size="small">
              {{ nodeDetail.data?.severity }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="状态">{{ nodeDetail.data?.status }}</el-descriptions-item>
          <el-descriptions-item label="来源">{{ nodeDetail.data?.source || 'N/A' }}</el-descriptions-item>
          <el-descriptions-item label="触发时间">{{ nodeDetail.data?.triggered_at }}</el-descriptions-item>
          <el-descriptions-item label="内容" :span="2">{{ nodeDetail.data?.content }}</el-descriptions-item>
        </el-descriptions>
      </div>
      <div v-if="nodeDetail.correlations?.length" style="margin-top: 16px;">
        <h4 style="color: #ccc; margin-bottom: 8px;">关联关系</h4>
        <el-table :data="nodeDetail.correlations" size="small" stripe max-height="250">
          <el-table-column prop="target_type" label="关联类型" width="90">
            <template #default="{ row }">
              <el-tag :type="tagType(row.target_type)" size="small">{{ typeLabel(row.target_type) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="关联实体" min-width="180">
            <template #default="{ row }">{{ entityLabel(row.target_type, row) }}</template>
          </el-table-column>
          <el-table-column prop="correlation_score" label="分数" width="80">
            <template #default="{ row }">
              <span :style="{ color: scoreColor(row.correlation_score) }">{{ row.correlation_score }}</span>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-dialog>
  </div>
</template>

<script>
import { ref, reactive, onMounted, onUnmounted, nextTick, computed } from 'vue'
import axios from 'axios'
import * as echarts from 'echarts'
import { Delete } from '@element-plus/icons-vue'

const api = axios.create({ baseURL: '/api/v1' })

export default {
  name: 'Correlation',
  components: { Delete },
  setup() {
    const activeTab = ref('graph')
    const graphLoading = ref(false)
    const analysisLoading = ref(false)
    const timelineLoading = ref(false)
    const ruleSaving = ref(false)
    const graphChartRef = ref(null)
    let chartInstance = null

    const stats = reactive({})
    const graphData = reactive({ nodes: [], edges: [], categories: [] })
    const analysisResult = reactive({ results: [], attack_chains: [], statistics: null })
    const rules = ref([])
    const timelineEvents = ref([])
    const assetList = ref([])
    const minScore = ref(0.1)
    const filterAssetId = ref('')
    const dateRange = ref(null)
    const currentPage = ref(1)

    const ruleDialogVisible = ref(false)
    const editingRule = ref(null)
    const ruleForm = reactive({
      name: '', description: '', rule_type: 'asset_vuln',
      conditions: [], weight: 1.0, is_active: true,
    })

    const timelineAssetId = ref('')
    const nodeDetailVisible = ref(false)
    const nodeDetail = reactive({ type: '', title: '', data: null, correlations: [] })

    const pagedResults = computed(() => {
      const start = (currentPage.value - 1) * 20
      return analysisResult.results.slice(start, start + 20)
    })

    function tagType(type) {
      return { asset: '', vulnerability: 'danger', alert: 'warning', correlation: 'success' }[type] || 'info'
    }
    function typeLabel(type) {
      return { asset: '资产', vulnerability: '漏洞', alert: '告警', correlation: '关联' }[type] || type
    }
    function ruleTypeLabel(t) {
      return { asset_vuln: '资产-漏洞', asset_alert: '资产-告警', vuln_alert: '漏洞-告警', temporal: '时序' }[t] || t
    }
    function scoreColor(s) {
      if (s >= 0.7) return '#F56C6C'
      if (s >= 0.4) return '#E6A23C'
      return '#67C23A'
    }
    function criticalityType(c) {
      return { critical: 'danger', high: 'warning', medium: '', low: 'info' }[c] || 'info'
    }
    function timelineType(s) {
      return { critical: 'danger', high: 'warning', medium: 'primary', low: 'info' }[s] || 'info'
    }
    function entityLabel(type, row) {
      if (type === 'asset') return row.metadata?.asset_ip || row.source_id?.substring(0, 8)
      if (type === 'vulnerability') return row.metadata?.vuln_title?.substring(0, 30) || row.metadata?.cve || row.target_id?.substring(0, 8)
      if (type === 'alert') return row.metadata?.alert_title?.substring(0, 30) || row.target_id?.substring(0, 8)
      return (row.source_id || row.target_id || '').substring(0, 8)
    }

    async function refreshStats() {
      try {
        const { data } = await api.get('/correlation/statistics')
        if (data.success) Object.assign(stats, data.data)
      } catch (e) { console.error(e) }
    }

    async function loadGraph() {
      graphLoading.value = true
      try {
        const params = { min_score: minScore.value }
        if (filterAssetId.value) params.asset_id = filterAssetId.value
        const { data } = await api.get('/correlation/graph', { params })
        if (data.success) {
          graphData.nodes = data.data.nodes || []
          graphData.edges = data.data.edges || []
          graphData.categories = data.data.categories || []
          renderGraph()
        }
      } catch (e) { console.error(e) }
      graphLoading.value = false
    }

    function renderGraph() {
      if (!graphChartRef.value) return
      if (!chartInstance) {
        chartInstance = echarts.init(graphChartRef.value, 'dark')
      }
      chartInstance.setOption({
        backgroundColor: 'transparent',
        tooltip: {
          trigger: 'item',
          backgroundColor: '#1a1e2e',
          borderColor: '#333',
          textStyle: { color: '#eee' },
          formatter: (p) => {
            if (p.dataType === 'edge') {
              return `${p.data.source}<br/>→ ${p.data.target}<br/>关联分数: ${p.data.value?.toFixed(3)}`
            }
            return `<b>${p.data.type}</b><br/>${p.data.name}`
          }
        },
        legend: { data: ['资产', '漏洞', '告警'], textStyle: { color: '#ccc' }, top: 0 },
        series: [{
          type: 'graph',
          layout: 'force',
          animation: true,
          draggable: true,
          categories: graphData.categories,
          nodes: graphData.nodes,
          links: graphData.edges,
          roam: true,
          label: { show: true, position: 'right', color: '#aaa', fontSize: 10 },
          force: { repulsion: 260, gravity: 0.06, edgeLength: [80, 200], friction: 0.6 },
          emphasis: { focus: 'adjacency', lineStyle: { width: 4 } },
          lineStyle: { color: 'source', curveness: 0.2, opacity: 0.6 },
        }]
      })
    }

    async function runAnalysis() {
      analysisLoading.value = true
      try {
        const params = {}
        if (filterAssetId.value) params.asset_id = filterAssetId.value
        if (dateRange.value?.length === 2) params.time_range = dateRange.value.join(',')
        const { data } = await api.get('/correlation/analysis', { params })
        if (data.success) {
          analysisResult.results = data.data.results || []
          analysisResult.attack_chains = data.data.attack_chains || []
          analysisResult.statistics = data.data.statistics || {}
          stats.attack_chains = data.data.statistics?.attack_chains_detected || 0
          await loadGraph()
        }
      } catch (e) { console.error(e) }
      analysisLoading.value = false
    }

    async function loadRules() {
      try {
        const { data } = await api.get('/correlation/rules')
        if (data.success) rules.value = data.data
      } catch (e) { console.error(e) }
    }

    function showRuleDialog(rule = null) {
      editingRule.value = rule
      if (rule) {
        Object.assign(ruleForm, { ...rule, conditions: rule.conditions ? [...rule.conditions] : [] })
      } else {
        Object.assign(ruleForm, { name: '', description: '', rule_type: 'asset_vuln', conditions: [], weight: 1.0, is_active: true })
      }
      ruleDialogVisible.value = true
    }

    async function saveRule() {
      if (!ruleForm.name.trim()) return
      ruleSaving.value = true
      try {
        const payload = { ...ruleForm }
        if (editingRule.value) {
          await api.patch(`/correlation/rules/${editingRule.value.id}`, payload)
        } else {
          await api.post('/correlation/rules', payload)
        }
        ruleDialogVisible.value = false
        await loadRules()
        await refreshStats()
      } catch (e) { console.error(e) }
      ruleSaving.value = false
    }

    async function toggleRule(rule) {
      try {
        await api.patch(`/correlation/rules/${rule.id}`, { ...rule, conditions: rule.conditions || [] })
      } catch (e) {
        rule.is_active = !rule.is_active
        console.error(e)
      }
    }

    async function deleteRule(rule) {
      try {
        await api.delete(`/correlation/rules/${rule.id}`)
        await loadRules()
        await refreshStats()
      } catch (e) { console.error(e) }
    }

    async function loadAssets() {
      try {
        const { data } = await api.get('/assets', { params: { page_size: 200 } })
        assetList.value = data.data?.items || data.items || []
      } catch (e) { console.error(e) }
    }

    async function loadTimeline() {
      if (!timelineAssetId.value) return
      timelineLoading.value = true
      try {
        const params = { asset_id: timelineAssetId.value }
        if (dateRange.value?.length === 2) {
          params.time_start = dateRange.value[0]
          params.time_end = dateRange.value[1]
        }
        const { data } = await api.get(`/correlation/timeline/${timelineAssetId.value}`, { params })
        if (data.success) timelineEvents.value = data.data
      } catch (e) { console.error(e) }
      timelineLoading.value = false
    }

    async function onNodeClick(type, id) {
      nodeDetail.type = type
      nodeDetail.title = typeLabel(type) + ' 详情'
      nodeDetail.data = null
      nodeDetail.correlations = []
      nodeDetailVisible.value = true
      try {
        let endpoint = '/assets'
        if (type === 'vulnerability') endpoint = '/vulnerabilities'
        else if (type === 'alert') endpoint = '/alerts'
        const { data } = await api.get(`${endpoint}/${id}`)
        nodeDetail.data = data.data || data

        const { data: graphRes } = await api.get('/correlation/graph', { params: { min_score: 0.1 } })
        if (graphRes.success) {
          const key = `${type}:${id}`
          nodeDetail.correlations = graphRes.data.edges.filter(
            e => e.source === key || e.target === key
          ).map(e => ({
            target_type: e.source === key ? e.target.split(':')[0] : e.source.split(':')[0],
            target_id: e.source === key ? e.target.split(':')[1] : e.source.split(':')[1],
            correlation_score: e.value,
            metadata: {},
          }))
        }
      } catch (e) { console.error(e) }
    }

    function onTabClick(tab) {
      if (tab.paneName === 'rules') loadRules()
      if (tab.paneName === 'timeline') loadAssets()
    }

    function handleResize() {
      chartInstance?.resize()
    }

    onMounted(() => {
      refreshStats()
      loadGraph()
      window.addEventListener('resize', handleResize)
    })

    onUnmounted(() => {
      window.removeEventListener('resize', handleResize)
      chartInstance?.dispose()
      chartInstance = null
    })

    return {
      activeTab, graphLoading, analysisLoading, timelineLoading, ruleSaving,
      graphChartRef, stats, graphData, analysisResult, rules, timelineEvents,
      assetList, minScore, filterAssetId, dateRange, currentPage, pagedResults,
      ruleDialogVisible, editingRule, ruleForm,
      timelineAssetId, nodeDetailVisible, nodeDetail,
      tagType, typeLabel, ruleTypeLabel, scoreColor, criticalityType, timelineType, entityLabel,
      refreshStats, loadGraph, runAnalysis, loadRules, showRuleDialog, saveRule,
      toggleRule, deleteRule, loadAssets, loadTimeline, onNodeClick, onTabClick,
    }
  },
}
</script>

<style scoped>
.correlation-dashboard {
  padding: 16px;
  min-height: calc(100vh - 60px);
  background: #0a0e17;
  color: #e0e6ed;
}

.stats-row {
  margin-bottom: 16px;
}

.stat-card {
  background: #111827;
  border: 1px solid #1e293b;
  cursor: pointer;
  transition: border-color 0.2s;
}
.stat-card:hover { border-color: #409EFF; }

.stat-content {
  display: flex;
  align-items: center;
  gap: 16px;
}

.stat-icon {
  width: 48px;
  height: 48px;
  border-radius: 10px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 24px;
}
.stat-icon.blue { background: rgba(64,158,255,0.15); color: #409EFF; }
.stat-icon.red { background: rgba(245,108,108,0.15); color: #F56C6C; }
.stat-icon.orange { background: rgba(230,162,60,0.15); color: #E6A23C; }
.stat-icon.green { background: rgba(103,194,58,0.15); color: #67C23A; }

.stat-number { font-size: 28px; font-weight: 700; color: #f0f6fc; }
.stat-label { font-size: 13px; color: #8b949e; margin-top: 2px; }

.main-tabs :deep(.el-tabs__header) { margin-bottom: 16px; }
.main-tabs :deep(.el-tabs__item) { color: #8b949e; font-size: 14px; }
.main-tabs :deep(.el-tabs__item.is-active) { color: #409EFF; }
.main-tabs :deep(.el-tabs__nav-wrap::after) { background: #1e293b; }

.el-card {
  background: #111827;
  border: 1px solid #1e293b;
  color: #e0e6ed;
}
.el-card :deep(.el-card__header) {
  border-bottom: 1px solid #1e293b;
  color: #c9d1d9;
}

.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.header-actions { display: flex; align-items: center; gap: 12px; }

.graph-card { min-height: 500px; }
.graph-chart { width: 100%; height: 480px; }
.empty-tip {
  text-align: center;
  color: #8b949e;
  padding: 60px 0;
  font-size: 14px;
}

.chain-card {
  background: #0d1321;
  border: 1px solid #1e293b;
  margin-bottom: 12px;
}
.chain-card :deep(.el-card__body) { padding: 12px; }
.chain-name { color: #c9d1d9; font-size: 14px; margin-bottom: 8px; font-weight: 500; }
.chain-steps { margin-top: 8px; }

.el-table {
  --el-table-bg-color: #111827;
  --el-table-tr-bg-color: #111827;
  --el-table-header-bg-color: #161b22;
  --el-table-border-color: #1e293b;
  --el-table-text-color: #c9d1d9;
  --el-table-header-text-color: #8b949e;
}
.el-table :deep(.el-table__row:hover > td) { background: #1a2332 !important; }

.link-text {
  color: #58a6ff;
  cursor: pointer;
  font-size: 13px;
}
.link-text:hover { text-decoration: underline; }

.el-dialog {
  background: #111827;
  border: 1px solid #1e293b;
}
.el-dialog :deep(.el-dialog__header) { border-bottom: 1px solid #1e293b; }
.el-dialog :deep(.el-dialog__title) { color: #c9d1d9; }
.el-dialog :deep(.el-dialog__body) { color: #e0e6ed; }

.el-form-item :deep(.el-form-item__label) { color: #8b949e; }
.el-input :deep(.el-input__wrapper) { background: #0d1321; box-shadow: 0 0 0 1px #1e293b inset; }
.el-input :deep(.el-input__inner) { color: #e0e6ed; }
.el-textarea :deep(.el-textarea__inner) { background: #0d1321; color: #e0e6ed; border-color: #1e293b; }

.el-select :deep(.el-select__wrapper) { background: #0d1321; box-shadow: 0 0 0 1px #1e293b inset; }

.el-descriptions {
  --el-descriptions-table-border: 1px solid #1e293b;
}
.el-descriptions :deep(.el-descriptions__label) { background: #0d1321; color: #8b949e; }
.el-descriptions :deep(.el-descriptions__content) { background: #111827; color: #e0e6ed; }

.timeline-card {
  background: #0d1321;
  border: 1px solid #1e293b;
}
.timeline-card :deep(.el-card__body) { padding: 10px 14px; }
.timeline-title { color: #c9d1d9; font-size: 13px; }
.timeline-detail { color: #8b949e; font-size: 12px; margin-top: 4px; }

:deep(.el-timeline-item__tail) { border-left-color: #1e293b; }
:deep(.el-timeline-item__wrapper) { padding-left: 20px; }

.el-pagination :deep(.el-pager li) { background: #111827; color: #8b949e; }
.el-pagination :deep(.el-pager li.is-active) { background: #409EFF; color: #fff; }

.el-slider :deep(.el-slider__runway) { background: #1e293b; }
</style>
