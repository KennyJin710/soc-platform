<template>
  <div class="attack-matrix-page">
    <div class="page-header">
      <h2>ATT&CK 矩阵可视化</h2>
      <div class="header-actions">
        <el-button type="primary" @click="autoMap" :loading="mappingLoading">
          <el-icon><Refresh /></el-icon> 自动映射
        </el-button>
        <el-button type="success" @click="showMapDialog">
          <el-icon><Plus /></el-icon> 手动映射
        </el-button>
      </div>
    </div>

    <!-- 覆盖率统计卡片 -->
    <div class="coverage-cards">
      <div class="stat-card">
        <div class="stat-value">{{ coverage.total_techniques }}</div>
        <div class="stat-label">总技术数</div>
      </div>
      <div class="stat-card covered">
        <div class="stat-value">{{ coverage.covered_techniques }}</div>
        <div class="stat-label">已覆盖</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ coverage.coverage_rate }}%</div>
        <div class="stat-label">覆盖率</div>
      </div>
      <div class="stat-card">
        <el-progress type="dashboard" :percentage="coverage.coverage_rate || 0" :width="70" :stroke-width="6"
          :color="(coverage.coverage_rate || 0) > 60 ? '#67C23A' : (coverage.coverage_rate || 0) > 30 ? '#E6A23C' : '#F56C6C'" />
        <div class="stat-label">检测覆盖</div>
      </div>
    </div>

    <!-- 矩阵热力图 -->
    <div class="matrix-container">
      <v-chart :option="heatmapOption" autoresize style="height:100%;width:100%" @click="onMatrixClick" />
    </div>

    <!-- 技术详情面板 -->
    <el-drawer v-model="detailVisible" :title="detailTitle" size="450px" direction="rtl">
      <div v-if="selectedTech" class="tech-detail">
        <el-descriptions :column="1" border size="small">
          <el-descriptions-item label="技术ID">{{ selectedTech.id }}</el-descriptions-item>
          <el-descriptions-item label="技术名称">{{ selectedTech.name }}</el-descriptions-item>
          <el-descriptions-item label="中文名称">{{ selectedTech.name_cn }}</el-descriptions-item>
          <el-descriptions-item label="描述">{{ selectedTech.description }}</el-descriptions-item>
          <el-descriptions-item label="检测次数">
            <el-tag :type="selectedTech.detection_count > 0 ? 'success' : 'info'">{{ selectedTech.detection_count }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="覆盖率">
            <el-progress :percentage="Math.round((selectedTech.coverage || 0) * 100)" :stroke-width="8" style="width:200px" />
          </el-descriptions-item>
        </el-descriptions>

        <h4 style="margin:16px 0 8px;color:#cfd3dc">关联告警 ({{ selectedTech.mapped_alerts?.length || 0 }})</h4>
        <el-table :data="selectedTech.mapped_alerts || []" size="small" max-height="300"
          
          >
          <el-table-column prop="alert_id" label="告警ID" width="120" />
          <el-table-column prop="confidence" label="置信度" width="100">
            <template #default="{ row }">{{ Math.round(row.confidence * 100) }}%</template>
          </el-table-column>
          <el-table-column prop="is_manual" label="来源" width="80">
            <template #default="{ row }"><el-tag :type="row.is_manual ? 'warning' : 'success'" size="small">{{ row.is_manual ? '手动' : '自动' }}</el-tag></template>
          </el-table-column>
        </el-table>
      </div>
    </el-drawer>

    <!-- 手动映射对话框 -->
    <el-dialog v-model="mapDialogVisible" title="手动映射告警到ATT&CK" width="550px" @close="resetMapForm">
      <el-form :model="mapForm" label-width="100px" label-position="top">
        <el-form-item label="选择战术">
          <el-select v-model="mapForm.tactic_id" placeholder="选择ATT&CK战术" style="width:100%" @change="onTacticChange">
            <el-option v-for="t in tactics" :key="t.id" :label="t.name_cn || t.name" :value="t.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="选择技术">
          <el-select v-model="mapForm.technique_id" placeholder="选择技术" style="width:100%" :disabled="!mapForm.tactic_id">
            <el-option v-for="t in currentTechniques" :key="t.id" :label="`${t.id} - ${t.name_cn || t.name}`" :value="t.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="告警ID (可选)">
          <el-input v-model="mapForm.alert_id" placeholder="关联的告警ID" />
        </el-form-item>
        <el-form-item label="置信度">
          <el-slider v-model="mapForm.confidence" :min="0.1" :max="1" :step="0.1" show-stops />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="mapDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="submitMapping" :loading="submitLoading">确定</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script>
import { ref, computed, onMounted } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { HeatmapChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, VisualMapComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import api from '../api'

use([HeatmapChart, GridComponent, TooltipComponent, VisualMapComponent, CanvasRenderer])

export default {
  name: 'AttackMatrix',
  components: { VChart },
  setup() {
    const tactics = ref([])
    const coverage = ref({})
    const detailVisible = ref(false)
    const selectedTech = ref(null)
    const mapDialogVisible = ref(false)
    const mappingLoading = ref(false)
    const submitLoading = ref(false)
    const mapForm = ref({ tactic_id: '', technique_id: '', alert_id: '', confidence: 0.8 })

    const detailTitle = computed(() => selectedTech.value ? `${selectedTech.value.name_cn || selectedTech.value.name} (${selectedTech.value.id})` : '')

    const currentTechniques = computed(() => {
      if (!mapForm.value.tactic_id) return []
      const tactic = tactics.value.find(t => t.id === mapForm.value.tactic_id)
      return tactic?.techniques || []
    })

    const heatmapOption = computed(() => {
      if (!tactics.value.length) return {}

      const xData = tactics.value.map(t => t.name_cn || t.name)
      const allTechs = []
      const yData = []
      const heatData = []
      let yIdx = 0

      tactics.value.forEach((tactic, xi) => {
        tactic.techniques.forEach(tech => {
          const key = `${tech.id}`
          if (!yData.includes(key)) {
            yData.push(key)
            allTechs.push({ ...tech, tactic })
            yIdx = yData.length - 1
          } else {
            yIdx = yData.indexOf(key)
          }
          heatData.push([xi, yIdx, tech.detection_count || 0])
        })
      })

      return {
        tooltip: {
          formatter: (p) => {
            const tactic = tactics.value[p.value[0]]
            const tech = tactic?.techniques?.find(t => t.id === yData[p.value[1]])
            if (!tech) return ''
            return `<b>${tech.name_cn || tech.name}</b> (${tech.id})<br/>战术: ${tactic?.name_cn || tactic?.name}<br/>检测次数: ${tech.detection_count || 0}<br/>覆盖率: ${Math.round((tech.coverage || 0) * 100)}%<br/><span style="color:#5a7a9a">点击查看详情</span>`
          }
        },
        grid: { left: 120, right: 60, top: 10, bottom: 80 },
        xAxis: { type: 'category', data: xData, axisLabel: { color: '#5a7a9a', fontSize: 10, rotate: 45 }, splitArea: { show: false } },
        yAxis: { type: 'category', data: yData, axisLabel: { color: '#5a7a9a', fontSize: 9 }, splitArea: { show: false } },
        visualMap: { min: 0, max: 5, calculable: true, orient: 'horizontal', left: 'center', bottom: 0, text: ['高', '低'], textStyle: { color: '#5a7a9a' }, inRange: { color: ['#0d1b30', '#1a3a5c', '#0d6efd', 'var(--color-info)', '#67C23A'] } },
        series: [{
          type: 'heatmap', data: heatData,
          label: { show: false },
          itemStyle: { borderColor: '#0a1628', borderWidth: 1, borderRadius: 2 },
          emphasis: { itemStyle: { shadowBlur: 10, shadowColor: 'rgba(0,212,255,0.5)' } },
        }],
      }
    })

    function onMatrixClick(params) {
      if (params.componentType === 'series') {
        const tactic = tactics.value[params.value[0]]
        const tech = tactic?.techniques?.find(t => t.id === heatmapOption.value.yAxis.data[params.value[1]])
        if (tech) {
          selectedTech.value = tech
          detailVisible.value = true
        }
      }
    }

    async function loadData() {
      try {
        const [matrixRes, covRes] = await Promise.all([
          api.get('/attack-matrix/matrix'),
          api.get('/attack-matrix/coverage'),
        ])
        tactics.value = matrixRes.data?.tactics || []
        coverage.value = covRes.data || {}
      } catch (e) { console.error(e) }
    }

    async function autoMap() {
      mappingLoading.value = true
      try {
        const res = await api.post('/attack-matrix/auto-map')
        if (res.data?.new_mappings > 0) {
          loadData()
        }
      } catch (e) { console.error(e) }
      finally { mappingLoading.value = false }
    }

    function showMapDialog() { mapDialogVisible.value = true }
    function onTacticChange() { mapForm.value.technique_id = '' }
    function resetMapForm() { mapForm.value = { tactic_id: '', technique_id: '', alert_id: '', confidence: 0.8 } }

    async function submitMapping() {
      if (!mapForm.value.technique_id) return
      submitLoading.value = true
      try {
        await api.post('/attack-matrix/mapping', mapForm.value)
        mapDialogVisible.value = false
        loadData()
      } catch (e) { console.error(e) }
      finally { submitLoading.value = false }
    }

    onMounted(loadData)

    return {
      tactics, coverage, heatmapOption, detailVisible, detailTitle, selectedTech,
      mapDialogVisible, mapForm, currentTechniques, mappingLoading, submitLoading,
      onMatrixClick, autoMap, showMapDialog, onTacticChange, resetMapForm, submitMapping,
    }
  },
}
</script>

<style scoped>
.attack-matrix-page {
  padding: 20px;
  background: #0a1628;
  min-height: 100vh;
  color: #e5eaf3;
}
.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
}
.page-header h2 { margin: 0; font-size: 20px; color: var(--color-info); }
.header-actions { display: flex; gap: 10px; }
.coverage-cards {
  display: flex;
  gap: 16px;
  margin-bottom: 20px;
}
.stat-card {
  flex: 1;
  background: rgba(13, 27, 48, 0.8);
  border: 1px solid #1a3a5c;
  border-radius: 8px;
  padding: 16px;
  text-align: center;
}
.stat-card.covered { border-color: #67C23A; }
.stat-value { font-size: 28px; font-weight: bold; color: var(--color-info); }
.stat-card.covered .stat-value { color: #67C23A; }
.stat-label { margin-top: 4px; color: #5a7a9a; font-size: 13px; }
.matrix-container {
  background: rgba(13, 27, 48, 0.8);
  border: 1px solid #1a3a5c;
  border-radius: 8px;
  padding: 12px;
  height: 500px;
}
.tech-detail { padding: 10px; }
.el-descriptions { --el-descriptions-table-border: 1px solid #1a3a5c; }
</style>
