<template>
  <div class="risk-chart">
    <v-chart class="chart" :option="chartOption" autoresize />
  </div>
</template>

<script setup>
import { computed } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import { PieChart } from 'echarts/charts'
import { TooltipComponent, LegendComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

use([PieChart, TooltipComponent, LegendComponent, CanvasRenderer])

const props = defineProps({
  data: { type: Array, default: () => [] },
})

// 5-level severity palette (Sentry-inspired)
const colors = ['var(--color-critical)', 'var(--color-high)', 'var(--color-medium)', 'var(--color-success)', '#6366f1']
const levels = ['严重', '高危', '中危', '低危', '信息']

const chartOption = computed(() => ({
  tooltip: { trigger: 'item' },
  legend: { bottom: 0, textStyle: { color: '#8b8b98' } },
  series: [{
    type: 'pie',
    radius: ['40%', '70%'],
    avoidLabelOverlap: false,
    itemStyle: { borderRadius: 6, borderColor: '#0a0a0f', borderWidth: 2 },
    label: { show: false },
    emphasis: { label: { show: true, fontSize: 14, fontWeight: 'bold', color: '#ededef' } },
    data: levels.map((name, i) => ({
      name,
      value: props.data[i] ?? 0,
      itemStyle: { color: colors[i] },
    })),
  }],
}))
</script>

<style scoped>
.chart {
  width: 100%;
  height: 300px;
}
</style>
