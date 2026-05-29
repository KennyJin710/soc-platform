<template>
  <div class="risk-chart soc-card">
    <div class="risk-chart__header">
      <span class="risk-chart__title">{{ title }}</span>
      <slot name="actions" />
    </div>
    <div class="risk-chart__body">
      <v-chart :option="chartOption" autoresize style="height: 100%" />
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import VChart from 'vue-echarts'
import { use } from 'echarts/core'
import * as echarts from 'echarts/core'
import { PieChart, BarChart, GaugeChart, LineChart } from 'echarts/charts'
import {
  TitleComponent, TooltipComponent, LegendComponent,
  GridComponent,
} from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

use([
  PieChart, BarChart, GaugeChart, LineChart,
  TitleComponent, TooltipComponent, LegendComponent,
  GridComponent, CanvasRenderer,
])

const props = defineProps({
  title: { type: String, default: '' },
  data:  { type: Array, default: () => [] },
  type:  { type: String, default: 'pie' },     // pie | bar | gauge | line
  height:{ type: String, default: '280px' },
})

const COLORS = ['#38bdf8', '#34d399', '#fbbf24', '#f87171', '#a78bfa', '#fb923c', '#f472b6', '#22d3ee']

const tooltipBase = {
  backgroundColor: 'rgba(17, 24, 39, 0.95)',
  borderColor: 'rgba(56, 189, 248, 0.2)',
  textStyle: { color: '#f1f5f9', fontSize: 12 },
}

const chartOption = computed(() => {
  switch (props.type) {
    case 'bar':
      return {
        tooltip: { ...tooltipBase, trigger: 'axis' },
        grid: { left: 56, right: 16, bottom: 32, top: 16, containLabel: false },
        xAxis: {
          type: 'category',
          data: props.data.map(d => d.name),
          axisLabel: { color: '#64748b', fontSize: 11, rotate: 15 },
          axisLine: { lineStyle: { color: 'rgba(148,163,184,0.12)' } },
          axisTick: { show: false },
        },
        yAxis: {
          type: 'value',
          axisLabel: { color: '#64748b', fontSize: 11 },
          splitLine: { lineStyle: { color: 'rgba(148,163,184,0.08)' } },
        },
        series: [{
          type: 'bar',
          data: props.data.map((d, i) => ({
            value: d.value,
            itemStyle: {
              color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
                { offset: 0, color: COLORS[i % COLORS.length] },
                { offset: 1, color: `${COLORS[i % COLORS.length]}33` },
              ]),
              borderRadius: [3, 3, 0, 0],
            },
          })),
          barWidth: '45%',
          animationDuration: 1000,
          animationEasing: 'cubicOut',
        }],
      }

    case 'line':
      return {
        tooltip: { ...tooltipBase, trigger: 'axis' },
        grid: { left: 48, right: 16, bottom: 32, top: 16 },
        xAxis: {
          type: 'category',
          data: props.data.map(d => d.name),
          axisLabel: { color: '#64748b', fontSize: 10 },
          axisLine: { lineStyle: { color: 'rgba(148,163,184,0.12)' } },
          axisTick: { show: false },
          boundaryGap: false,
        },
        yAxis: {
          type: 'value',
          axisLabel: { color: '#64748b' },
          splitLine: { lineStyle: { color: 'rgba(148,163,184,0.08)' } },
        },
        series: [{
          type: 'line',
          data: props.data.map(d => d.value),
          smooth: true,
          symbol: 'circle',
          symbolSize: 6,
          lineStyle: { color: '#38bdf8', width: 2 },
          itemStyle: { color: '#38bdf8' },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: 'rgba(56,189,248,0.2)' },
              { offset: 1, color: 'rgba(56,189,248,0)' },
            ]),
          },
          animationDuration: 1500,
        }],
      }

    case 'gauge':
      const val = props.data[0]?.value ?? 0
      return {
        tooltip: { ...tooltipBase },
        series: [{
          type: 'gauge',
          startAngle: 200,
          endAngle: -20,
          min: 0,
          max: 100,
          progress: { show: true, width: 12, roundCap: true },
          pointer: { length: '55%', width: 5, itemStyle: { color: '#38bdf8' } },
          axisLine: {
            lineStyle: { width: 12, color: [[1, 'rgba(56,189,248,0.12)']] },
          },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          detail: {
            valueAnimation: true,
            fontSize: 28,
            fontWeight: 700,
            color: '#f1f5f9',
            offsetCenter: [0, '70%'],
            formatter: '{value}',
          },
          data: [{ value: val }],
          animationDuration: 1200,
        }],
      }

    default: // pie
      return {
        tooltip: {
          ...tooltipBase,
          trigger: 'item',
          formatter: '{b}: {c} ({d}%)',
        },
        legend: {
          orient: 'vertical',
          right: 8,
          top: 'center',
          textStyle: { color: '#64748b', fontSize: 12 },
          itemWidth: 10,
          itemHeight: 10,
          itemGap: 12,
        },
        series: [{
          type: 'pie',
          radius: ['42%', '72%'],
          center: ['38%', '50%'],
          avoidLabelOverlap: false,
          label: { show: false },
          emphasis: {
            label: { show: true, fontSize: 14, fontWeight: 600, color: '#f1f5f9' },
            itemStyle: { shadowBlur: 20, shadowColor: 'rgba(0,0,0,0.3)' },
          },
          data: props.data.map((d, i) => ({
            name: d.name,
            value: d.value,
            itemStyle: { color: COLORS[i % COLORS.length] },
          })),
          animationType: 'expansion',
          animationDuration: 1000,
          animationEasing: 'cubicOut',
        }],
      }
  }
})
</script>

<style scoped>
.risk-chart {
  padding: 0;
  overflow: hidden;
  height: var(--chart-h, 280px);
  display: flex;
  flex-direction: column;
}

.risk-chart__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 14px 20px 0;
  flex-shrink: 0;
}

.risk-chart__title {
  font-size: 14px;
  font-weight: 600;
  color: var(--text-primary);
  letter-spacing: 0.3px;
}

.risk-chart__body {
  flex: 1;
  min-height: 0;
  padding: 0 8px 8px;
}
</style>
