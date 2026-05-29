<template>
  <div class="stat-card soc-card" :class="{ 'stat-card--clickable': clickable }" @click="clickable && $emit('click')">
    <div class="stat-card__header">
      <span class="stat-card__label">{{ title }}</span>
      <el-tag v-if="trend !== undefined" :type="trendType" size="small" effect="plain" round>
        <el-icon :size="10" v-if="trend > 0"><Top /></el-icon>
        <el-icon :size="10" v-else-if="trend < 0"><Bottom /></el-icon>
        {{ Math.abs(trend) }}%
      </el-tag>
    </div>
    <div class="stat-card__body">
      <div class="stat-card__value" :style="{ color }">
        <span ref="numRef">{{ displayValue }}</span>
        <span v-if="suffix" class="stat-card__suffix">{{ suffix }}</span>
      </div>
      <div class="stat-card__icon" :style="{ background: iconBg }">
        <el-icon :size="22"><component :is="icon" /></el-icon>
      </div>
    </div>
    <div class="stat-card__bar" :style="{ background: `linear-gradient(90deg, ${color}, transparent)` }"></div>
  </div>
</template>

<script setup>
import { ref, computed, watch, onMounted } from 'vue'

const props = defineProps({
  title:      { type: String, required: true },
  value:      { type: [Number, String], default: 0 },
  icon:       { type: String, default: 'Monitor' },
  color:      { type: String, default: 'var(--color-primary)' },
  suffix:     { type: String, default: '' },
  trend:      { type: Number, default: undefined },
  clickable:  { type: Boolean, default: false },
  animate:    { type: Boolean, default: true },
})

defineEmits(['click'])

const numRef = ref(null)
const displayValue = ref(props.value)

const iconBg = computed(() => {
  return `${props.color}15` // 15% opacity hex
})

const trendType = computed(() => {
  if (props.trend === undefined) return ''
  // 告警类指标：上升为危险
  if (['告警', '漏洞', '严重'].some(k => props.title.includes(k))) {
    return props.trend > 0 ? 'danger' : 'success'
  }
  return props.trend > 0 ? 'success' : 'danger'
})

// 数字滚动动画
function countUp(from, to, duration = 800) {
  if (!props.animate || typeof to !== 'number') {
    displayValue.value = to
    return
  }
  const start = performance.now()
  const diff = to - from
  function tick(now) {
    const elapsed = now - start
    const progress = Math.min(elapsed / duration, 1)
    // easeOutExpo
    const ease = progress === 1 ? 1 : 1 - Math.pow(2, -10 * progress)
    displayValue.value = Math.round(from + diff * ease)
    if (progress < 1) requestAnimationFrame(tick)
  }
  requestAnimationFrame(tick)
}

watch(() => props.value, (newVal, oldVal) => {
  countUp(Number(oldVal) || 0, Number(newVal) || 0)
})

onMounted(() => {
  countUp(0, Number(props.value) || 0)
})
</script>

<style scoped>
.stat-card {
  padding: 20px;
  position: relative;
  overflow: hidden;
  cursor: default;
  transition: all var(--transition-normal);
}
.stat-card:hover {
  transform: translateY(-2px);
  box-shadow: var(--shadow-glow);
}
.stat-card--clickable {
  cursor: pointer;
}

.stat-card__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.stat-card__label {
  font-size: 13px;
  color: var(--text-muted);
  font-weight: 500;
  letter-spacing: 0.5px;
}

.stat-card__body {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
}
.stat-card__value {
  font-size: 30px;
  font-weight: 700;
  line-height: 1;
  font-variant-numeric: tabular-nums;
}
.stat-card__suffix {
  font-size: 14px;
  font-weight: 400;
  margin-left: 4px;
  opacity: 0.7;
}

.stat-card__icon {
  width: 44px;
  height: 44px;
  border-radius: var(--radius-md);
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.stat-card__bar {
  position: absolute;
  bottom: 0;
  left: 0;
  right: 0;
  height: 2px;
  opacity: 0.6;
  transition: opacity var(--transition-fast);
}
.stat-card:hover .stat-card__bar {
  opacity: 1;
}
</style>
