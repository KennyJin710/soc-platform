<template>
  <div class="stat-card" :class="[`stat-card--${variant}`]">
    <div class="stat-card__header">
      <span class="stat-card__label">{{ label }}</span>
      <el-icon class="stat-card__icon"><component :is="icon" /></el-icon>
    </div>
    <div class="stat-card__value">{{ formattedValue }}</div>
    <div v-if="trend !== undefined" class="stat-card__trend" :class="{ 'is-up': trend > 0, 'is-down': trend < 0 }">
      {{ trend > 0 ? '↑' : '↓' }} {{ Math.abs(trend) }}%
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  label: { type: String, required: true },
  value: { type: [Number, String], required: true },
  icon: { type: [String, Object], default: '' },
  trend: { type: Number, default: undefined },
  variant: { type: String, default: 'default' },
})

const formattedValue = computed(() => {
  if (typeof props.value === 'number') {
    return props.value.toLocaleString()
  }
  return props.value
})
</script>

<style scoped>
.stat-card {
  background: var(--bg-elevated);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-md);
  padding: 20px;
  transition: all 0.3s;
}
.stat-card:hover {
  border-color: var(--color-primary);
  box-shadow: var(--shadow-glow);
}
.stat-card__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.stat-card__label {
  font-size: 13px;
  color: var(--text-secondary);
}
.stat-card__icon {
  font-size: 24px;
  color: var(--color-primary);
}
.stat-card__value {
  font-size: 28px;
  font-weight: 700;
  color: var(--text-primary);
}
.stat-card__trend {
  margin-top: 8px;
  font-size: 13px;
}
.stat-card__trend.is-up { color: var(--color-success); }
.stat-card__trend.is-down { color: var(--color-danger); }
.stat-card--success .stat-card__icon { color: var(--color-success); }
.stat-card--danger .stat-card__icon { color: var(--color-danger); }
.stat-card--warning .stat-card__icon { color: var(--color-warning); }
</style>
