<template>
  <el-tag :type="tagType" :effect="effect" :size="size">
    {{ label }}
  </el-tag>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  status: { type: String, required: true },
  effect: { type: String, default: 'dark' },
  size: { type: String, default: 'default' },
})

const statusMap = {
  running: { label: '运行中', type: 'primary' },
  completed: { label: '已完成', type: 'success' },
  failed: { label: '失败', type: 'danger' },
  pending: { label: '待处理', type: 'warning' },
  cancelled: { label: '已取消', type: 'info' },
  active: { label: '活跃', type: 'success' },
  inactive: { label: '停用', type: 'info' },
  critical: { label: '严重', type: 'danger' },
  high: { label: '高危', type: 'danger' },
  medium: { label: '中危', type: 'warning' },
  low: { label: '低危', type: 'info' },
  info: { label: '信息', type: '' },
}

const mapped = computed(() => statusMap[props.status] || { label: props.status, type: '' })
const label = computed(() => mapped.value.label)
const tagType = computed(() => mapped.value.type)
</script>
