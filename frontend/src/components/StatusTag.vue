<template>
  <el-tag :type="tagType" size="small" :effect="effect">{{ label }}</el-tag>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  status: { type: String, required: true },
  map: { type: Object, default: () => ({}) },
})

const entry = computed(() => props.map[props.status] || { label: props.status, type: 'info' })
const label = computed(() => entry.value.label)
const tagType = computed(() => entry.value.type || 'info')
const effect = computed(() => entry.value.effect || 'light')
</script>
