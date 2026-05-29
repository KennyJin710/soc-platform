<template>
  <el-dialog v-model="visible" :title="title" :width="width" :close-on-click-modal="false">
    <slot><p>{{ message }}</p></slot>
    <template #footer>
      <el-button @click="visible = false">{{ cancelText }}</el-button>
      <el-button type="primary" :loading="loading" @click="$emit('confirm')">{{ confirmText }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup>
defineProps({
  title: { type: String, default: '确认' },
  message: { type: String, default: '' },
  width: { type: String, default: '420px' },
  confirmText: { type: String, default: '确认' },
  cancelText: { type: String, default: '取消' },
  loading: { type: Boolean, default: false },
})
defineEmits(['confirm'])
const visible = defineModel({ type: Boolean, default: false })
</script>
