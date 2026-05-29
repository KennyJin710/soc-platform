<template>
  <el-dialog v-model="visible" :title="title" width="420px" @close="handleClose">
    <p class="confirm-text">{{ message }}</p>
    <template #footer>
      <el-button @click="handleClose">取消</el-button>
      <el-button type="primary" :loading="loading" @click="handleConfirm">确定</el-button>
    </template>
  </el-dialog>
</template>

<script setup>
const visible = defineModel('visible', { type: Boolean, default: false })
defineProps({
  title: { type: String, default: '确认' },
  message: { type: String, default: '' },
  loading: { type: Boolean, default: false },
})
const emit = defineEmits(['confirm'])
function handleClose() { visible.value = false }
function handleConfirm() { emit('confirm') }
</script>

<style scoped>
.confirm-text {
  color: var(--text-secondary);
  line-height: 1.6;
}
</style>
