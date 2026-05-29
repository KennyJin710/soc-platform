<template>
  <div class="empty-state">
    <el-empty :description="description" :image-size="imageSize">
      <template v-if="$slots.action" #image>
        <slot name="image" />
      </template>
      <slot name="action" />
    </el-empty>
  </div>
</template>

<script setup>
defineProps({
  description: { type: String, default: '暂无数据' },
  imageSize: { type: Number, default: 120 },
})
</script>

<style scoped>
.empty-state {
  padding: 40px 0;
}
</style>
