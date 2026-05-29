<template>
  <div class="page-header">
    <div class="breadcrumb">
      <el-breadcrumb separator="/">
        <el-breadcrumb-item :to="{ path: '/dashboard' }">首页</el-breadcrumb-item>
        <el-breadcrumb-item v-if="route.meta?.title">{{ route.meta.title }}</el-breadcrumb-item>
      </el-breadcrumb>
    </div>
    <h2 class="title" v-if="title">{{ title }}</h2>
  </div>
</template>

<script setup>
import { useRoute } from 'vue-router'
defineProps({ title: { type: String, default: '' } })
const route = useRoute()
</script>

<style scoped>
.page-header { margin-bottom: 16px; }
.breadcrumb { margin-bottom: 8px; }
.title { margin: 0; font-size: 20px; color: #e5eaf3; font-weight: 600; }
</style>
