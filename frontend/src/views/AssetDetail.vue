<template>
  <div class="asset-detail">
    <el-page-header @back="$router.push('/assets')" style="margin-bottom: 20px;">
      <template #content><span style="color: #e5eaf3;">{{ asset.name || '资产详情' }}</span></template>
    </el-page-header>

    <el-card v-loading="loading" shadow="never">
      <el-descriptions :column="3" border>
        <el-descriptions-item label="资产ID">{{ asset.id }}</el-descriptions-item>
        <el-descriptions-item label="名称">{{ asset.name }}</el-descriptions-item>
        <el-descriptions-item label="类型">{{ typeLabels[asset.asset_type] || asset.asset_type }}</el-descriptions-item>
        <el-descriptions-item label="IP">{{ asset.ip || '-' }}</el-descriptions-item>
        <el-descriptions-item label="管理IP">{{ asset.management_ip || '-' }}</el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="statusType(asset.status)" size="small">{{ statusLabel(asset.status) }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="数据中心">{{ asset.datacenter || '-' }}</el-descriptions-item>
        <el-descriptions-item label="区域">{{ asset.region || '-' }}</el-descriptions-item>
        <el-descriptions-item label="操作系统">{{ asset.os || '-' }}</el-descriptions-item>
        <el-descriptions-item label="厂商">{{ asset.vendor || '-' }}</el-descriptions-item>
        <el-descriptions-item label="型号">{{ asset.model || '-' }}</el-descriptions-item>
        <el-descriptions-item label="业务系统">{{ asset.business_system || '-' }}</el-descriptions-item>
        <el-descriptions-item label="创建时间">{{ asset.created_at }}</el-descriptions-item>
        <el-descriptions-item label="更新时间">{{ asset.updated_at }}</el-descriptions-item>
        <el-descriptions-item label="备注" :span="3">{{ asset.remark || '-' }}</el-descriptions-item>
      </el-descriptions>
    </el-card>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { assetApi } from '../api'

const typeLabels = {
  physical_server: '物理服务器', virtual_machine: '虚拟机', network_device: '网络设备',
  security_device: '安全设备', storage_device: '存储设备', store_terminal: '门店终端',
  cloud_resource: '云资源', web_application: 'Web 应用',
}

const route = useRoute()
const asset = ref({})
const loading = ref(true)

function statusType(s) { return { online: 'success', offline: 'danger', unknown: 'info' }[s] || 'info' }
function statusLabel(s) { return { online: '在线', offline: '离线', unknown: '未知' }[s] || s }

onMounted(async () => {
  try {
    const { data } = await assetApi.get(route.params.id)
    asset.value = data
  } catch {
    // handled by router
  } finally {
    loading.value = false
  }
})
</script>

<style scoped>
.asset-detail :deep(.el-descriptions__label) { background: #141414 !important; color: #8b95a5 !important; }
.asset-detail :deep(.el-descriptions__content) { background: #1d1d1d !important; color: #cfd3dc !important; }
.asset-detail :deep(.el-descriptions__cell) { border-color: #2c2e33 !important; }
</style>
