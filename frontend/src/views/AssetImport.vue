<template>
  <div class="asset-import">
    <el-card class="soc-card">
      <template #header><span style="color: #e5eaf3;">批量导入资产</span></template>

      <el-alert title="Excel 格式要求" type="info" show-icon :closable="false" style="margin-bottom: 20px; background: #1a1f2e; border-color: #2c2e33; color: #cfd3dc;">
        <p>支持 .xlsx / .xls 格式，表头可使用：名称/name、IP、管理IP、类型、数据中心、区域、操作系统、厂商、型号、状态、业务系统、备注</p>
      </el-alert>

      <el-upload drag :auto-upload="false" :limit="1" accept=".xlsx,.xls" :on-change="handleFileChange" :on-exceed="() => ElMessage.warning('只能上传一个文件')" style="margin-bottom: 20px;">
        <el-icon :size="40" color="#409EFF"><UploadFilled /></el-icon>
        <div style="color: #cfd3dc;">拖拽或点击上传 Excel 文件</div>
      </el-upload>

      <el-button type="primary" :loading="uploading" :disabled="!file" @click="doImport">
        开始导入
      </el-button>

      <el-table v-if="result" :data="result.errors" style="width: 100%; margin-top: 20px;"
        
        >
        <el-table-column prop="row" label="行号" width="80" />
        <el-table-column prop="reason" label="错误信息" />
      </el-table>

      <el-result v-if="result" icon="success" :title="`导入完成：成功 ${result.success_count}，跳过 ${result.skip_count}，失败 ${result.error_count}`" />
    </el-card>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { ElMessage } from 'element-plus'
import { assetApi } from '../api'

const file = ref(null)
const uploading = ref(false)
const result = ref(null)

function handleFileChange(uploadFile) {
  file.value = uploadFile.raw
}

async function doImport() {
  if (!file.value) return
  uploading.value = true
  try {
    const { data } = await assetApi.import(file.value)
    result.value = data
    ElMessage.success(`成功导入 ${data.success_count} 个资产`)
    file.value = null
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '导入失败')
  } finally {
    uploading.value = false
  }
}
</script>
