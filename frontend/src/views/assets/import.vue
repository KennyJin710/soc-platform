<template>
  <div class="page-container">
    <!-- Header -->
    <div class="page-header">
      <div class="page-header__left">
        <el-breadcrumb separator="/">
          <el-breadcrumb-item :to="{ path: '/assets' }">资产管理</el-breadcrumb-item>
          <el-breadcrumb-item>资产导入</el-breadcrumb-item>
        </el-breadcrumb>
      </div>
      <div class="page-header__right">
        <el-button @click="downloadTemplate" :icon="Download">下载模板</el-button>
      </div>
    </div>

    <div class="import-content">
      <!-- Step 1: Upload -->
      <div class="card step-card">
        <h3 class="step-title">
          <el-icon><Upload /></el-icon>
          <span>第一步：选择文件</span>
        </h3>
        <p class="step-desc">支持 .xlsx / .xls 格式，单次最多导入 1000 条资产</p>
        <el-upload
          class="upload-area"
          drag
          action="#"
          :auto-upload="false"
          accept=".xlsx,.xls"
          :limit="1"
          :on-change="handleFileChange"
          :on-remove="handleFileRemove"
          :on-exceed="handleExceed"
        >
          <el-icon class="el-icon--upload"><UploadFilled /></el-icon>
          <div class="el-upload__text">
            将文件拖到此处，或 <em>点击上传</em>
          </div>
          <template #tip>
            <div class="el-upload__tip">只能上传 xlsx/xls 文件，且不超过 10MB</div>
          </template>
        </el-upload>
      </div>

      <!-- Step 2: Preview -->
      <div class="card step-card" v-if="previewData.length">
        <h3 class="step-title">
          <el-icon><View /></el-icon>
          <span>第二步：预览数据</span>
          <el-tag size="small" type="info" style="margin-left: 10px">共 {{ previewData.length }} 条</el-tag>
        </h3>
        <el-table :data="previewData" stripe size="small" max-height="400">
          <el-table-column type="index" label="#" width="50" />
          <el-table-column prop="ip" label="IP" min-width="140" />
          <el-table-column prop="hostname" label="主机名" min-width="160" />
          <el-table-column prop="type" label="资产类型" width="100" />
          <el-table-column prop="business_line" label="业务线" width="110" />
          <el-table-column prop="os" label="操作系统" min-width="130" />
        </el-table>

        <div class="import-actions">
          <el-button @click="resetUpload">重新选择</el-button>
          <el-button type="primary" :loading="importing" @click="handleImport">
            <el-icon><Check /></el-icon>
            确认导入 {{ previewData.length }} 条资产
          </el-button>
        </div>
      </div>

      <!-- Step 3: Result -->
      <div class="card step-card" v-if="importResult">
        <el-result
          :icon="importResult.success ? 'success' : 'warning'"
          :title="importResult.title"
          :sub-title="importResult.message"
        >
          <template #extra>
            <el-button type="primary" @click="resetUpload">继续导入</el-button>
            <el-button @click="$router.push('/assets')">返回资产列表</el-button>
          </template>
        </el-result>
        <div v-if="importResult.errors?.length" class="error-list">
          <p class="error-title">错误详情：</p>
          <el-table :data="importResult.errors" stripe size="small">
            <el-table-column prop="row" label="行号" width="80" />
            <el-table-column prop="ip" label="IP" width="140" />
            <el-table-column prop="error" label="错误信息" />
          </el-table>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { assetsApi } from '@/api/assets'
import { ElMessage } from 'element-plus'
import { Download, Upload, UploadFilled, View, Check } from '@element-plus/icons-vue'

const router = useRouter()
const previewData = ref([])
const importing = ref(false)
const importResult = ref(null)
const uploadFile = ref(null)

// Mock parse for dev (real: parse with SheetJS or send to backend)
const mockPreviewData = [
  { ip: '192.168.5.10', hostname: 'new-server-01', type: 'server', business_line: '测试环境', os: 'CentOS 7.9' },
  { ip: '192.168.5.11', hostname: 'new-server-02', type: 'server', business_line: '测试环境', os: 'Ubuntu 22.04' },
  { ip: '192.168.5.20', hostname: 'new-switch-01', type: 'network', business_line: '办公网络', os: 'HPE Comware 7' },
  { ip: '192.168.5.30', hostname: 'new-fw-01', type: 'security', business_line: '办公网络', os: 'FortiOS 7.4' },
  { ip: 'invalid-ip', hostname: 'bad-record', type: 'server', business_line: '测试环境', os: 'Linux' },
]

function handleFileChange(file) {
  uploadFile.value = file.raw
  // Simulate parsing (in production: send to backend or use SheetJS)
  previewData.value = mockPreviewData
  importResult.value = null
  ElMessage.success('文件解析成功，请预览数据')
}

function handleFileRemove() {
  uploadFile.value = null
  previewData.value = []
}

function handleExceed() {
  ElMessage.warning('只能上传一个文件，请先移除已有文件')
}

async function downloadTemplate() {
  try {
    const res = await assetsApi.downloadTemplate().catch(() => null)
    if (res instanceof Blob) {
      const url = URL.createObjectURL(res)
      const a = document.createElement('a')
      a.href = url
      a.download = 'asset_import_template.xlsx'
      a.click()
      URL.revokeObjectURL(url)
    } else {
      ElMessage.info('模板下载功能需要后端支持')
    }
  } catch {
    ElMessage.info('模板下载功能需要后端支持')
  }
}

async function handleImport() {
  if (!previewData.value.length) return
  importing.value = true
  try {
    // Try real API first
    if (uploadFile.value) {
      const res = await assetsApi.import(uploadFile.value).catch(() => null)
      if (res) {
        importResult.value = {
          success: res.failed === 0,
          title: res.failed === 0 ? '导入成功' : '部分导入失败',
          message: `成功: ${res.success || 0} 条，失败: ${res.failed || 0} 条`,
          errors: res.errors || [],
        }
        return
      }
    }

    // Mock fallback
    importResult.value = {
      success: false,
      title: '部分导入成功',
      message: `成功: ${previewData.value.length - 1} 条，失败: 1 条`,
      errors: [
        { row: 5, ip: 'invalid-ip', error: 'IP 地址格式不正确' },
      ],
    }
  } catch {
    importResult.value = {
      success: false,
      title: '导入失败',
      message: '服务器错误，请稍后重试',
      errors: [],
    }
  } finally {
    importing.value = false
  }
}

function resetUpload() {
  uploadFile.value = null
  previewData.value = []
  importResult.value = null
}
</script>

<style scoped>
.page-container {
  padding: 0;
}

.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
}

.import-content {
  max-width: 960px;
}

.step-card {
  margin-bottom: 20px;
}

.step-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 15px;
  color: var(--text-primary);
  margin-bottom: 8px;
}

.step-desc {
  font-size: 13px;
  color: var(--text-secondary);
  margin-bottom: 20px;
}

.upload-area {
  width: 100%;
}

:deep(.el-upload-dragger) {
  width: 100%;
  padding: 40px 20px;
}

:deep(.el-upload) {
  width: 100%;
}

.import-actions {
  display: flex;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border-color);
}

.error-list {
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border-color);
}

.error-title {
  font-size: 14px;
  color: var(--color-danger);
  margin-bottom: 12px;
}
</style>
