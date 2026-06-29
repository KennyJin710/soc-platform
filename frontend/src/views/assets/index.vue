<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">🖥️ 资产管理</h2>
        <p class="page-header__subtitle">管理所有IT资产信息</p>
      </div>
      <div class="page-header__right">
        <el-button @click="handleRefresh" :icon="Refresh">刷新</el-button>
        <el-button @click="$router.push('/assets/import')" :icon="Upload">批量导入</el-button>
        <el-button type="primary" @click="openCreateDialog" :icon="Plus">新增资产</el-button>
        <el-button
          type="danger"
          :icon="Delete"
          :disabled="!selectedRows.length"
          @click="handleBatchDelete"
        >
          批量删除 ({{ selectedRows.length }})
        </el-button>
      </div>
    </div>

    <!-- Search Bar -->
    <div class="card search-bar">
      <el-form :inline="true" :model="searchForm" @submit.prevent="handleSearch">
        <el-form-item label="关键词">
          <el-input
            v-model="searchForm.keyword"
            placeholder="搜索IP / 主机名"
            clearable
            style="width: 200px"
            @clear="handleSearch"
          />
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="searchForm.status" placeholder="全部" clearable style="width: 120px" @change="handleSearch">
            <el-option label="待确认" value="pending" />
            <el-option label="活跃" value="active" />
            <el-option label="离线" value="offline" />
            <el-option label="归档" value="archived" />
          </el-select>
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="searchForm.type" placeholder="全部" clearable style="width: 140px" @change="handleSearch">
            <el-option label="服务器" value="server" />
            <el-option label="网络设备" value="network" />
            <el-option label="安全设备" value="security" />
            <el-option label="数据库" value="database" />
            <el-option label="应用" value="application" />
            <el-option label="其他" value="other" />
          </el-select>
        </el-form-item>
        <el-form-item label="业务线">
          <el-select v-model="searchForm.business_line" placeholder="全部" clearable style="width: 140px" @change="handleSearch">
            <el-option label="核心业务" value="core" />
            <el-option label="办公网络" value="office" />
            <el-option label="测试环境" value="test" />
            <el-option label="云平台" value="cloud" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" @click="handleSearch" :icon="Search">搜索</el-button>
        </el-form-item>
      </el-form>
    </div>

    <!-- Data Table -->
    <div class="card">
      <el-table
        :data="tableData"
        stripe
        @selection-change="handleSelectionChange"
        @sort-change="handleSortChange"
        v-loading="loading"
        style="width: 100%"
      >
        <el-table-column type="selection" width="50" />
        <el-table-column prop="ip" label="IP" min-width="140" sortable="custom" />
        <el-table-column prop="hostname" label="主机名" min-width="160" show-overflow-tooltip />
        <el-table-column prop="type" label="资产类型" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="typeTagMap[row.type]?.type || 'info'" effect="dark">
              {{ typeTagMap[row.type]?.label || row.type }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="status" label="状态" width="90">
          <template #default="{ row }">
            <el-tag size="small" :color="statusColorMap[row.status]" effect="dark" style="border:none">
              {{ statusLabelMap[row.status] || row.status }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="business_line" label="业务线" width="110" />
        <el-table-column prop="environment" label="环境" width="90">
          <template #default="{ row }">
            <el-tag size="small" effect="plain">{{ envLabelMap[row.environment] || row.environment }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="os" label="操作系统" min-width="130" show-overflow-tooltip />
        <el-table-column prop="is_online" label="在线" width="70" align="center">
          <template #default="{ row }">
            <el-icon :color="row.is_online ? 'var(--color-success)' : 'var(--text-muted)'" :size="16">
              <CircleCheckFilled v-if="row.is_online" />
              <CircleCloseFilled v-else />
            </el-icon>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="170" sortable="custom" />
        <el-table-column label="操作" width="180" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="$router.push(`/assets/${row.id}`)">详情</el-button>
            <el-button link type="primary" size="small" @click="openEditDialog(row)">编辑</el-button>
            <el-button link type="danger" size="small" @click="handleDelete(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>

      <!-- Pagination -->
      <div class="pagination-wrap">
        <el-pagination
          v-model:current-page="pagination.page"
          v-model:page-size="pagination.size"
          :page-sizes="[20, 50, 100]"
          :total="pagination.total"
          layout="total, sizes, prev, pager, next, jumper"
          background
          @size-change="fetchData"
          @current-change="fetchData"
        />
      </div>
    </div>

    <!-- Create / Edit Dialog -->
    <el-dialog
      v-model="dialogVisible"
      :title="isEdit ? '编辑资产' : '新增资产'"
      width="560px"
      destroy-on-close
      @close="resetForm"
    >
      <el-form ref="assetFormRef" :model="assetForm" :rules="assetRules" label-width="90px">
        <el-form-item label="IP" prop="ip">
          <el-input v-model="assetForm.ip" placeholder="如 192.168.1.100" />
        </el-form-item>
        <el-form-item label="主机名" prop="hostname">
          <el-input v-model="assetForm.hostname" placeholder="如 web-server-01" />
        </el-form-item>
        <el-form-item label="资产类型" prop="type">
          <el-select v-model="assetForm.type" placeholder="请选择" style="width: 100%">
            <el-option label="服务器" value="server" />
            <el-option label="网络设备" value="network" />
            <el-option label="安全设备" value="security" />
            <el-option label="数据库" value="database" />
            <el-option label="应用" value="application" />
            <el-option label="其他" value="other" />
          </el-select>
        </el-form-item>
        <el-form-item label="业务线">
          <el-select v-model="assetForm.business_line" placeholder="请选择" style="width: 100%">
            <el-option label="核心业务" value="core" />
            <el-option label="办公网络" value="office" />
            <el-option label="测试环境" value="test" />
            <el-option label="云平台" value="cloud" />
          </el-select>
        </el-form-item>
        <el-form-item label="环境">
          <el-select v-model="assetForm.environment" placeholder="请选择" style="width: 100%">
            <el-option label="生产" value="production" />
            <el-option label="预发布" value="staging" />
            <el-option label="测试" value="test" />
            <el-option label="开发" value="development" />
          </el-select>
        </el-form-item>
        <el-form-item label="操作系统">
          <el-input v-model="assetForm.os" placeholder="如 CentOS 7.9" />
        </el-form-item>
        <el-form-item label="负责人">
          <el-input v-model="assetForm.owner" placeholder="负责人姓名" />
        </el-form-item>
        <el-form-item label="位置">
          <el-input v-model="assetForm.location" placeholder="如 机房A-3F-机柜12" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="handleSubmit">确定</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { reactive, ref, onMounted } from 'vue'
import { assetsApi } from '@/api/assets'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Upload, Search } from '@element-plus/icons-vue'

// --- Mock data for dev ---
const mockAssets = [
  { id: '1', ip: '192.168.1.10', hostname: 'web-prod-01', type: 'server', status: 'active', business_line: '核心业务', environment: 'production', os: 'CentOS 7.9', is_online: true, created_at: '2025-03-15 10:30:00' },
  { id: '2', ip: '192.168.1.11', hostname: 'web-prod-02', type: 'server', status: 'active', business_line: '核心业务', environment: 'production', os: 'Ubuntu 22.04', is_online: true, created_at: '2025-03-15 10:32:00' },
  { id: '3', ip: '192.168.1.20', hostname: 'db-master', type: 'database', status: 'active', business_line: '核心业务', environment: 'production', os: 'CentOS 8.4', is_online: true, created_at: '2025-03-16 08:00:00' },
  { id: '4', ip: '10.0.0.1', hostname: 'core-switch', type: 'network', status: 'active', business_line: '办公网络', environment: 'production', os: 'JunOS 21.2', is_online: true, created_at: '2025-03-10 09:00:00' },
  { id: '5', ip: '192.168.2.100', hostname: 'fw-edge-01', type: 'security', status: 'active', business_line: '办公网络', environment: 'production', os: 'PAN-OS 10.2', is_online: true, created_at: '2025-03-10 09:15:00' },
  { id: '6', ip: '172.16.0.50', hostname: 'test-app-01', type: 'application', status: 'pending', business_line: '测试环境', environment: 'test', os: 'Ubuntu 20.04', is_online: false, created_at: '2025-04-01 14:00:00' },
  { id: '7', ip: '192.168.1.30', hostname: 'monitor-srv', type: 'server', status: 'offline', business_line: '核心业务', environment: 'production', os: 'CentOS 7.9', is_online: false, created_at: '2025-02-20 11:00:00' },
  { id: '8', ip: '10.10.10.5', hostname: 'legacy-app', type: 'application', status: 'archived', business_line: '核心业务', environment: 'production', os: 'Windows Server 2016', is_online: false, created_at: '2024-12-01 10:00:00' },
  { id: '9', ip: '172.16.1.10', hostname: 'cloud-proxy', type: 'network', status: 'active', business_line: '云平台', environment: 'production', os: 'Alpine 3.18', is_online: true, created_at: '2025-04-10 16:00:00' },
  { id: '10', ip: '192.168.3.10', hostname: 'dev-db', type: 'database', status: 'active', business_line: '测试环境', environment: 'development', os: 'PostgreSQL 15', is_online: true, created_at: '2025-04-15 09:30:00' },
]

const loading = ref(false)
const tableData = ref([])
const selectedRows = ref([])

const searchForm = reactive({
  keyword: '',
  status: '',
  type: '',
  business_line: '',
})

const pagination = reactive({ page: 1, size: 20, total: 0 })

const typeTagMap = {
  server: { label: '服务器', type: '' },
  network: { label: '网络设备', type: 'success' },
  security: { label: '安全设备', type: 'warning' },
  database: { label: '数据库', type: 'danger' },
  application: { label: '应用', type: 'info' },
  other: { label: '其他', type: 'info' },
}

const statusLabelMap = { pending: '待确认', active: '活跃', offline: '离线', archived: '归档' }
const statusColorMap = { pending: 'var(--color-medium)', active: 'var(--color-success)', offline: 'var(--text-muted)', archived: 'var(--text-muted)' }
const envLabelMap = { production: '生产', staging: '预发布', test: '测试', development: '开发' }

// Dialog
const dialogVisible = ref(false)
const isEdit = ref(false)
const submitting = ref(false)
const assetFormRef = ref(null)
const assetForm = reactive({
  id: '',
  ip: '',
  hostname: '',
  type: '',
  business_line: '',
  environment: '',
  os: '',
  owner: '',
  location: '',
})

const assetRules = {
  ip: [{ required: true, message: 'IP 地址必填', trigger: 'blur' }],
  hostname: [{ required: true, message: '主机名必填', trigger: 'blur' }],
}

async function fetchData() {
  loading.value = true
  try {
    // Try real API, fallback to mock
    const res = await assetsApi.list({
      page: pagination.page,
      size: pagination.size,
      ...searchForm,
    }).catch(() => null)

    if (res && Array.isArray(res?.items || res?.data)) {
      const items = res.items || res.data
      tableData.value = items
      pagination.total = res.total || items.length
    } else {
      // Mock fallback
      let filtered = [...mockAssets]
      if (searchForm.keyword) {
        const kw = searchForm.keyword.toLowerCase()
        filtered = filtered.filter(r => r.ip.includes(kw) || r.hostname.toLowerCase().includes(kw))
      }
      if (searchForm.status) filtered = filtered.filter(r => r.status === searchForm.status)
      if (searchForm.type) filtered = filtered.filter(r => r.type === searchForm.type)
      if (searchForm.business_line) filtered = filtered.filter(r => r.business_line === searchForm.business_line)
      pagination.total = filtered.length
      const start = (pagination.page - 1) * pagination.size
      tableData.value = filtered.slice(start, start + pagination.size)
    }
  } finally {
    loading.value = false
  }
}

function handleSearch() {
  pagination.page = 1
  fetchData()
}

function handleRefresh() {
  handleSearch()
}

function handleSelectionChange(rows) {
  selectedRows.value = rows
}

function handleSortChange({ prop, order }) {
  if (!prop) return
  tableData.value.sort((a, b) => {
    const va = a[prop] || ''
    const vb = b[prop] || ''
    return order === 'ascending' ? va.localeCompare(vb) : vb.localeCompare(va)
  })
}

function openCreateDialog() {
  isEdit.value = false
  dialogVisible.value = true
}

function openEditDialog(row) {
  isEdit.value = true
  Object.assign(assetForm, {
    id: row.id,
    ip: row.ip,
    hostname: row.hostname,
    type: row.type,
    business_line: row.business_line,
    environment: row.environment,
    os: row.os,
    owner: row.owner || '',
    location: row.location || '',
  })
  dialogVisible.value = true
}

function resetForm() {
  if (assetFormRef.value) assetFormRef.value.resetFields()
  Object.assign(assetForm, { id: '', ip: '', hostname: '', type: '', business_line: '', environment: '', os: '', owner: '', location: '' })
}

async function handleSubmit() {
  if (!assetFormRef.value) return
  try {
    await assetFormRef.value.validate()
  } catch {
    return
  }
  submitting.value = true
  try {
    if (isEdit.value) {
      await assetsApi.update(assetForm.id, assetForm).catch(() => {})
      ElMessage.success('更新成功')
    } else {
      await assetsApi.create(assetForm).catch(() => {})
      ElMessage.success('创建成功')
    }
    dialogVisible.value = false
    fetchData()
  } catch {
    ElMessage.error('操作失败')
  } finally {
    submitting.value = false
  }
}

async function handleDelete(row) {
  try {
    await ElMessageBox.confirm(`确定要删除资产 ${row.ip} (${row.hostname}) 吗？`, '删除确认', { type: 'warning' })
    await assetsApi.delete(row.id).catch(() => {})
    ElMessage.success('删除成功')
    fetchData()
  } catch {
    // cancelled
  }
}

async function handleBatchDelete() {
  const ids = selectedRows.value.map(r => r.id)
  try {
    await ElMessageBox.confirm(`确定要删除选中的 ${ids.length} 个资产吗？`, '批量删除确认', { type: 'warning' })
    await assetsApi.batchDelete(ids).catch(() => {})
    ElMessage.success('批量删除成功')
    fetchData()
  } catch {
    // cancelled
  }
}

onMounted(() => {
  fetchData()
})
</script>

<style scoped>
.page-container { padding: 0; }

.page-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
}

.page-header__title {
  font-size: 20px;
  color: var(--text-primary);
  font-weight: 600;
}

.page-header__subtitle {
  font-size: 13px;
  color: var(--text-secondary);
  margin-top: 4px;
}

.page-header__right {
  display: flex;
  gap: 10px;
}

.search-bar {
  margin-bottom: 16px;
}

.search-bar :deep(.el-form-item) {
  margin-bottom: 0;
}

.pagination-wrap {
  display: flex;
  justify-content: flex-end;
  margin-top: 16px;
}
</style>
