<template>
  <div class="asset-list">
    <el-card class="soc-card">
      <template #header>
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <span style="color: var(--text-primary);">资产列表</span>
          <div>
            <el-button v-if="selectedIds.length" type="danger" @click="batchDelete">
              <el-icon><Delete /></el-icon> 批量删除 ({{ selectedIds.length }})
            </el-button>
            <el-button type="primary" @click="$router.push('/assets/import')">
              <el-icon><Upload /></el-icon> 批量导入
            </el-button>
            <el-button type="primary" @click="showAddDialog = true">
              <el-icon><Plus /></el-icon> 新增资产
            </el-button>
          </div>
        </div>
      </template>

      <div class="filter-bar">
        <el-input v-model="filters.keyword" placeholder="搜索名称/IP" clearable style="width: 200px" @clear="loadAssets" @keyup.enter="loadAssets">
          <template #prefix><el-icon><Search /></el-icon></template>
        </el-input>
        <el-select v-model="filters.asset_type" placeholder="资产类型" clearable style="width: 140px" @change="loadAssets">
          <el-option v-for="(label, key) in typeLabels" :key="key" :label="label" :value="key" />
        </el-select>
        <el-select v-model="filters.status" placeholder="状态" clearable style="width: 100px" @change="loadAssets">
          <el-option label="在线" value="online" />
          <el-option label="离线" value="offline" />
          <el-option label="未知" value="unknown" />
        </el-select>
        <el-select v-model="filters.datacenter" placeholder="数据中心" clearable style="width: 130px" @change="loadAssets">
          <el-option v-for="dc in datacenters" :key="dc" :label="dc" :value="dc" />
        </el-select>
      </div>

      <el-table :data="assets" v-loading="loading" style="width: 100%; cursor: pointer"
        @selection-change="onSelectionChange"
        @row-click="(row, _col, ev) => { if (!ev.target.closest('.el-checkbox')) $router.push(`/assets/${row.id}`) }">
        <el-table-column type="selection" width="45" />
        <el-table-column prop="name" label="名称" min-width="150" />
        <el-table-column prop="ip" label="IP" width="140" />
        <el-table-column prop="management_ip" label="管理IP" width="140" />
        <el-table-column prop="asset_type" label="类型" width="120">
          <template #default="{ row }">{{ typeLabels[row.asset_type] || row.asset_type }}</template>
        </el-table-column>
        <el-table-column prop="datacenter" label="数据中心" width="100" />
        <el-table-column prop="os" label="操作系统" width="120" />
        <el-table-column prop="status" label="状态" width="80">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ statusLabel(row.status) }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="100" fixed="right">
          <template #default="{ row }">
            <el-button type="danger" link size="small" @click.stop="deleteAsset(row.id)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>

      <div style="display: flex; justify-content: flex-end; margin-top: 16px;">
        <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total"
          layout="total, prev, pager, next" @current-change="loadAssets" />
      </div>
    </el-card>

    <el-dialog v-model="showAddDialog" title="新增资产" width="600px">
      <el-form :model="assetForm" label-width="80px">
        <el-form-item label="名称" required><el-input v-model="assetForm.name" /></el-form-item>
        <el-form-item label="类型">
          <el-select v-model="assetForm.asset_type" style="width: 100%">
            <el-option v-for="(label, key) in typeLabels" :key="key" :label="label" :value="key" />
          </el-select>
        </el-form-item>
        <el-row :gutter="16">
          <el-col :span="12"><el-form-item label="IP"><el-input v-model="assetForm.ip_address" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item label="管理IP"><el-input v-model="assetForm.management_ip" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12"><el-form-item label="数据中心"><el-input v-model="assetForm.datacenter" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item label="区域"><el-input v-model="assetForm.region" /></el-form-item></el-col>
        </el-row>
        <el-row :gutter="16">
          <el-col :span="12"><el-form-item label="操作系统"><el-input v-model="assetForm.os" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item label="状态">
            <el-select v-model="assetForm.status" style="width: 100%">
              <el-option label="在线" value="online" /><el-option label="离线" value="offline" /><el-option label="未知" value="unknown" />
            </el-select>
          </el-form-item></el-col>
        </el-row>
        <el-form-item label="业务系统"><el-input v-model="assetForm.business_system" /></el-form-item>
        <el-form-item label="备注"><el-input v-model="assetForm.remark" type="textarea" :rows="2" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showAddDialog = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="createAsset">确认</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { assetApi } from '../api'

const typeLabels = {
  physical_server: '物理服务器', virtual_machine: '虚拟机', network_device: '网络设备',
  security_device: '安全设备', storage_device: '存储设备', store_terminal: '门店终端',
  cloud_resource: '云资源', web_application: 'Web 应用',
}

const assets = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const selectedIds = ref([])

function onSelectionChange(rows) { selectedIds.value = rows.map(r => r.id) }

async function batchDelete() {
  try {
    await ElMessageBox.confirm(`确认删除选中的 ${selectedIds.value.length} 个资产？关联的漏洞将同时删除。`, '批量删除', { type: 'warning' })
    const { data } = await assetApi.batchDelete(selectedIds.value)
    ElMessage.success(`成功删除 ${data.deleted} 个资产，级联删除 ${data.cascade_vulns} 个漏洞`)
    selectedIds.value = []
    loadAssets()
  } catch (e) { if (e !== 'cancel') ElMessage.error(e.response?.data?.detail || '批量删除失败') }
}
const showAddDialog = ref(false)
const submitting = ref(false)
const datacenters = ref([])

const filters = reactive({ keyword: '', asset_type: '', status: '', datacenter: '' })
const assetForm = reactive({ name: '', asset_type: 'physical_server', ip_address: '', management_ip: '', location: '', datacenter: '', region: '', os: '', vendor: '', model: '', status: 'unknown', business_system: '', remark: '' })

function statusType(s) { return { online: 'success', offline: 'danger', unknown: 'info' }[s] || 'info' }
function statusLabel(s) { return { online: '在线', offline: '离线', unknown: '未知' }[s] || s }

async function loadAssets() {
  loading.value = true
  try {
    const params = { page: page.value, page_size: pageSize.value, ...filters }
    Object.keys(params).forEach(k => !params[k] && delete params[k])
    const { data } = await assetApi.list(params)
    assets.value = data.items || []
    total.value = data.total || 0
  } catch (e) {
    ElMessage.error('加载失败')
  } finally {
    loading.value = false
  }
}

async function createAsset() {
  if (!assetForm.name) return ElMessage.warning('请输入名称')
  submitting.value = true
  try {
    await assetApi.create(assetForm)
    ElMessage.success('创建成功')
    showAddDialog.value = false
    Object.assign(assetForm, { name: '', asset_type: 'physical_server', ip_address: '', management_ip: '', location: '', datacenter: '', region: '', os: '', vendor: '', model: '', status: 'unknown', business_system: '', remark: '' })
    loadAssets()
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '创建失败')
  } finally {
    submitting.value = false
  }
}

async function deleteAsset(id) {
  try {
    await assetApi.delete(id)
    ElMessage.success('已删除')
    loadAssets()
  } catch (e) {
    if (e.response?.status === 409) {
      try {
        await ElMessageBox.confirm(
          e.response.data.detail + '\n\n是否强制删除（同时删除关联的漏洞）？',
          '删除确认',
          { type: 'warning', confirmButtonText: '强制删除', cancelButtonText: '取消', confirmButtonClass: 'el-button--danger' }
        )
        await assetApi.delete(id, { params: { force: true } })
        ElMessage.success('已强制删除')
        loadAssets()
      } catch { /* 用户取消 */ }
    } else {
      ElMessage.error(e.response?.data?.detail || '删除失败')
    }
  }
}

onMounted(async () => {
  loadAssets()
  try {
    const { data } = await assetApi.stats()
    datacenters.value = Object.keys(data.by_datacenter || {})
  } catch {}
})
</script>

<style scoped>
.filter-bar { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }
.asset-list :deep(.el-table__row) { cursor: pointer; }
</style>
