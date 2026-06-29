<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-title">
        <h2>🔍 威胁情报</h2>
        <span class="page-subtitle">IOC 管理、情报源订阅与 Feed</span>
      </div>
      <div class="page-header__actions">
        <el-button type="primary" @click="showSourceDialog()">
          <el-icon><Plus /></el-icon> 添加情报源
        </el-button>
        <el-button type="success" @click="showImportDialog">
          <el-icon><Upload /></el-icon> 导入 IOC
        </el-button>
      </div>
    </div>

    <!-- Tabs -->
    <el-tabs v-model="activeTab" class="dark-tabs">
      <!-- ===================== Tab 1: IOC 管理 ===================== -->
      <el-tab-pane label="IOC 管理" name="ioc">
        <div class="filter-bar">
          <el-input v-model="iocSearch" placeholder="搜索 IOC 值..." prefix-icon="Search" clearable style="width: 250px" />
          <el-select v-model="iocTypeFilter" placeholder="类型" clearable style="width: 140px">
            <el-option label="IP" value="ip" />
            <el-option label="域名" value="domain" />
            <el-option label="URL" value="url" />
            <el-option label="文件哈希" value="hash" />
            <el-option label="邮箱" value="email" />
          </el-select>
          <el-select v-model="iocSeverityFilter" placeholder="严重等级" clearable style="width: 140px">
            <el-option label="严重" value="critical" />
            <el-option label="高" value="high" />
            <el-option label="中" value="medium" />
            <el-option label="低" value="low" />
          </el-select>
          <el-button type="danger" :disabled="!selectedIOCs.length" @click="batchDeleteIOCs">
            批量删除 ({{ selectedIOCs.length }})
          </el-button>
        </div>

        <el-table :data="filteredIOCs" class="dark-table" stripe @selection-change="onIocSelectionChange">
          <el-table-column type="selection" width="50" />
          <el-table-column prop="value" label="值" min-width="220" show-overflow-tooltip />
          <el-table-column prop="type" label="类型" width="100">
            <template #default="{ row }">
              <el-tag :type="iocTypeTag(row.type)" size="small" effect="dark">{{ iocTypeLabel(row.type) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="source" label="来源" width="120" />
          <el-table-column prop="severity" label="严重等级" width="100">
            <template #default="{ row }">
              <el-tag :type="severityTagType(row.severity)" size="small">{{ severityTagLabel(row.severity) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="90">
            <template #default="{ row }">
              <el-tag :type="iocStatusType(row.status)" size="small">{{ iocStatusLabel(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="updatedAt" label="更新时间" width="170" />
          <el-table-column label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <el-button link size="small" type="primary" @click="viewIocDetail(row)">详情</el-button>
              <el-button link size="small" type="danger" @click="deleteIoc(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <!-- ===================== Tab 2: 情报源 ===================== -->
      <el-tab-pane label="情报源" name="sources">
        <el-table :data="sources" class="dark-table" stripe>
          <el-table-column prop="name" label="名称" min-width="160" />
          <el-table-column prop="type" label="类型" width="120">
            <template #default="{ row }">
              <el-tag size="small" effect="plain">{{ row.type }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="url" label="URL" min-width="250" show-overflow-tooltip />
          <el-table-column prop="active" label="状态" width="80" align="center">
            <template #default="{ row }">
              <el-switch v-model="row.active" size="small" @change="toggleSource(row)" />
            </template>
          </el-table-column>
          <el-table-column label="操作" width="200" fixed="right">
            <template #default="{ row }">
              <el-button link size="small" type="primary" @click="showSourceDialog(row)">编辑</el-button>
              <el-button link size="small" type="success" @click="syncSource(row)">同步</el-button>
              <el-button link size="small" type="danger" @click="deleteSource(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <!-- ===================== Tab 3: Feed ===================== -->
      <el-tab-pane label="Feed" name="feeds">
        <el-table :data="feeds" class="dark-table" stripe>
          <el-table-column prop="name" label="名称" min-width="180" />
          <el-table-column prop="url" label="URL" min-width="300" show-overflow-tooltip />
          <el-table-column prop="frequency" label="频率" width="120" />
          <el-table-column prop="lastSync" label="上次同步" width="170" />
          <el-table-column label="操作" width="160" fixed="right">
            <template #default="{ row }">
              <el-button link size="small" type="success" @click="syncFeed(row)">立即同步</el-button>
              <el-button link size="small" type="danger" @click="deleteFeed(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>

    <!-- ===================== 情报源 Dialog ===================== -->
    <el-dialog v-model="sourceDialogVisible" :title="editingSource ? '编辑情报源' : '添加情报源'" width="520px" class="dark-dialog">
      <el-form :model="sourceForm" label-width="80px">
        <el-form-item label="名称">
          <el-input v-model="sourceForm.name" placeholder="输入情报源名称" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="sourceForm.type" placeholder="选择类型" style="width: 100%">
            <el-option label="STIX/TAXII" value="STIX/TAXII" />
            <el-option label="OTX (AlienVault)" value="OTX" />
            <el-option label="MISP" value="MISP" />
            <el-option label="CSV 导入" value="CSV" />
            <el-option label="自定义 API" value="API" />
          </el-select>
        </el-form-item>
        <el-form-item label="URL">
          <el-input v-model="sourceForm.url" placeholder="输入情报源 URL" />
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="sourceForm.active" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="sourceDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="saveSource">保存</el-button>
      </template>
    </el-dialog>

    <!-- ===================== 导入 IOC Dialog ===================== -->
    <el-dialog v-model="importDialogVisible" title="导入 IOC" width="520px" class="dark-dialog">
      <el-upload drag action="#" :auto-upload="false" accept=".csv,.txt,.json,.stix" :on-change="onIocFileChange">
        <el-icon class="el-icon--upload"><Upload /></el-icon>
        <div class="el-upload__text">拖拽文件到此处，或 <em>点击上传</em></div>
        <template #tip>
          <div class="el-upload__tip">支持 CSV、TXT、JSON、STIX 格式，单文件最大 50MB</div>
        </template>
      </el-upload>
      <template #footer>
        <el-button @click="importDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="confirmImportIOC">确认导入</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Upload } from '@element-plus/icons-vue'

// ── Tab state ──
const activeTab = ref('ioc')

// ── Helpers ──
function iocTypeTag(type) { return { ip: 'danger', domain: 'warning', url: '', hash: 'info', email: 'success' }[type] || 'info' }
function iocTypeLabel(type) { return { ip: 'IP', domain: '域名', url: 'URL', hash: '文件哈希', email: '邮箱' }[type] || type }
function severityTagType(s) { return { critical: 'danger', high: '', medium: 'warning', low: 'success' }[s] || 'info' }
function severityTagLabel(s) { return { critical: '严重', high: '高', medium: '中', low: '低' }[s] || s }
function iocStatusType(s) { return { active: 'danger', expired: 'info', false_positive: 'success' }[s] || 'info' }
function iocStatusLabel(s) { return { active: '活跃', expired: '已过期', false_positive: '误报' }[s] || s }

// ===================== IOC 管理 =====================
const iocSearch = ref('')
const iocTypeFilter = ref('')
const iocSeverityFilter = ref('')
const selectedIOCs = ref([])

const iocs = ref([
  { id: 1, value: '192.168.1.100', type: 'ip', source: 'AlienVault OTX', severity: 'critical', status: 'active', updatedAt: '2026-05-25 16:00' },
  { id: 2, value: 'malware.example.com', type: 'domain', source: 'MISP', severity: 'high', status: 'active', updatedAt: '2026-05-25 15:30' },
  { id: 3, value: 'http://evil.com/payload.exe', type: 'url', source: 'VirusTotal', severity: 'critical', status: 'active', updatedAt: '2026-05-25 14:20' },
  { id: 4, value: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6', type: 'hash', source: 'CrowdStrike', severity: 'high', status: 'active', updatedAt: '2026-05-25 13:00' },
  { id: 5, value: '10.0.0.50', type: 'ip', source: 'STIX/TAXII', severity: 'medium', status: 'active', updatedAt: '2026-05-25 12:00' },
  { id: 6, value: 'phishing-login.com', type: 'domain', source: 'PhishTank', severity: 'critical', status: 'active', updatedAt: '2026-05-25 11:00' },
  { id: 7, value: 'admin@malware.org', type: 'email', source: 'Abuse.ch', severity: 'medium', status: 'active', updatedAt: '2026-05-24 20:00' },
  { id: 8, value: 'http://192.168.1.200:8080/api', type: 'url', source: 'Internal', severity: 'low', status: 'false_positive', updatedAt: '2026-05-24 16:00' },
  { id: 9, value: 'f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2', type: 'hash', source: 'VirusTotal', severity: 'high', status: 'expired', updatedAt: '2026-05-20 10:00' },
  { id: 10, value: '45.33.32.156', type: 'ip', source: 'AlienVault OTX', severity: 'medium', status: 'active', updatedAt: '2026-05-25 09:00' },
])

const filteredIOCs = computed(() => {
  return iocs.value.filter(ioc => {
    if (iocSearch.value && !ioc.value.toLowerCase().includes(iocSearch.value.toLowerCase())) return false
    if (iocTypeFilter.value && ioc.type !== iocTypeFilter.value) return false
    if (iocSeverityFilter.value && ioc.severity !== iocSeverityFilter.value) return false
    return true
  })
})

function onIocSelectionChange(rows) { selectedIOCs.value = rows }

function viewIocDetail(row) {
  ElMessage.info(`IOC 详情：${row.value}`)
}

function deleteIoc(row) {
  ElMessageBox.confirm(`确定删除 IOC "${row.value}"？`, '确认删除', { type: 'warning' }).then(() => {
    const idx = iocs.value.findIndex(i => i.id === row.id)
    if (idx > -1) iocs.value.splice(idx, 1)
    ElMessage.success('IOC 已删除')
  }).catch(() => {})
}

function batchDeleteIOCs() {
  ElMessageBox.confirm(`确定批量删除 ${selectedIOCs.value.length} 条 IOC？`, '确认批量删除', { type: 'warning' }).then(() => {
    const ids = new Set(selectedIOCs.value.map(i => i.id))
    iocs.value = iocs.value.filter(i => !ids.has(i.id))
    selectedIOCs.value = []
    ElMessage.success('批量删除成功')
  }).catch(() => {})
}

// ===================== 情报源 =====================
const sources = ref([
  { id: 1, name: 'AlienVault OTX', type: 'OTX', url: 'https://otx.alienvault.com/api/v1', active: true },
  { id: 2, name: 'MISP 社区', type: 'MISP', url: 'https://misppriv.circl.lu', active: true },
  { id: 3, name: 'CrowdStrike Intel', type: 'STIX/TAXII', url: 'https://intel-api.crowdstrike.com/taxii', active: true },
  { id: 4, name: '内部威胁情报', type: 'API', url: 'https://intel.soc.local/api/v2/ioc', active: false },
])

const sourceDialogVisible = ref(false)
const editingSource = ref(null)
const sourceForm = ref({ name: '', type: 'OTX', url: '', active: true })

function showSourceDialog(source = null) {
  editingSource.value = source
  if (source) {
    sourceForm.value = { name: source.name, type: source.type, url: source.url, active: source.active }
  } else {
    sourceForm.value = { name: '', type: 'OTX', url: '', active: true }
  }
  sourceDialogVisible.value = true
}

function saveSource() {
  if (!sourceForm.value.name.trim()) { ElMessage.warning('请输入情报源名称'); return }
  if (!sourceForm.value.url.trim()) { ElMessage.warning('请输入 URL'); return }
  if (editingSource.value) {
    Object.assign(editingSource.value, sourceForm.value)
    ElMessage.success('情报源已更新')
  } else {
    sources.value.push({ id: Date.now(), ...sourceForm.value })
    ElMessage.success('情报源已添加')
  }
  sourceDialogVisible.value = false
}

function toggleSource(row) {
  ElMessage.success(row.active ? `情报源 "${row.name}" 已启用` : `情报源 "${row.name}" 已停用`)
}

function syncSource(row) {
  ElMessage.success(`正在同步情报源 "${row.name}"...`)
}

function deleteSource(row) {
  ElMessageBox.confirm(`确定删除情报源 "${row.name}"？`, '确认删除', { type: 'warning' }).then(() => {
    const idx = sources.value.findIndex(s => s.id === row.id)
    if (idx > -1) sources.value.splice(idx, 1)
    ElMessage.success('情报源已删除')
  }).catch(() => {})
}

// ===================== Feed =====================
const feeds = ref([
  { id: 1, name: 'CVE 每日摘要', url: 'https://feeds.soc.local/cve-daily', frequency: '每天 08:00', lastSync: '2026-05-25 08:00' },
  { id: 2, name: '恶意软件家族更新', url: 'https://feeds.soc.local/malware-weekly', frequency: '每周一 06:00', lastSync: '2026-05-19 06:00' },
  { id: 3, name: '攻击指标速报', url: 'https://feeds.soc.local/ioc-hourly', frequency: '每小时', lastSync: '2026-05-25 17:00' },
])

function syncFeed(row) {
  ElMessage.success(`正在同步 Feed "${row.name}"...`)
}

function deleteFeed(row) {
  ElMessageBox.confirm(`确定删除 Feed "${row.name}"？`, '确认删除', { type: 'warning' }).then(() => {
    const idx = feeds.value.findIndex(f => f.id === row.id)
    if (idx > -1) feeds.value.splice(idx, 1)
    ElMessage.success('Feed 已删除')
  }).catch(() => {})
}

// ===================== 导入 IOC =====================
const importDialogVisible = ref(false)
const iocFile = ref(null)

function showImportDialog() {
  iocFile.value = null
  importDialogVisible.value = true
}

function onIocFileChange(file) {
  iocFile.value = file.raw
}

function confirmImportIOC() {
  if (!iocFile.value) { ElMessage.warning('请选择文件'); return }
  importDialogVisible.value = false
  ElMessage.success(`文件 "${iocFile.value.name}" 导入成功`)
}
</script>

<style scoped>
.page-container { padding: 20px; }
.page-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; flex-wrap: wrap; gap: 12px; }
.page-title h2 { margin: 0; font-size: 20px; color: #e0e6ed; }
.page-subtitle { color: var(--text-muted); font-size: 13px; margin-left: 12px; }
.page-header__actions { display: flex; gap: 8px; }

.filter-bar { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; }

:deep(.el-tabs__item) { color: var(--text-muted); }
:deep(.el-tabs__item.is-active) { color: var(--color-info); }
:deep(.el-tabs__active-bar) { background-color: var(--color-info); }
</style>
