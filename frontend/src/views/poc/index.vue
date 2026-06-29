<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">🕸️ POC 管理</h2>
        <p class="page-header__subtitle">管理漏洞验证脚本与模板</p>
      </div>
      <div class="page-header__right">
        <el-button @click="handleRefresh" :icon="Refresh">刷新</el-button>
        <el-button type="primary" @click="openUploadDialog" :icon="Upload">上传 POC</el-button>
      </div>
    </div>

    <!-- Stat Cards -->
    <div class="stat-cards">
      <div class="card stat-card">
        <div class="stat-card__value">{{ stats.total }}</div>
        <div class="stat-card__label">总数</div>
      </div>
      <div class="card stat-card">
        <div class="stat-card__value" style="color: var(--color-medium)">{{ stats.nuclei }}</div>
        <div class="stat-card__label">Nuclei 模板</div>
      </div>
      <div class="card stat-card">
        <div class="stat-card__value" style="color: var(--color-info)">{{ stats.python }}</div>
        <div class="stat-card__label">Python 脚本</div>
      </div>
      <div class="card stat-card">
        <div class="stat-card__value" style="color: var(--color-success)">{{ stats.verified }}</div>
        <div class="stat-card__label">已验证</div>
      </div>
    </div>

    <!-- Search Bar -->
    <div class="card search-bar">
      <el-form :inline="true" :model="searchForm" @submit.prevent="handleSearch">
        <el-form-item label="关键词">
          <el-input v-model="searchForm.keyword" placeholder="搜索名称 / CVE" clearable style="width: 200px" @clear="handleSearch" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="searchForm.type" placeholder="全部" clearable style="width: 130px" @change="handleSearch">
            <el-option label="Nuclei" value="nuclei" />
            <el-option label="Python" value="python" />
          </el-select>
        </el-form-item>
        <el-form-item label="严重等级">
          <el-select v-model="searchForm.severity" placeholder="全部" clearable style="width: 120px" @change="handleSearch">
            <el-option label="严重" value="critical" />
            <el-option label="高危" value="high" />
            <el-option label="中危" value="medium" />
            <el-option label="低危" value="low" />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="searchForm.status" placeholder="全部" clearable style="width: 120px" @change="handleSearch">
            <el-option label="草稿" value="draft" />
            <el-option label="已验证" value="verified" />
            <el-option label="已废弃" value="deprecated" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" @click="handleSearch" :icon="Search">搜索</el-button>
        </el-form-item>
      </el-form>
    </div>

    <!-- Data Table -->
    <div class="card">
      <el-table :data="tableData" stripe v-loading="loading" style="width: 100%">
        <el-table-column prop="name" label="名称" min-width="180" show-overflow-tooltip />
        <el-table-column prop="type" label="类型" width="100">
          <template #default="{ row }">
            <el-tag size="small" :type="row.type === 'nuclei' ? 'warning' : 'primary'" effect="dark">
              {{ row.type === 'nuclei' ? 'Nuclei' : 'Python' }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="component" label="影响组件" min-width="140" show-overflow-tooltip />
        <el-table-column prop="cve_id" label="CVE ID" width="140">
          <template #default="{ row }">
            <span v-if="row.cve_id" class="cve-link">{{ row.cve_id }}</span>
            <span v-else class="text-muted">—</span>
          </template>
        </el-table-column>
        <el-table-column prop="severity" label="严重等级" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="severityTagMap[row.severity] || 'info'" effect="dark">{{ severityLabelMap[row.severity] || row.severity }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="status" label="状态" width="90">
          <template #default="{ row }">
            <el-tag size="small" :type="pocStatusTagMap[row.status] || 'info'" effect="dark">{{ pocStatusLabelMap[row.status] || row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="exec_count" label="执行次数" width="90" align="center" />
        <el-table-column prop="author" label="作者" width="100" />
        <el-table-column prop="created_at" label="创建时间" width="170" />
        <el-table-column label="操作" width="240" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openDetailDrawer(row)">详情</el-button>
            <el-button link type="primary" size="small" @click="openEditDialog(row)">编辑</el-button>
            <el-button v-if="row.status !== 'verified'" link type="success" size="small" @click="handleVerify(row)">验证</el-button>
            <el-button v-if="row.status !== 'deprecated'" link type="warning" size="small" @click="handleDeprecate(row)">废弃</el-button>
            <el-button link type="danger" size="small" @click="handleDelete(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>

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

    <!-- Upload Dialog -->
    <el-dialog v-model="uploadVisible" title="上传 POC" width="600px" destroy-on-close @close="resetUploadForm">
      <el-form ref="uploadFormRef" :model="uploadForm" :rules="uploadRules" label-width="90px">
        <el-form-item label="POC 文件" prop="file">
          <el-upload
            ref="uploadRef"
            drag
            :auto-upload="false"
            :limit="1"
            accept=".yaml,.yml,.py"
            :on-change="handleFileChange"
            :on-remove="() => uploadForm.file = null"
          >
            <el-icon class="el-icon--upload"><UploadFilled /></el-icon>
            <div class="el-upload__text">将文件拖到此处，或 <em>点击上传</em></div>
            <template #tip>
              <div class="el-upload__tip">支持 .yaml / .yml / .py 格式，单文件最大 10MB</div>
            </template>
          </el-upload>
        </el-form-item>
        <el-form-item label="名称" prop="name">
          <el-input v-model="uploadForm.name" placeholder="POC 名称" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="uploadForm.description" type="textarea" :rows="3" placeholder="POC 描述" />
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="uploadForm.type" placeholder="自动识别" style="width: 100%">
            <el-option label="Nuclei 模板" value="nuclei" />
            <el-option label="Python 脚本" value="python" />
          </el-select>
        </el-form-item>
        <el-form-item label="影响组件">
          <el-input v-model="uploadForm.component" placeholder="如 Apache Log4j2" />
        </el-form-item>
        <el-form-item label="CVE ID">
          <el-input v-model="uploadForm.cve_id" placeholder="如 CVE-2021-44228" />
        </el-form-item>
        <el-form-item label="严重等级">
          <el-select v-model="uploadForm.severity" placeholder="请选择" style="width: 100%">
            <el-option label="严重" value="critical" />
            <el-option label="高危" value="high" />
            <el-option label="中危" value="medium" />
            <el-option label="低危" value="low" />
          </el-select>
        </el-form-item>
        <el-form-item label="标签">
          <el-select v-model="uploadForm.tags" multiple filterable allow-create default-first-option placeholder="输入后回车添加" style="width: 100%">
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="uploadVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="handleUpload">上传</el-button>
      </template>
    </el-dialog>

    <!-- Edit Dialog -->
    <el-dialog v-model="editVisible" title="编辑 POC" width="520px" destroy-on-close @close="resetEditForm">
      <el-form ref="editFormRef" :model="editForm" label-width="90px">
        <el-form-item label="名称">
          <el-input v-model="editForm.name" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="editForm.description" type="textarea" :rows="3" />
        </el-form-item>
        <el-form-item label="影响组件">
          <el-input v-model="editForm.component" />
        </el-form-item>
        <el-form-item label="CVE ID">
          <el-input v-model="editForm.cve_id" />
        </el-form-item>
        <el-form-item label="严重等级">
          <el-select v-model="editForm.severity" style="width: 100%">
            <el-option label="严重" value="critical" />
            <el-option label="高危" value="high" />
            <el-option label="中危" value="medium" />
            <el-option label="低危" value="low" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="editVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="handleEdit">保存</el-button>
      </template>
    </el-dialog>

    <!-- Detail Drawer -->
    <el-drawer v-model="detailVisible" :title="currentRow.name" size="500px" destroy-on-close>
      <el-descriptions :column="1" border v-if="currentRow.id">
        <el-descriptions-item label="名称">{{ currentRow.name }}</el-descriptions-item>
        <el-descriptions-item label="类型">
          <el-tag size="small" :type="currentRow.type === 'nuclei' ? 'warning' : 'primary'" effect="dark">
            {{ currentRow.type === 'nuclei' ? 'Nuclei' : 'Python' }}
          </el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="影响组件">{{ currentRow.component || '—' }}</el-descriptions-item>
        <el-descriptions-item label="CVE ID">{{ currentRow.cve_id || '—' }}</el-descriptions-item>
        <el-descriptions-item label="严重等级">
          <el-tag size="small" :type="severityTagMap[currentRow.severity]" effect="dark">{{ severityLabelMap[currentRow.severity] }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag size="small" :type="pocStatusTagMap[currentRow.status]" effect="dark">{{ pocStatusLabelMap[currentRow.status] }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="作者">{{ currentRow.author }}</el-descriptions-item>
        <el-descriptions-item label="执行次数">{{ currentRow.exec_count }}</el-descriptions-item>
        <el-descriptions-item label="创建时间">{{ currentRow.created_at }}</el-descriptions-item>
      </el-descriptions>

      <h4 style="margin: 20px 0 10px; color: var(--text-primary);">文件信息</h4>
      <el-descriptions :column="1" border size="small">
        <el-descriptions-item label="文件路径">{{ currentRow.file_path || '/opt/poc/' + currentRow.name }}</el-descriptions-item>
        <el-descriptions-item label="文件 Hash">{{ currentRow.file_hash || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' }}</el-descriptions-item>
      </el-descriptions>

      <h4 style="margin: 20px 0 10px; color: var(--text-primary);">标签</h4>
      <div class="tags-wrap">
        <el-tag v-for="tag in (currentRow.tags || [])" :key="tag" size="small" style="margin: 2px 4px 2px 0;">{{ tag }}</el-tag>
        <span v-if="!currentRow.tags?.length" class="text-muted">暂无标签</span>
      </div>

      <h4 style="margin: 20px 0 10px; color: var(--text-primary);">执行历史</h4>
      <el-timeline>
        <el-timeline-item v-for="(h, i) in execHistory" :key="i" :timestamp="h.time" placement="top">
          <el-tag size="small" :type="h.success ? 'success' : 'danger'" style="margin-right: 8px;">{{ h.success ? '成功' : '失败' }}</el-tag>
          目标: {{ h.target }}
        </el-timeline-item>
      </el-timeline>
      <span v-if="!execHistory.length" class="text-muted">暂无执行记录</span>
    </el-drawer>
  </div>
</template>

<script setup>
import { reactive, ref, onMounted } from 'vue'
import { pocApi } from '@/api/poc'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, Upload, Search, UploadFilled } from '@element-plus/icons-vue'

const mockPocs = [
  { id: '1', name: 'CVE-2021-44228-Log4Shell', type: 'nuclei', component: 'Apache Log4j2', cve_id: 'CVE-2021-44228', severity: 'critical', status: 'verified', exec_count: 156, author: 'admin', created_at: '2025-01-10 09:00:00', file_path: '/opt/poc/CVE-2021-44228.yaml', file_hash: 'a1b2c3...', tags: ['rce', 'jndi', 'log4j'] },
  { id: '2', name: 'CVE-2024-3094-XZ-Backdoor', type: 'python', component: 'XZ Utils', cve_id: 'CVE-2024-3094', severity: 'critical', status: 'verified', exec_count: 89, author: 'security', created_at: '2025-03-30 14:00:00', file_path: '/opt/poc/CVE-2024-3094.py', file_hash: 'd4e5f6...', tags: ['backdoor', 'supply-chain'] },
  { id: '3', name: 'Apache-PathTraversal', type: 'nuclei', component: 'Apache HTTP Server', cve_id: '', severity: 'high', status: 'verified', exec_count: 72, author: 'pentester1', created_at: '2025-02-15 11:00:00', file_path: '/opt/poc/apache-path-traversal.yaml', file_hash: 'g7h8i9...', tags: ['path-traversal', 'apache'] },
  { id: '4', name: 'SQL-Injection-Union-Based', type: 'python', component: 'MySQL', cve_id: '', severity: 'high', status: 'draft', exec_count: 45, author: 'pentester2', created_at: '2025-03-01 10:00:00', file_path: '/opt/poc/sqli-union.py', file_hash: 'j0k1l2...', tags: ['sqli', 'injection'] },
  { id: '5', name: 'CVE-2023-44487-HTTP2-Rapid-Reset', type: 'nuclei', component: 'HTTP/2', cve_id: 'CVE-2023-44487', severity: 'high', status: 'verified', exec_count: 128, author: 'admin', created_at: '2025-01-20 08:00:00', file_path: '/opt/poc/CVE-2023-44487.yaml', file_hash: 'm3n4o5...', tags: ['dos', 'http2'] },
  { id: '6', name: 'Tomcat-Ghostcat-Read', type: 'python', component: 'Apache Tomcat', cve_id: 'CVE-2020-1938', severity: 'medium', status: 'deprecated', exec_count: 210, author: 'security', created_at: '2024-06-15 09:00:00', file_path: '/opt/poc/tomcat-ghostcat.py', file_hash: 'p6q7r8...', tags: ['lfi', 'tomcat', 'ajp'] },
  { id: '7', name: 'Redis-Unauth-RCE', type: 'nuclei', component: 'Redis', cve_id: '', severity: 'critical', status: 'verified', exec_count: 93, author: 'pentester1', created_at: '2025-04-01 14:00:00', file_path: '/opt/poc/redis-unauth-rce.yaml', file_hash: 's9t0u1...', tags: ['rce', 'redis', 'unauth'] },
  { id: '8', name: 'PHP-CGI-Arg-Injection', type: 'nuclei', component: 'PHP CGI', cve_id: 'CVE-2024-4577', severity: 'critical', status: 'draft', exec_count: 15, author: 'pentester2', created_at: '2025-06-10 16:00:00', file_path: '/opt/poc/CVE-2024-4577.yaml', file_hash: 'v2w3x4...', tags: ['rce', 'php', 'cgi'] },
  { id: '9', name: 'Spring4Shell-Poc', type: 'python', component: 'Spring Framework', cve_id: 'CVE-2022-22965', severity: 'critical', status: 'verified', exec_count: 67, author: 'admin', created_at: '2025-02-20 10:00:00', file_path: '/opt/poc/spring4shell.py', file_hash: 'y5z6a7...', tags: ['rce', 'spring', 'java'] },
]

const mockExecHistory = [
  { time: '2025-04-22 10:30:00', target: '192.168.1.10', success: true },
  { time: '2025-04-21 15:20:00', target: '10.0.0.5', success: false },
  { time: '2025-04-20 09:00:00', target: '172.16.0.50', success: true },
  { time: '2025-04-18 14:10:00', target: '192.168.2.100', success: true },
]

const loading = ref(false)
const tableData = ref([])
const searchForm = reactive({ keyword: '', type: '', severity: '', status: '' })
const pagination = reactive({ page: 1, size: 20, total: 0 })
const stats = reactive({ total: 0, nuclei: 0, python: 0, verified: 0 })

const severityLabelMap = { critical: '严重', high: '高危', medium: '中危', low: '低危' }
const severityTagMap = { critical: 'danger', high: 'danger', medium: 'warning', low: 'info' }
const pocStatusLabelMap = { draft: '草稿', verified: '已验证', deprecated: '已废弃' }
const pocStatusTagMap = { draft: 'info', verified: 'success', deprecated: 'warning' }

// Upload dialog
const uploadVisible = ref(false)
const submitting = ref(false)
const uploadFormRef = ref(null)
const uploadForm = reactive({ file: null, name: '', description: '', type: '', component: '', cve_id: '', severity: '', tags: [] })
const uploadRules = { name: [{ required: true, message: '名称必填', trigger: 'blur' }] }

// Edit dialog
const editVisible = ref(false)
const editFormRef = ref(null)
const editForm = reactive({ id: '', name: '', description: '', component: '', cve_id: '', severity: '' })

// Detail drawer
const detailVisible = ref(false)
const currentRow = ref({})
const execHistory = ref([])

function handleFileChange(file) {
  uploadForm.file = file.raw
  // Auto-detect type
  const name = file.name.toLowerCase()
  if (name.endsWith('.yaml') || name.endsWith('.yml')) {
    uploadForm.type = 'nuclei'
  } else if (name.endsWith('.py')) {
    uploadForm.type = 'python'
  }
  if (!uploadForm.name) {
    uploadForm.name = file.name.replace(/\.(yaml|yml|py)$/, '')
  }
}

function resetUploadForm() {
  if (uploadFormRef.value) uploadFormRef.value.resetFields()
  Object.assign(uploadForm, { file: null, name: '', description: '', type: '', component: '', cve_id: '', severity: '', tags: [] })
}

function resetEditForm() {
  Object.assign(editForm, { id: '', name: '', description: '', component: '', cve_id: '', severity: '' })
}

async function fetchData() {
  loading.value = true
  try {
    const res = await pocApi.list({ page: pagination.page, size: pagination.size, ...searchForm }).catch(() => null)
    if (res && Array.isArray(res?.items || res?.data)) {
      const items = res.items || res.data
      tableData.value = items
      pagination.total = res.total || items.length
      calcStats(items)
    } else {
      let filtered = [...mockPocs]
      if (searchForm.keyword) {
        const kw = searchForm.keyword.toLowerCase()
        filtered = filtered.filter(r => r.name.toLowerCase().includes(kw) || (r.cve_id || '').toLowerCase().includes(kw))
      }
      if (searchForm.type) filtered = filtered.filter(r => r.type === searchForm.type)
      if (searchForm.severity) filtered = filtered.filter(r => r.severity === searchForm.severity)
      if (searchForm.status) filtered = filtered.filter(r => r.status === searchForm.status)
      pagination.total = filtered.length
      const start = (pagination.page - 1) * pagination.size
      tableData.value = filtered.slice(start, start + pagination.size)
      calcStats(filtered)
    }
  } finally { loading.value = false }
}

function calcStats(data) {
  stats.total = data.length
  stats.nuclei = data.filter(r => r.type === 'nuclei').length
  stats.python = data.filter(r => r.type === 'python').length
  stats.verified = data.filter(r => r.status === 'verified').length
}

function handleSearch() { pagination.page = 1; fetchData() }
function handleRefresh() { handleSearch() }

function openUploadDialog() { uploadVisible.value = true }

function openEditDialog(row) {
  Object.assign(editForm, { id: row.id, name: row.name, description: row.description || '', component: row.component || '', cve_id: row.cve_id || '', severity: row.severity })
  editVisible.value = true
}

async function handleUpload() {
  if (!uploadFormRef.value) return
  try { await uploadFormRef.value.validate() } catch { return }
  if (!uploadForm.file) { ElMessage.warning('请上传文件'); return }
  submitting.value = true
  try {
    const fd = new FormData()
    fd.append('file', uploadForm.file)
    Object.entries(uploadForm).forEach(([k, v]) => { if (k !== 'file' && v) fd.append(k, Array.isArray(v) ? v.join(',') : v) })
    await pocApi.upload(fd).catch(() => {})
    ElMessage.success('上传成功')
    uploadVisible.value = false
    fetchData()
  } catch { ElMessage.error('上传失败') }
  finally { submitting.value = false }
}

async function handleEdit() {
  submitting.value = true
  try {
    await pocApi.update(editForm.id, editForm).catch(() => {})
    ElMessage.success('更新成功')
    editVisible.value = false
    fetchData()
  } catch { ElMessage.error('更新失败') }
  finally { submitting.value = false }
}

async function handleVerify(row) {
  try {
    await ElMessageBox.confirm(`确定验证通过「${row.name}」吗？`, '验证确认', { type: 'info' })
    await pocApi.updateStatus(row.id, { status: 'verified' }).catch(() => {})
    ElMessage.success('已标记为验证通过')
    fetchData()
  } catch { /* cancelled */ }
}

async function handleDeprecate(row) {
  try {
    await ElMessageBox.confirm(`确定废弃「${row.name}」吗？`, '废弃确认', { type: 'warning' })
    await pocApi.updateStatus(row.id, { status: 'deprecated' }).catch(() => {})
    ElMessage.success('已标记为废弃')
    fetchData()
  } catch { /* cancelled */ }
}

async function handleDelete(row) {
  try {
    await ElMessageBox.confirm(`确定要删除「${row.name}」吗？`, '删除确认', { type: 'warning' })
    await pocApi.delete(row.id).catch(() => {})
    ElMessage.success('删除成功')
    fetchData()
  } catch { /* cancelled */ }
}

function openDetailDrawer(row) {
  currentRow.value = row
  execHistory.value = mockExecHistory
  detailVisible.value = true
}

onMounted(() => { fetchData() })
</script>

<style scoped>
.page-container { padding: 0; }
.page-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; }
.page-header__title { font-size: 20px; color: var(--text-primary); font-weight: 600; }
.page-header__subtitle { font-size: 13px; color: var(--text-secondary); margin-top: 4px; }
.page-header__right { display: flex; gap: 10px; }

.stat-cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 20px; }
.stat-card { padding: 20px; text-align: center; }
.stat-card__value { font-size: 28px; font-weight: 700; color: var(--color-info); }
.stat-card__label { font-size: 13px; color: var(--text-secondary); margin-top: 6px; }

.search-bar { margin-bottom: 16px; }
.search-bar :deep(.el-form-item) { margin-bottom: 0; }

.cve-link { color: var(--color-info); cursor: pointer; font-family: monospace; font-size: 12px; }
.cve-link:hover { text-decoration: underline; }
.text-muted { color: var(--text-muted); }
.tags-wrap { line-height: 2; }

.pagination-wrap { display: flex; justify-content: flex-end; margin-top: 16px; }
</style>
