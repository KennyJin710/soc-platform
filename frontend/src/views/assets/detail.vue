<template>
  <div class="page-container" v-loading="loading">
    <!-- Breadcrumb -->
    <div class="breadcrumb-bar">
      <el-breadcrumb separator="/">
        <el-breadcrumb-item :to="{ path: '/assets' }">资产管理</el-breadcrumb-item>
        <el-breadcrumb-item>资产详情</el-breadcrumb-item>
      </el-breadcrumb>
    </div>

    <template v-if="asset">
      <!-- Header -->
      <div class="detail-header">
        <div class="detail-header__left">
          <h2>{{ asset.hostname }}</h2>
          <el-tag :color="statusColorMap[asset.status]" effect="dark" style="border:none">
            {{ statusLabelMap[asset.status] || asset.status }}
          </el-tag>
        </div>
        <div class="detail-header__right">
          <el-button @click="isOnline = !isOnline" :type="isOnline ? 'success' : 'info'" size="small">
            {{ isOnline ? '● 在线' : '○ 离线' }}
          </el-button>
          <el-button type="primary" size="small" @click="handleEdit">编辑</el-button>
          <el-button type="danger" size="small" @click="handleDelete">删除</el-button>
        </div>
      </div>

      <!-- Basic Info -->
      <div class="card info-card">
        <h3 class="card-title">基本信息</h3>
        <el-descriptions :column="3" border>
          <el-descriptions-item label="IP 地址">{{ asset.ip }}</el-descriptions-item>
          <el-descriptions-item label="主机名">{{ asset.hostname }}</el-descriptions-item>
          <el-descriptions-item label="MAC 地址">{{ asset.mac || '-' }}</el-descriptions-item>
          <el-descriptions-item label="操作系统">{{ asset.os || '-' }}</el-descriptions-item>
          <el-descriptions-item label="资产类型">
            <el-tag size="small" :type="typeTagMap[asset.type]?.type || 'info'" effect="dark">
              {{ typeTagMap[asset.type]?.label || asset.type }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag size="small" :color="statusColorMap[asset.status]" effect="dark" style="border:none">
              {{ statusLabelMap[asset.status] || asset.status }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="业务线">{{ asset.business_line || '-' }}</el-descriptions-item>
          <el-descriptions-item label="环境">{{ envLabelMap[asset.environment] || asset.environment || '-' }}</el-descriptions-item>
          <el-descriptions-item label="负责人">{{ asset.owner || '-' }}</el-descriptions-item>
          <el-descriptions-item label="位置">{{ asset.location || '-' }}</el-descriptions-item>
          <el-descriptions-item label="创建时间">{{ asset.created_at || '-' }}</el-descriptions-item>
          <el-descriptions-item label="更新时间">{{ asset.updated_at || '-' }}</el-descriptions-item>
        </el-descriptions>
      </div>

      <!-- Tags -->
      <div class="card info-card">
        <div class="card-title-row">
          <h3 class="card-title">标签</h3>
          <el-input
            v-model="newTag"
            size="small"
            placeholder="添加标签"
            style="width: 160px"
            @keyup.enter="handleAddTag"
          >
            <template #append>
              <el-button @click="handleAddTag" :icon="Plus" />
            </template>
          </el-input>
        </div>
        <div class="tags-list">
          <el-tag
            v-for="tag in tags"
            :key="tag"
            closable
            type="info"
            effect="dark"
            @close="handleRemoveTag(tag)"
            style="margin-right: 8px; margin-bottom: 8px"
          >
            {{ tag }}
          </el-tag>
          <span v-if="!tags.length" class="text-muted">暂无标签</span>
        </div>
      </div>

      <!-- Tabs -->
      <div class="card">
        <el-tabs v-model="activeTab">
          <!-- Vulnerabilities Tab -->
          <el-tab-pane label="关联漏洞" name="vulns">
            <el-table :data="vulnList" stripe size="small">
              <el-table-column prop="cve" label="CVE" width="160" />
              <el-table-column prop="name" label="漏洞名称" min-width="240" show-overflow-tooltip />
              <el-table-column prop="severity" label="严重等级" width="100">
                <template #default="{ row }">
                  <el-tag size="small" :color="severityColorMap[row.severity]" effect="dark" style="border:none">
                    {{ severityLabelMap[row.severity] || row.severity }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="status" label="状态" width="90">
                <template #default="{ row }">
                  <el-tag size="small" :type="vulnStatusMap[row.status]?.type || 'info'" effect="plain">
                    {{ vulnStatusMap[row.status]?.label || row.status }}
                  </el-tag>
                </template>
              </el-table-column>
            </el-table>
          </el-tab-pane>

          <!-- Scan History Tab -->
          <el-tab-pane label="扫描历史" name="scans">
            <el-table :data="scanHistory" stripe size="small">
              <el-table-column prop="task_name" label="任务名" min-width="200" />
              <el-table-column prop="scan_time" label="扫描时间" width="170" />
              <el-table-column prop="status" label="状态" width="90">
                <template #default="{ row }">
                  <el-tag size="small" :type="scanStatusMap[row.status]?.type || 'info'" effect="plain">
                    {{ scanStatusMap[row.status]?.label || row.status }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="vuln_count" label="发现漏洞" width="100" />
            </el-table>
          </el-tab-pane>

          <!-- Change Log Tab -->
          <el-tab-pane label="变更记录" name="changelog">
            <el-timeline>
              <el-timeline-item
                v-for="(item, idx) in changeLog"
                :key="idx"
                :timestamp="item.time"
                placement="top"
              >
                <div class="change-item">
                  <span class="change-action" :style="{ color: changeColorMap[item.action] }">
                    {{ item.action }}
                  </span>
                  <span class="change-detail">{{ item.detail }}</span>
                  <span class="change-user">— {{ item.user }}</span>
                </div>
              </el-timeline-item>
            </el-timeline>
          </el-tab-pane>
        </el-tabs>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { assetsApi } from '@/api/assets'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'

const route = useRoute()
const router = useRouter()
const loading = ref(false)
const asset = ref(null)
const tags = ref(['web', '生产环境'])
const newTag = ref('')
const activeTab = ref('vulns')
const isOnline = ref(true)

const statusLabelMap = { pending: '待确认', active: '活跃', offline: '离线', archived: '归档' }
const statusColorMap = { pending: 'var(--color-medium)', active: 'var(--color-success)', offline: 'var(--text-muted)', archived: 'var(--text-muted)' }
const typeTagMap = {
  server: { label: '服务器', type: '' },
  network: { label: '网络设备', type: 'success' },
  security: { label: '安全设备', type: 'warning' },
  database: { label: '数据库', type: 'danger' },
  application: { label: '应用', type: 'info' },
  other: { label: '其他', type: 'info' },
}
const envLabelMap = { production: '生产', staging: '预发布', test: '测试', development: '开发' }
const severityLabelMap = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' }
const severityColorMap = { critical: 'var(--color-critical)', high: 'var(--color-critical)', medium: 'var(--color-medium)', low: 'var(--color-success)', info: 'var(--color-info)' }
const vulnStatusMap = {
  open: { label: '未修复', type: 'danger' },
  fixing: { label: '修复中', type: 'warning' },
  fixed: { label: '已修复', type: 'success' },
  ignored: { label: '已忽略', type: 'info' },
}
const scanStatusMap = {
  completed: { label: '已完成', type: 'success' },
  running: { label: '进行中', type: 'primary' },
  failed: { label: '失败', type: 'danger' },
}
const changeColorMap = { 创建: 'var(--color-success)', 修改: 'var(--color-info)', 删除: 'var(--color-critical)', 扫描: 'var(--color-medium)' }

// Mock sub-data
const vulnList = ref([
  { cve: 'CVE-2024-3094', name: 'XZ Utils Backdoor', severity: 'critical', status: 'open' },
  { cve: 'CVE-2024-1086', name: 'Linux Kernel netfilter Use-After-Free', severity: 'critical', status: 'fixing' },
  { cve: 'CVE-2023-44487', name: 'HTTP/2 Rapid Reset Attack', severity: 'high', status: 'open' },
  { cve: 'CVE-2023-38408', name: 'OpenSSH Remote Code Execution', severity: 'high', status: 'fixed' },
  { cve: 'CVE-2023-5363', name: 'OpenSSL BIO NULL Pointer Dereference', severity: 'medium', status: 'open' },
])

const scanHistory = ref([
  { task_name: '全量漏洞扫描 - 周度', scan_time: '2025-05-19 02:00:00', status: 'completed', vuln_count: 5 },
  { task_name: '快速端口扫描', scan_time: '2025-05-20 10:30:00', status: 'completed', vuln_count: 2 },
  { task_name: '基线检查', scan_time: '2025-05-22 08:00:00', status: 'running', vuln_count: '-' },
])

const changeLog = ref([
  { time: '2025-05-22 08:00', action: '扫描', detail: '执行基线检查任务', user: 'system' },
  { time: '2025-05-20 15:30', action: '修改', detail: '更新操作系统版本 CentOS 7.8 → 7.9', user: 'admin' },
  { time: '2025-05-19 02:00', action: '扫描', detail: '全量漏洞扫描发现 5 个漏洞', user: 'system' },
  { time: '2025-03-15 10:30', action: '创建', detail: '资产录入系统', user: 'admin' },
])

async function fetchAsset() {
  loading.value = true
  try {
    const res = await assetsApi.get(route.params.id).catch(() => null)
    if (res) {
      asset.value = res
      isOnline.value = res.is_online ?? true
    } else {
      // Mock fallback
      asset.value = {
        id: route.params.id,
        ip: '192.168.1.10',
        hostname: 'web-prod-01',
        mac: '00:1A:2B:3C:4D:5E',
        type: 'server',
        status: 'active',
        business_line: '核心业务',
        environment: 'production',
        os: 'CentOS 7.9',
        owner: '张三',
        location: '机房A-3F-机柜12',
        is_online: true,
        created_at: '2025-03-15 10:30:00',
        updated_at: '2025-05-20 15:30:00',
      }
    }
  } finally {
    loading.value = false
  }
}

function handleEdit() {
  router.push(`/assets/${asset.value.id}?edit=true`)
}

async function handleDelete() {
  try {
    await ElMessageBox.confirm('确定要删除该资产吗？', '删除确认', { type: 'warning' })
    await assetsApi.delete(asset.value.id).catch(() => {})
    ElMessage.success('删除成功')
    router.push('/assets')
  } catch {}
}

function handleAddTag() {
  const tag = newTag.value.trim()
  if (!tag) return
  if (tags.value.includes(tag)) {
    ElMessage.warning('标签已存在')
    return
  }
  tags.value.push(tag)
  newTag.value = ''
  assetsApi.addTag(asset.value.id, tag).catch(() => {})
}

function handleRemoveTag(tag) {
  tags.value = tags.value.filter(t => t !== tag)
  assetsApi.removeTag(asset.value.id, tag).catch(() => {})
}

onMounted(() => {
  fetchAsset()
})
</script>

<style scoped>
.page-container {
  padding: 0;
}

.breadcrumb-bar {
  margin-bottom: 16px;
}

.detail-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
}

.detail-header__left {
  display: flex;
  align-items: center;
  gap: 12px;
}

.detail-header__left h2 {
  font-size: 20px;
  color: var(--text-primary);
  margin: 0;
}

.detail-header__right {
  display: flex;
  gap: 10px;
}

.info-card {
  margin-bottom: 16px;
}

.card-title {
  font-size: 15px;
  color: var(--text-primary);
  margin-bottom: 16px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--border-color);
}

.card-title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}

.card-title-row .card-title {
  margin-bottom: 0;
  padding-bottom: 0;
  border-bottom: none;
}

.tags-list {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
}

.text-muted {
  color: var(--text-muted);
  font-size: 13px;
}

.change-item {
  line-height: 1.6;
}

.change-action {
  font-weight: 600;
}

.change-detail {
  color: var(--text-secondary);
  margin: 0 8px;
}

.change-user {
  color: var(--text-muted);
  font-size: 12px;
}
</style>
