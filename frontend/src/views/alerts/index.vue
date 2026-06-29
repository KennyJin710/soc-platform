<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-title">
        <h2>🚨 告警管理</h2>
        <span class="page-subtitle">管理和配置安全告警规则</span>
      </div>
      <el-button type="primary" @click="showRuleDialog()">
        <el-icon><Plus /></el-icon> 创建规则
      </el-button>
    </div>

    <!-- Stats -->
    <el-row :gutter="16" class="stats-row">
      <el-col :span="6">
        <div class="stat-card">
          <div class="stat-value critical">{{ stats.total }}</div>
          <div class="stat-label">告警总数</div>
        </div>
      </el-col>
      <el-col :span="6">
        <div class="stat-card">
          <div class="stat-value warn">{{ stats.unacknowledged }}</div>
          <div class="stat-label">未确认</div>
        </div>
      </el-col>
      <el-col :span="6">
        <div class="stat-card">
          <div class="stat-value success">{{ stats.resolved }}</div>
          <div class="stat-label">已解决</div>
        </div>
      </el-col>
      <el-col :span="6">
        <div class="stat-card">
          <div class="stat-value info">{{ stats.ruleCount }}</div>
          <div class="stat-label">活跃规则</div>
        </div>
      </el-col>
    </el-row>

    <!-- Tabs -->
    <el-tabs v-model="activeTab" class="dark-tabs">
      <!-- Alert List Tab -->
      <el-tab-pane label="告警列表" name="alerts">
        <div class="filter-bar">
          <el-input v-model="alertSearch" placeholder="搜索告警..." prefix-icon="Search" clearable style="width: 250px" />
          <el-select v-model="alertSeverity" placeholder="严重等级" clearable style="width: 150px">
            <el-option label="严重" value="critical" />
            <el-option label="高" value="high" />
            <el-option label="中" value="medium" />
            <el-option label="低" value="low" />
          </el-select>
          <el-select v-model="alertStatus" placeholder="状态" clearable style="width: 150px">
            <el-option label="未确认" value="acknowledged" />
            <el-option label="已确认" value="confirmed" />
            <el-option label="已解决" value="resolved" />
          </el-select>
        </div>

        <el-table :data="filteredAlerts" class="dark-table" stripe>
          <el-table-column prop="title" label="标题" min-width="200" />
          <el-table-column prop="severity" label="严重等级" width="100">
            <template #default="{ row }">
              <el-tag :type="severityType(row.severity)" size="small">{{ severityLabel(row.severity) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="100">
            <template #default="{ row }">
              <el-tag :type="alertStatusType(row.status)" size="small">{{ alertStatusLabel(row.status) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="source" label="来源" width="120" />
          <el-table-column prop="createdAt" label="时间" width="170" />
          <el-table-column label="操作" width="150" fixed="right">
            <template #default="{ row }">
              <el-button v-if="row.status === 'unacknowledged'" link size="small" type="warning" @click="acknowledgeAlert(row)">确认</el-button>
              <el-button v-if="row.status !== 'resolved'" link size="small" type="success" @click="resolveAlert(row)">解决</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <!-- Alert Rules Tab -->
      <el-tab-pane label="告警规则" name="rules">
        <el-table :data="filteredRules" class="dark-table" stripe>
          <el-table-column prop="name" label="规则名称" min-width="180" />
          <el-table-column prop="ruleType" label="类型" width="120">
            <template #default="{ row }">
              <el-tag size="small" effect="plain">{{ ruleTypeLabel(row.ruleType) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="conditions" label="触发条件" min-width="200" />
          <el-table-column prop="isActive" label="状态" width="80">
            <template #default="{ row }">
              <el-switch v-model="row.isActive" size="small" @change="toggleRule(row)" />
            </template>
          </el-table-column>
          <el-table-column prop="createdAt" label="创建时间" width="170" />
          <el-table-column label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <el-button link size="small" @click="showRuleDialog(row)">编辑</el-button>
              <el-button link size="small" type="danger" @click="deleteRule(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>

    <!-- Rule Dialog -->
    <el-dialog v-model="ruleDialogVisible" :title="editingRule ? '编辑规则' : '创建规则'" width="550px" class="dark-dialog">
      <el-form :model="ruleForm" label-width="90px">
        <el-form-item label="规则名称">
          <el-input v-model="ruleForm.name" placeholder="输入规则名称" />
        </el-form-item>
        <el-form-item label="规则类型">
          <el-select v-model="ruleForm.ruleType" placeholder="选择类型" style="width: 100%">
            <el-option label="漏洞严重等级" value="vuln_severity" />
            <el-option label="SLA 超期" value="sla_breach" />
            <el-option label="扫描失败" value="scan_failure" />
            <el-option label="资产变更" value="asset_change" />
            <el-option label="自定义" value="custom" />
          </el-select>
        </el-form-item>
        <el-form-item label="严重等级" v-if="ruleForm.ruleType === 'vuln_severity'">
          <el-select v-model="ruleForm.conditions" placeholder="触发等级" style="width: 100%">
            <el-option label="严重 (Critical)" value="critical" />
            <el-option label="高 (High)" value="high" />
            <el-option label="中 (Medium)" value="medium" />
          </el-select>
        </el-form-item>
        <el-form-item label="触发条件" v-else>
          <el-input v-model="ruleForm.conditions" placeholder="触发条件描述" />
        </el-form-item>
        <el-form-item label="执行动作">
          <el-checkbox-group v-model="ruleForm.actions">
            <el-checkbox label="站内通知" value="notification" />
            <el-checkbox label="Webhook" value="webhook" />
            <el-checkbox label="邮件" value="email" />
          </el-checkbox-group>
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="ruleForm.isActive" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="ruleDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="saveRule">保存</el-button>
      </template>
    </el-dialog>

    <!-- Resolve Dialog -->
    <el-dialog v-model="resolveDialogVisible" title="解决告警" width="450px" class="dark-dialog">
      <p>解决告警：<strong>{{ resolvingAlert?.title }}</strong></p>
      <el-input v-model="resolveSolution" type="textarea" :rows="3" placeholder="填写解决方案..." />
      <template #footer>
        <el-button @click="resolveDialogVisible = false">取消</el-button>
        <el-button type="success" @click="confirmResolve">确认解决</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'

const activeTab = ref('alerts')
const alertSearch = ref('')
const alertSeverity = ref('')
const alertStatus = ref('')

const stats = ref({ total: 28, unacknowledged: 12, resolved: 14, ruleCount: 5 })

const mockAlerts = ref([
  { id: 1, title: '发现 CVE-2024-1234 OpenSSH RCE 漏洞', severity: 'critical', status: 'unacknowledged', source: '扫描任务#156', createdAt: '2026-05-25 14:30' },
  { id: 2, title: '资产 10.0.1.5 新发现高危漏洞', severity: 'high', status: 'unacknowledged', source: '扫描任务#155', createdAt: '2026-05-25 13:20' },
  { id: 3, title: 'SLA 超期：CVE-2024-5678 已超 48h 未确认', severity: 'high', status: 'confirmed', source: 'SLA Checker', createdAt: '2026-05-25 10:00' },
  { id: 4, title: '扫描任务 #152 执行失败', severity: 'medium', status: 'unacknowledged', source: '扫描引擎', createdAt: '2026-05-25 09:15' },
  { id: 5, title: '资产 10.0.2.20 上线检测', severity: 'low', status: 'resolved', source: '资产发现', createdAt: '2026-05-24 16:00' },
  { id: 6, title: 'CVE-2023-4444 已修复验证通过', severity: 'high', status: 'resolved', source: '漏洞验证', createdAt: '2026-05-24 14:30' },
  { id: 7, title: '发现 Redis 未授权访问', severity: 'critical', status: 'confirmed', source: '扫描任务#150', createdAt: '2026-05-24 11:20' },
  { id: 8, title: '新资产 10.0.3.100 自动入库', severity: 'info', status: 'resolved', source: '资产发现', createdAt: '2026-05-24 08:00' },
  { id: 9, title: 'SSL 证书即将过期（7天内）', severity: 'medium', status: 'unacknowledged', source: '证书监控', createdAt: '2026-05-23 20:00' },
  { id: 10, title: '异常登录尝试：5次失败', severity: 'medium', status: 'unacknowledged', source: '认证系统', createdAt: '2026-05-23 15:45' },
])

const mockRules = ref([
  { id: 1, name: '严重漏洞告警', ruleType: 'vuln_severity', conditions: 'critical', actions: ['notification', 'webhook'], isActive: true, createdAt: '2026-05-20' },
  { id: 2, name: '高危漏洞告警', ruleType: 'vuln_severity', conditions: 'high', actions: ['notification'], isActive: true, createdAt: '2026-05-20' },
  { id: 3, name: 'SLA 超期告警', ruleType: 'sla_breach', conditions: '超期24h未确认', actions: ['notification', 'email'], isActive: true, createdAt: '2026-05-18' },
  { id: 4, name: '扫描失败告警', ruleType: 'scan_failure', conditions: '执行超时或异常退出', actions: ['notification'], isActive: true, createdAt: '2026-05-15' },
  { id: 5, name: '新资产发现通知', ruleType: 'asset_change', conditions: '自动发现新资产', actions: ['notification'], isActive: false, createdAt: '2026-05-10' },
])

const filteredAlerts = computed(() => {
  return mockAlerts.value.filter(a => {
    if (alertSeverity.value && a.severity !== alertSeverity.value) return false
    if (alertStatus.value && a.status !== alertStatus.value) return false
    if (alertSearch.value && !a.title.toLowerCase().includes(alertSearch.value.toLowerCase())) return false
    return true
  })
})

const filteredRules = computed(() => mockRules.value)

function severityType(s) { return { critical: 'danger', high: '', medium: 'warning', low: 'success', info: 'info' }[s] || 'info' }
function severityLabel(s) { return { critical: '严重', high: '高', medium: '中', low: '低', info: '信息' }[s] || s }
function alertStatusType(s) { return { unacknowledged: 'danger', acknowledged: 'warning', resolved: 'success' }[s] || 'info' }
function alertStatusLabel(s) { return { unacknowledged: '未确认', acknowledged: '已确认', resolved: '已解决' }[s] || s }
function ruleTypeLabel(t) { return { vuln_severity: '漏洞等级', sla_breach: 'SLA超期', scan_failure: '扫描失败', asset_change: '资产变更', custom: '自定义' }[t] || t }

function acknowledgeAlert(alert) {
  alert.status = 'acknowledged'
  stats.value.unacknowledged--
  ElMessage.success('告警已确认')
}

const resolveDialogVisible = ref(false)
const resolvingAlert = ref(null)
const resolveSolution = ref('')

function resolveAlert(alert) {
  resolvingAlert.value = alert
  resolveSolution.value = ''
  resolveDialogVisible.value = true
}

function confirmResolve() {
  if (!resolveSolution.value.trim()) { ElMessage.warning('请填写解决方案'); return }
  resolvingAlert.value.status = 'resolved'
  stats.value.resolved++
  resolveDialogVisible.value = false
  ElMessage.success('告警已解决')
}

// Rule management
const ruleDialogVisible = ref(false)
const editingRule = ref(null)
const ruleForm = ref({ name: '', ruleType: 'vuln_severity', conditions: '', actions: ['notification'], isActive: true })

function showRuleDialog(rule = null) {
  editingRule.value = rule
  if (rule) {
    ruleForm.value = { name: rule.name, ruleType: rule.ruleType, conditions: rule.conditions, actions: [...rule.actions], isActive: rule.isActive }
  } else {
    ruleForm.value = { name: '', ruleType: 'vuln_severity', conditions: '', actions: ['notification'], isActive: true }
  }
  ruleDialogVisible.value = true
}

function saveRule() {
  if (!ruleForm.value.name.trim()) { ElMessage.warning('请输入规则名称'); return }
  if (editingRule.value) {
    Object.assign(editingRule.value, ruleForm.value)
    ElMessage.success('规则已更新')
  } else {
    mockRules.value.push({ id: Date.now(), ...ruleForm.value, createdAt: new Date().toISOString().slice(0, 16).replace('T', ' ') })
    stats.value.ruleCount++
    ElMessage.success('规则已创建')
  }
  ruleDialogVisible.value = false
}

function deleteRule(rule) {
  ElMessageBox.confirm(`确定删除规则 "${rule.name}"？`, '确认删除', { type: 'warning' }).then(() => {
    const idx = mockRules.value.findIndex(r => r.id === rule.id)
    if (idx > -1) { mockRules.value.splice(idx, 1); stats.value.ruleCount-- }
    ElMessage.success('规则已删除')
  }).catch(() => {})
}

function toggleRule(rule) {
  ElMessage.success(rule.isActive ? '规则已启用' : '规则已暂停')
}
</script>

<style scoped>
.page-container { padding: 0; }
.page-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
.page-title h2 { margin: 0; font-size: 20px; color: var(--text-primary); font-weight: 600; }
.page-subtitle { color: var(--text-secondary); font-size: 13px; margin-left: 12px; }
.stats-row { margin-bottom: 20px; }
.stat-card {
  background: #fff;
  border-radius: var(--radius-lg);
  padding: 16px 20px;
  border: 1px solid var(--border-color);
  box-shadow: var(--shadow-sm);
  transition: box-shadow 0.2s;
}
.stat-card:hover { box-shadow: var(--shadow-hover); }
.stat-value { font-size: 28px; font-weight: 700; letter-spacing: -0.5px; }
.stat-value.critical { color: var(--color-critical); }
.stat-value.warn { color: var(--color-medium); }
.stat-value.success { color: var(--color-success); }
.stat-value.info { color: #2563eb; }
.stat-label { color: var(--text-secondary); font-size: 13px; margin-top: 4px; }
.filter-bar { display: flex; gap: 12px; margin-bottom: 16px; }
</style>
