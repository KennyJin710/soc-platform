<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-title">
        <h2>🔗 关联分析</h2>
        <span class="page-subtitle">关联规则管理与事件分析</span>
      </div>
      <div class="page-header__actions">
        <el-button type="primary" @click="showRuleDialog()">
          <el-icon><Plus /></el-icon> 新建规则
        </el-button>
        <el-button type="success" @click="showAnalysisDialog()">
          <el-icon><VideoPlay /></el-icon> 执行分析
        </el-button>
      </div>
    </div>

    <!-- Main layout: left rules + right results -->
    <div class="correlation-layout">
      <!-- Left: Rule list (40%) -->
      <div class="correlation-left">
        <div class="section-title">关联规则</div>
        <el-table :data="rules" class="dark-table" stripe size="small">
          <el-table-column prop="name" label="名称" min-width="140" show-overflow-tooltip />
          <el-table-column prop="type" label="类型" width="100">
            <template #default="{ row }">
              <el-tag :type="ruleTypeTag(row.type)" size="small">{{ ruleTypeLabel(row.type) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="description" label="描述" min-width="160" show-overflow-tooltip />
          <el-table-column prop="active" label="状态" width="70" align="center">
            <template #default="{ row }">
              <el-switch v-model="row.active" size="small" @change="toggleRule(row)" />
            </template>
          </el-table-column>
          <el-table-column label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <el-button link size="small" type="primary" @click="showRuleDialog(row)">编辑</el-button>
              <el-button link size="small" type="danger" @click="deleteRule(row)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <!-- Right: Stats + Results (60%) -->
      <div class="correlation-right">
        <!-- Stats cards -->
        <el-row :gutter="12" class="stats-row">
          <el-col :span="8">
            <div class="stat-card">
              <div class="stat-value info">{{ stats.totalRules }}</div>
              <div class="stat-label">总规则数</div>
            </div>
          </el-col>
          <el-col :span="8">
            <div class="stat-card">
              <div class="stat-value success">{{ stats.activeRules }}</div>
              <div class="stat-label">活跃规则</div>
            </div>
          </el-col>
          <el-col :span="8">
            <div class="stat-card">
              <div class="stat-value warn">{{ stats.todayAnalyses }}</div>
              <div class="stat-label">今日分析</div>
            </div>
          </el-col>
        </el-row>

        <!-- Recent analysis results -->
        <div class="section-title">最近分析结果</div>
        <el-table :data="analysisResults" class="dark-table" stripe size="small">
          <el-table-column prop="time" label="时间" width="160" />
          <el-table-column prop="ruleName" label="规则" min-width="150" show-overflow-tooltip />
          <el-table-column prop="correlations" label="发现关联" width="100" align="center">
            <template #default="{ row }">
              <span :class="{ 'highlight-num': row.correlations > 0 }">{{ row.correlations }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="targetAsset" label="目标资产" width="140" show-overflow-tooltip />
          <el-table-column prop="status" label="状态" width="90">
            <template #default="{ row }">
              <el-tag :type="resultStatusType(row.status)" size="small">{{ resultStatusLabel(row.status) }}</el-tag>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </div>

    <!-- ===================== 新建规则 Dialog ===================== -->
    <el-dialog v-model="ruleDialogVisible" :title="editingRule ? '编辑规则' : '新建规则'" width="520px" class="dark-dialog">
      <el-form :model="ruleForm" label-width="80px">
        <el-form-item label="规则名称">
          <el-input v-model="ruleForm.name" placeholder="输入规则名称" />
        </el-form-item>
        <el-form-item label="规则类型">
          <el-select v-model="ruleForm.type" placeholder="选择类型" style="width: 100%">
            <el-option label="时间关联" value="temporal" />
            <el-option label="资产关联" value="asset" />
            <el-option label="攻击链" value="kill_chain" />
            <el-option label="行为模式" value="behavioral" />
          </el-select>
        </el-form-item>
        <el-form-item label="关联条件">
          <el-input v-model="ruleForm.description" type="textarea" :rows="4" placeholder="描述关联条件，例如：同一IP在30分钟内触发3次以上告警" />
        </el-form-item>
        <el-form-item label="阈值">
          <el-input-number v-model="ruleForm.threshold" :min="1" :max="1000" :step="1" controls-position="right" />
          <span class="form-hint">关联事件触发阈值</span>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="ruleDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="saveRule">保存</el-button>
      </template>
    </el-dialog>

    <!-- ===================== 执行分析 Dialog ===================== -->
    <el-dialog v-model="analysisDialogVisible" title="执行分析" width="520px" class="dark-dialog">
      <el-form :model="analysisForm" label-width="80px">
        <el-form-item label="选择规则">
          <el-select v-model="analysisForm.ruleId" placeholder="选择关联规则" style="width: 100%">
            <el-option v-for="r in activeRules" :key="r.id" :label="r.name" :value="r.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="时间范围">
          <el-date-picker v-model="analysisForm.dateRange" type="datetimerange" range-separator="至"
            start-placeholder="开始时间" end-placeholder="结束时间" style="width: 100%"
            value-format="YYYY-MM-DD HH:mm:ss" />
        </el-form-item>
        <el-form-item label="目标资产">
          <el-input v-model="analysisForm.targetAsset" placeholder="输入目标资产 IP 或主机名" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="analysisDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="executeAnalysis">开始分析</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, VideoPlay } from '@element-plus/icons-vue'

// ── Helpers ──
function ruleTypeTag(type) { return { temporal: 'warning', asset: '', kill_chain: 'danger', behavioral: 'info' }[type] || 'info' }
function ruleTypeLabel(type) { return { temporal: '时间关联', asset: '资产关联', kill_chain: '攻击链', behavioral: '行为模式' }[type] || type }
function resultStatusType(s) { return { completed: 'success', running: '', failed: 'danger' }[s] || 'info' }
function resultStatusLabel(s) { return { completed: '已完成', running: '分析中', failed: '失败' }[s] || s }

// ===================== Rules =====================
const rules = ref([
  { id: 1, name: '暴力登录检测', type: 'temporal', description: '同一IP在30分钟内触发5次以上登录失败告警', threshold: 5, active: true },
  { id: 2, name: '横向移动分析', type: 'kill_chain', description: '同一资产在1小时内同时触发端口扫描和漏洞利用告警', threshold: 2, active: true },
  { id: 3, name: '异常流量关联', type: 'asset', description: '同一资产与多个恶意C2通信', threshold: 3, active: true },
  { id: 4, name: '凭证泄露检测', type: 'behavioral', description: '异常登录地点与历史行为模式不符', threshold: 1, active: true },
  { id: 5, name: '提权行为分析', type: 'kill_chain', description: '低权限账户触发高危漏洞利用', threshold: 1, active: false },
  { id: 6, name: '数据外泄检测', type: 'behavioral', description: '短时间内大量数据传输至外部IP', threshold: 100, active: true },
])

const stats = computed(() => ({
  totalRules: rules.value.length,
  activeRules: rules.value.filter(r => r.active).length,
  todayAnalyses: 12,
}))

function toggleRule(row) {
  ElMessage.success(row.active ? `规则 "${row.name}" 已启用` : `规则 "${row.name}" 已停用`)
}

function deleteRule(row) {
  ElMessageBox.confirm(`确定删除规则 "${row.name}"？`, '确认删除', { type: 'warning' }).then(() => {
    const idx = rules.value.findIndex(r => r.id === row.id)
    if (idx > -1) rules.value.splice(idx, 1)
    ElMessage.success('规则已删除')
  }).catch(() => {})
}

// ── Rule dialog ──
const ruleDialogVisible = ref(false)
const editingRule = ref(null)
const ruleForm = ref({ name: '', type: 'temporal', description: '', threshold: 1 })

function showRuleDialog(rule = null) {
  editingRule.value = rule
  if (rule) {
    ruleForm.value = { name: rule.name, type: rule.type, description: rule.description, threshold: rule.threshold }
  } else {
    ruleForm.value = { name: '', type: 'temporal', description: '', threshold: 1 }
  }
  ruleDialogVisible.value = true
}

function saveRule() {
  if (!ruleForm.value.name.trim()) { ElMessage.warning('请输入规则名称'); return }
  if (!ruleForm.value.description.trim()) { ElMessage.warning('请描述关联条件'); return }
  if (editingRule.value) {
    Object.assign(editingRule.value, { name: ruleForm.value.name, type: ruleForm.value.type, description: ruleForm.value.description, threshold: ruleForm.value.threshold })
    ElMessage.success('规则已更新')
  } else {
    rules.value.push({ id: Date.now(), ...ruleForm.value, active: true })
    ElMessage.success('规则已创建')
  }
  ruleDialogVisible.value = false
}

// ===================== Analysis Results =====================
const analysisResults = ref([
  { time: '2026-05-25 17:00', ruleName: '暴力登录检测', correlations: 23, targetAsset: '10.0.1.50', status: 'completed' },
  { time: '2026-05-25 16:30', ruleName: '横向移动分析', correlations: 7, targetAsset: '10.0.2.100', status: 'completed' },
  { time: '2026-05-25 16:00', ruleName: '异常流量关联', correlations: 15, targetAsset: '10.0.3.200', status: 'completed' },
  { time: '2026-05-25 15:30', ruleName: '凭证泄露检测', correlations: 3, targetAsset: '10.0.1.80', status: 'completed' },
  { time: '2026-05-25 15:00', ruleName: '数据外泄检测', correlations: 0, targetAsset: '10.0.4.10', status: 'completed' },
  { time: '2026-05-25 14:30', ruleName: '暴力登录检测', correlations: 0, targetAsset: '10.0.2.30', status: 'completed' },
  { time: '2026-05-25 14:00', ruleName: '横向移动分析', correlations: 42, targetAsset: '10.0.1.100', status: 'completed' },
  { time: '2026-05-25 13:30', ruleName: '数据外泄检测', correlations: 0, targetAsset: '10.0.5.20', status: 'failed' },
])

// ===================== Execute Analysis =====================
const analysisDialogVisible = ref(false)
const analysisForm = ref({ ruleId: null, dateRange: null, targetAsset: '' })

const activeRules = computed(() => rules.value.filter(r => r.active))

function showAnalysisDialog() {
  analysisForm.value = { ruleId: null, dateRange: null, targetAsset: '' }
  analysisDialogVisible.value = true
}

function executeAnalysis() {
  if (!analysisForm.value.ruleId) { ElMessage.warning('请选择规则'); return }
  const rule = rules.value.find(r => r.id === analysisForm.value.ruleId)
  analysisResults.value.unshift({
    time: new Date().toLocaleString('zh-CN', { hour12: false }),
    ruleName: rule?.name || '未知规则',
    correlations: Math.floor(Math.random() * 50),
    targetAsset: analysisForm.value.targetAsset || '全部资产',
    status: 'completed',
  })
  analysisDialogVisible.value = false
  ElMessage.success('分析任务已执行')
}
</script>

<style scoped>
.page-container { padding: 20px; }
.page-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; flex-wrap: wrap; gap: 12px; }
.page-title h2 { margin: 0; font-size: 20px; color: #e0e6ed; }
.page-subtitle { color: var(--text-muted); font-size: 13px; margin-left: 12px; }
.page-header__actions { display: flex; gap: 8px; }

/* Main two-column layout */
.correlation-layout {
  display: flex;
  gap: 16px;
  align-items: flex-start;
}
.correlation-left {
  width: 40%;
  min-width: 0;
}
.correlation-right {
  width: 60%;
  min-width: 0;
}

.section-title {
  font-size: 14px;
  font-weight: 600;
  color: #e0e6ed;
  margin-bottom: 12px;
  padding-left: 4px;
}

/* Stats */
.stats-row { margin-bottom: 16px; }
.stat-card {
  background: #132f4c;
  border-radius: 8px;
  padding: 14px 16px;
  border: 1px solid rgba(0, 212, 255, 0.15);
  text-align: center;
}
.stat-value { font-size: 26px; font-weight: 700; }
.stat-value.info { color: var(--color-info); }
.stat-value.success { color: var(--color-success); }
.stat-value.warn { color: var(--color-medium); }
.stat-label { color: var(--text-muted); font-size: 13px; margin-top: 4px; }

.highlight-num { color: var(--color-critical); font-weight: 700; }

.form-hint {
  color: #5a6b7f;
  font-size: 12px;
  margin-left: 8px;
}

/* Responsive: stack on narrow screens */
@media (max-width: 1100px) {
  .correlation-layout { flex-direction: column; }
  .correlation-left, .correlation-right { width: 100%; }
}
</style>
