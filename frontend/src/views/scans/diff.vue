<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">📊 扫描对比</h2>
        <p class="page-header__subtitle">对比不同扫描结果之间的差异</p>
      </div>
    </div>

    <!-- Selection Area -->
    <div class="card compare-select">
      <el-form label-width="100px">
        <el-form-item label="基准扫描">
          <el-select
            v-model="baseScanId"
            placeholder="选择较旧的扫描"
            clearable
            filterable
            style="width: 100%"
          >
            <el-option
              v-for="s in scanOptions"
              :key="s.id"
              :label="`${s.name} (${s.date})`"
              :value="s.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="对比扫描">
          <el-select
            v-model="compareScanId"
            placeholder="选择较新的扫描"
            clearable
            filterable
            style="width: 100%"
          >
            <el-option
              v-for="s in scanOptions"
              :key="s.id"
              :label="`${s.name} (${s.date})`"
              :value="s.id"
            />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button
            type="primary"
            :icon="DataAnalysis"
            :disabled="!baseScanId || !compareScanId"
            :loading="comparing"
            @click="handleCompare"
          >开始对比</el-button>
        </el-form-item>
      </el-form>
    </div>

    <!-- Empty State (before compare) -->
    <div v-if="!diffResult" class="card empty-state">
      <el-empty description="选择两次扫描任务后点击「开始对比」查看差异" />
    </div>

    <!-- Compare Results -->
    <template v-if="diffResult">
      <!-- Stats Cards -->
      <el-row :gutter="16" class="stat-row">
        <el-col :span="6">
          <div class="stat-card" style="border-top-color: var(--color-critical)">
            <div class="stat-card__label">新增漏洞</div>
            <div class="stat-card__value" style="color: var(--color-critical)">{{ diffResult.newVulns.length }}</div>
          </div>
        </el-col>
        <el-col :span="6">
          <div class="stat-card" style="border-top-color: var(--color-success)">
            <div class="stat-card__label">已修复</div>
            <div class="stat-card__value" style="color: var(--color-success)">{{ diffResult.fixedVulns.length }}</div>
          </div>
        </el-col>
        <el-col :span="6">
          <div class="stat-card" style="border-top-color: var(--text-muted)">
            <div class="stat-card__label">未变更</div>
            <div class="stat-card__value" style="color: var(--text-muted)">{{ diffResult.unchanged.length }}</div>
          </div>
        </el-col>
        <el-col :span="6">
          <div class="stat-card" style="border-top-color: var(--color-info)">
            <div class="stat-card__label">总差异</div>
            <div class="stat-card__value" style="color: var(--color-info)">{{ diffResult.newVulns.length + diffResult.fixedVulns.length }}</div>
          </div>
        </el-col>
      </el-row>

      <!-- Tabs -->
      <div class="card">
        <el-tabs v-model="activeTab">
          <!-- New Vulns -->
          <el-tab-pane :label="`新增漏洞 (${diffResult.newVulns.length})`" name="new">
            <el-table :data="diffResult.newVulns" stripe style="width: 100%">
              <el-table-column prop="cve" label="CVE" width="180" show-overflow-tooltip />
              <el-table-column prop="title" label="标题" min-width="200" show-overflow-tooltip />
              <el-table-column prop="severity" label="严重等级" width="120">
                <template #default="{ row }">
                  <el-tag size="small" :color="severityColorMap[row.severity]" effect="dark" style="border:none">
                    {{ severityLabelMap[row.severity] }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="assets" label="影响资产" min-width="200">
                <template #default="{ row }">
                  <div class="assets-cell">
                    <el-tag v-for="a in row.assets" :key="a" size="small" effect="plain" style="margin: 2px">{{ a }}</el-tag>
                  </div>
                </template>
              </el-table-column>
            </el-table>
          </el-tab-pane>

          <!-- Fixed Vulns -->
          <el-tab-pane :label="`已修复 (${diffResult.fixedVulns.length})`" name="fixed">
            <el-table :data="diffResult.fixedVulns" stripe style="width: 100%">
              <el-table-column prop="cve" label="CVE" width="180" show-overflow-tooltip />
              <el-table-column prop="title" label="标题" min-width="200" show-overflow-tooltip />
              <el-table-column prop="severity" label="严重等级" width="120">
                <template #default="{ row }">
                  <el-tag size="small" :color="severityColorMap[row.severity]" effect="dark" style="border:none">
                    {{ severityLabelMap[row.severity] }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="fixedAt" label="修复时间" width="170" />
            </el-table>
          </el-tab-pane>

          <!-- Unchanged -->
          <el-tab-pane :label="`未变更 (${diffResult.unchanged.length})`" name="unchanged">
            <el-table :data="diffResult.unchanged" stripe style="width: 100%">
              <el-table-column prop="cve" label="CVE" width="180" show-overflow-tooltip />
              <el-table-column prop="title" label="标题" min-width="200" show-overflow-tooltip />
              <el-table-column prop="severity" label="严重等级" width="120">
                <template #default="{ row }">
                  <el-tag size="small" :color="severityColorMap[row.severity]" effect="dark" style="border:none">
                    {{ severityLabelMap[row.severity] }}
                  </el-tag>
                </template>
              </el-table-column>
              <el-table-column prop="assets" label="影响资产" min-width="200">
                <template #default="{ row }">
                  <div class="assets-cell">
                    <el-tag v-for="a in row.assets" :key="a" size="small" effect="plain" style="margin: 2px">{{ a }}</el-tag>
                  </div>
                </template>
              </el-table-column>
            </el-table>
          </el-tab-pane>
        </el-tabs>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { DataAnalysis } from '@element-plus/icons-vue'

const severityLabelMap = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
}
const severityColorMap = {
  critical: 'var(--color-critical)',
  high: 'var(--color-critical)',
  medium: 'var(--color-medium)',
  low: 'var(--color-info)',
  info: 'var(--text-muted)',
}

// Scan options for selectors
const scanOptions = [
  { id: 'scan-001', name: '全量资产扫描', date: '2026-05-10' },
  { id: 'scan-002', name: '核心业务漏洞评估', date: '2026-05-15' },
  { id: 'scan-003', name: '办公网络渗透测试', date: '2026-05-20' },
  { id: 'scan-004', name: 'IDC 全量评估', date: '2026-05-24' },
  { id: 'scan-005', name: 'Web 应用漏洞扫描', date: '2026-05-25' },
]

const baseScanId = ref('')
const compareScanId = ref('')
const comparing = ref(false)
const diffResult = ref(null)
const activeTab = ref('new')

// Mock diff result
const mockDiffResult = {
  newVulns: [
    { cve: 'CVE-2024-1234', title: 'OpenSSH RCE', severity: 'critical', assets: ['10.0.1.10', '10.0.1.11'] },
    { cve: 'CVE-2024-5678', title: 'Nginx 信息泄露', severity: 'medium', assets: ['10.0.1.20'] },
  ],
  fixedVulns: [
    { cve: 'CVE-2023-4444', title: 'Apache 路径穿越', severity: 'high', fixedAt: '2026-05-24' },
  ],
  unchanged: [
    { cve: 'CVE-2023-1111', title: 'MySQL 弱口令', severity: 'high', assets: ['10.0.1.5'] },
    { cve: 'CVE-2023-2222', title: 'Redis 未授权访问', severity: 'critical', assets: ['10.0.1.6', '10.0.1.7'] },
  ],
}

function handleCompare() {
  if (!baseScanId.value || !compareScanId.value) {
    ElMessage.warning('请选择两次扫描任务')
    return
  }
  if (baseScanId.value === compareScanId.value) {
    ElMessage.warning('请选择不同的扫描任务进行对比')
    return
  }

  comparing.value = true
  diffResult.value = null

  // Simulate async compare
  setTimeout(() => {
    diffResult.value = mockDiffResult
    comparing.value = false
    activeTab.value = 'new'
    ElMessage.success('对比完成')
  }, 800)
}

onMounted(() => {
  // Default select first and last for convenience
  baseScanId.value = scanOptions[0].id
  compareScanId.value = scanOptions[scanOptions.length - 1].id
})
</script>

<style scoped>
.page-container { padding: 0; }

.page-header {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: 20px;
}
.page-header__title {
  font-size: 20px; color: var(--text-primary); font-weight: 600;
}
.page-header__subtitle {
  font-size: 13px; color: var(--text-secondary); margin-top: 4px;
}

.compare-select {
  margin-bottom: 16px;
}

.stat-row { margin-bottom: 16px; }
.stat-card {
  background: var(--bg-elevated);
  border: 1px solid var(--border-default);
  border-top: 3px solid transparent;
  border-radius: var(--radius-md);
  padding: 16px 20px;
  box-shadow: var(--shadow-card);
}
.stat-card__label {
  font-size: 13px; color: var(--text-secondary); margin-bottom: 6px;
}
.stat-card__value {
  font-size: 28px; font-weight: 700; line-height: 1.2;
}

.assets-cell {
  display: flex; flex-wrap: wrap; gap: 2px;
}

.empty-state {
  display: flex; align-items: center; justify-content: center;
  min-height: 200px;
}
</style>
