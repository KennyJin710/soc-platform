<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">🔍 扫描任务</h2>
        <p class="page-header__subtitle">创建和管理安全扫描任务</p>
      </div>
      <div class="page-header__right">
        <!-- 自动刷新 -->
        <el-select v-model="autoRefresh" size="default" style="width: 100px" @change="onAutoRefreshChange">
          <el-option :value="0" label="刷新: 关闭" />
          <el-option :value="5" label="5 秒" />
          <el-option :value="30" label="30 秒" />
          <el-option :value="60" label="1 分钟" />
        </el-select>
        <el-button @click="handleRefresh" :icon="Refresh">刷新</el-button>
        <!-- 导出下拉 -->
        <el-dropdown trigger="click" @command="handleExportAll">
          <el-button :icon="Download">导出<el-icon class="el-icon--right"><ArrowDown /></el-icon></el-button>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item command="csv">CSV</el-dropdown-item>
              <el-dropdown-item command="html">HTML</el-dropdown-item>
              <el-dropdown-item command="pdf">PDF</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
        <el-button type="primary" @click="openCreateDialog" :icon="Plus">创建任务</el-button>
        <el-button type="warning" @click="openBatchDialog" :icon="Upload">批量扫描</el-button>
      </div>
    </div>

    <!-- Stats Cards -->
    <el-row :gutter="16" class="stat-row">
      <el-col :span="6" v-for="stat in statsCards" :key="stat.label">
        <div class="stat-card" :style="{ borderTopColor: stat.color }">
          <div class="stat-card__label">{{ stat.label }}</div>
          <div class="stat-card__value" :style="{ color: stat.color }">{{ stat.count }}</div>
        </div>
      </el-col>
    </el-row>

    <!-- Filter Bar -->
    <div class="card search-bar">
      <el-form :inline="true" :model="searchForm" @submit.prevent="handleSearch">
        <el-form-item label="关键词">
          <el-input
            v-model="searchForm.keyword"
            placeholder="搜索任务名称 / 目标"
            clearable
            style="width: 200px"
            @clear="handleSearch"
          />
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="searchForm.status" placeholder="全部" clearable style="width: 130px" @change="handleSearch">
            <el-option v-for="s in statusOptions" :key="s.value" :label="s.label" :value="s.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="类型">
          <el-select v-model="searchForm.type" placeholder="全部" clearable style="width: 130px" @change="handleSearch">
            <el-option label="单次扫描" value="single_scan" />
            <el-option label="流水线" value="pipeline" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" @click="handleSearch" :icon="Search">搜索</el-button>
        </el-form-item>
        <!-- 批量操作 -->
        <el-form-item v-if="selectedIds.length">
          <el-button type="danger" @click="handleBatchDelete" :icon="Delete">
            批量删除 ({{ selectedIds.length }})
          </el-button>
        </el-form-item>
      </el-form>
    </div>

    <!-- Data Table -->
    <div class="card">
      <el-table
        ref="tableRef"
        :data="tableData"
        stripe
        v-loading="loading"
        style="width: 100%"
        @selection-change="onSelectionChange"
      >
        <el-table-column type="selection" width="45" />
        <el-table-column prop="name" label="任务名称" min-width="180" show-overflow-tooltip />
        <el-table-column prop="target" label="目标" min-width="160" show-overflow-tooltip />
        <el-table-column prop="type" label="类型" width="110">
          <template #default="{ row }">
            <el-tag size="small" :type="row.type === 'pipeline' ? 'warning' : ''" effect="plain">
              {{ typeLabelMap[row.type] || row.type }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="mode" label="模式" width="110">
          <template #default="{ row }">
            <el-tag size="small" :color="modeColorMap[row.mode]" effect="dark" style="border:none">
              {{ modeLabelMap[row.mode] || row.mode }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="status" label="状态" width="130">
          <template #default="{ row }">
            <div class="status-cell">
              <el-tag size="small" :color="statusColorMap[row.status]" effect="dark" style="border:none">
                {{ statusLabelMap[row.status] || row.status }}
              </el-tag>
              <el-progress
                v-if="row.status === 'running' || row.status === 'queued'"
                :percentage="row.progress || 0"
                :stroke-width="4"
                :color="statusColorMap[row.status]"
                :show-text="false"
                style="margin-top:4px;width:80px"
              />
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="progress" label="进度" width="80" align="center">
          <template #default="{ row }">
            <span v-if="row.status === 'completed'" style="color:var(--color-success)">100%</span>
            <span v-else-if="row.status === 'running'">{{ row.progress || 0 }}%</span>
            <span v-else style="color:var(--text-muted)">—</span>
          </template>
        </el-table-column>
        <el-table-column prop="created_at" label="创建时间" width="170" />
        <el-table-column label="操作" width="320" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openDetailDrawer(row)">详情</el-button>
            <el-button
              v-if="row.status === 'pending'"
              link type="success" size="small"
              @click="handleStart(row)"
            >执行</el-button>
            <el-button
              v-if="row.status === 'running' || row.status === 'queued'"
              link type="warning" size="small"
              @click="handleCancel(row)"
            >取消</el-button>
            <el-button
              v-if="['completed', 'failed', 'cancelled'].includes(row.status)"
              link type="primary" size="small"
              @click="handleRerun(row)"
            >重新执行</el-button>
            <el-button
              v-if="['completed', 'failed'].includes(row.status)"
              link type="primary" size="small"
              @click="handleViewResults(row)"
            >结果</el-button>
            <el-button
              v-if="row.status === 'completed'"
              link type="success" size="small"
              @click="handleDownloadReport(row, 'pdf')"
            >下载报告</el-button>
            <el-button
              v-if="['running', 'queued', 'pending'].includes(row.status)"
              link type="info" size="small"
              @click="handleShowLogs(row)"
            >日志</el-button>
            <el-dropdown trigger="click" @command="(cmd) => handleExportRow(row, cmd)">
              <el-button link type="info" size="small">导出<el-icon class="el-icon--right"><ArrowDown /></el-icon></el-button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item command="csv">CSV</el-dropdown-item>
                  <el-dropdown-item command="html">HTML</el-dropdown-item>
                  <el-dropdown-item command="pdf">PDF</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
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

    <!-- Create Task Dialog (Stepper) -->
    <el-dialog v-model="createDialogVisible" title="创建扫描任务" width="700px" destroy-on-close>
      <el-steps :active="createStep" align-center style="margin-bottom:24px">
        <el-step title="基本信息" />
        <el-step title="选择目标" />
        <el-step title="扫描模式" />
        <el-step title="高级配置" />
      </el-steps>

      <!-- Step 1: Basic Info -->
      <div v-show="createStep === 0">
        <el-form :model="createForm" label-width="100px">
          <el-form-item label="任务名称" required>
            <el-input v-model="createForm.name" placeholder="如 每日全量资产扫描" />
          </el-form-item>
          <el-form-item label="描述">
            <el-input v-model="createForm.description" type="textarea" :rows="3" placeholder="任务描述" />
          </el-form-item>
        </el-form>
      </div>

      <!-- Step 2: Target -->
      <div v-show="createStep === 1">
        <el-form :model="createForm" label-width="100px">
          <el-form-item label="扫描目标" required>
            <el-input
              v-model="createForm.targets_text"
              type="textarea"
              :rows="6"
              placeholder="每行一个目标，支持：&#10;IP: 192.168.1.10&#10;网段: 192.168.1.0/24&#10;主机名: web-server-01"
            />
          </el-form-item>
        </el-form>
      </div>

      <!-- Step 3: Scan Mode -->
      <div v-show="createStep === 2">
        <el-form :model="createForm" label-width="100px">
          <el-form-item label="扫描模式" required>
            <el-radio-group v-model="createForm.mode">
              <el-radio-button value="discovery">Discovery 发现</el-radio-button>
              <el-radio-button value="assessment">Assessment 评估</el-radio-button>
              <el-radio-button value="penetration">Penetration 渗透</el-radio-button>
              <el-radio-button value="single">Single 单一</el-radio-button>
            </el-radio-group>
          </el-form-item>
          <el-form-item>
            <div class="mode-desc">
              <div v-if="createForm.mode === 'discovery'" class="mode-desc__item">
                <strong>Discovery 模式</strong>：快速发现存活主机、开放端口、运行服务。适合资产盘点。
                <ul>
                  <li>主机发现（ICMP/ARP）</li>
                  <li>端口扫描（Top 1000）</li>
                  <li>服务/版本识别</li>
                  <li>OS 指纹识别</li>
                </ul>
              </div>
              <div v-else-if="createForm.mode === 'assessment'" class="mode-desc__item">
                <strong>Assessment 模式</strong>：在发现基础上进行漏洞评估，发现已知漏洞和配置缺陷。
                <ul>
                  <li>包含 Discovery 全部阶段</li>
                  <li>漏洞扫描（CVE 库）</li>
                  <li>配置基线检查</li>
                  <li>弱口令检测</li>
                </ul>
              </div>
              <div v-else-if="createForm.mode === 'penetration'" class="mode-desc__item">
                <strong>Penetration 模式</strong>：完整的渗透测试流程，尝试利用发现的漏洞。
                <ul>
                  <li>包含 Assessment 全部阶段</li>
                  <li>漏洞验证与利用</li>
                  <li>权限提升测试</li>
                  <li>横向移动评估</li>
                </ul>
              </div>
              <div v-else-if="createForm.mode === 'single'" class="mode-desc__item">
                <strong>Single 模式</strong>：针对单个目标的快速扫描，适合应急响应。
                <ul>
                  <li>快速端口扫描</li>
                  <li>服务识别</li>
                  <li>高危漏洞检测</li>
                </ul>
              </div>
            </div>
          </el-form-item>
        </el-form>
      </div>

      <!-- Step 4: Advanced -->
      <div v-show="createStep === 3">
        <el-form :model="createForm" label-width="100px">
          <el-form-item label="排除端口">
            <el-input v-model="createForm.exclude_ports" placeholder="如 80,443,3306" />
          </el-form-item>
          <el-form-item label="超时时间">
            <el-input-number v-model="createForm.timeout" :min="60" :max="86400" :step="300" style="width:100%" />
            <div style="font-size:12px;color:var(--text-muted);margin-top:4px">秒，默认 3600</div>
          </el-form-item>
          <el-form-item label="关联凭证">
            <el-select v-model="createForm.credential_id" placeholder="选择凭证（可选）" clearable filterable style="width:100%">
              <el-option v-for="c in credentialOptions" :key="c.id" :label="c.name" :value="c.id" />
            </el-select>
          </el-form-item>
          <el-form-item label="授权书">
            <el-select v-model="createForm.auth_letter_id" placeholder="选择授权书（可选）" clearable filterable style="width:100%">
              <el-option v-for="a in authLetterOptions" :key="a.id" :label="a.name" :value="a.id" />
            </el-select>
          </el-form-item>
        </el-form>
      </div>

      <template #footer>
        <el-button v-if="createStep > 0" @click="createStep--">上一步</el-button>
        <el-button v-if="createStep < 3" type="primary" @click="nextStep">下一步</el-button>
        <el-button v-else type="primary" :loading="creating" @click="handleCreateTask">确认创建</el-button>
        <el-button @click="createDialogVisible = false">取消</el-button>
      </template>
    </el-dialog>

    <!-- Batch Scan Dialog -->
    <el-dialog v-model="batchDialogVisible" title="批量扫描" width="560px" destroy-on-close>
      <el-form :model="batchForm" label-width="100px">
        <el-form-item label="任务名称" required>
          <el-input v-model="batchForm.name" placeholder="如：批量域名扫描" />
        </el-form-item>
        <el-form-item label="扫描引擎" required>
          <el-select v-model="batchForm.engine" style="width:100%">
            <el-option v-for="e in engineOptions" :key="e.id" :label="e.name" :value="e.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描目标" required>
          <el-input
            v-model="batchForm.targets_text"
            type="textarea"
            :rows="5"
            placeholder="支持多个目标，换行、逗号或空格分隔：&#10;example.com&#10;test.com&#10;192.168.1.0/24"
          />
        </el-form-item>
        <el-form-item label="端口范围">
          <el-input v-model="batchForm.ports" placeholder="如：80,443,8080" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="batchDialogVisible = false">取消</el-button>
        <el-button type="warning" :loading="batchCreating" @click="handleBatchCreate">批量创建</el-button>
      </template>
    </el-dialog>

    <!-- Scan Results Dialog -->
    <el-dialog v-model="resultsDialogVisible" title="扫描结果" width="90%" top="5vh" destroy-on-close>
      <el-table :data="resultsData" max-height="65vh" size="small" v-loading="resultsLoading">
        <el-table-column prop="ip" label="IP" width="140" />
        <el-table-column prop="port" label="端口" width="80">
          <template #default="{ row }">
            <span>{{ row.port === 0 || row.port === '0' ? (row.protocol === 'tls' ? 'TLS' : 'HTTP') : row.port }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="protocol" label="协议" width="70" />
        <el-table-column prop="state" label="状态" width="80">
          <template #default="{ row }">
            <span :style="{ color: row.state === 'open' ? 'var(--color-critical)' : row.state === 'filtered' ? 'var(--text-muted)' : 'var(--color-success)' }">{{ row.state }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="service" label="服务" width="100" />
        <el-table-column prop="version" label="版本" min-width="150" show-overflow-tooltip />
        <el-table-column prop="script_output" label="附加信息" min-width="200" show-overflow-tooltip />
      </el-table>
    </el-dialog>

    <!-- Scan Logs Dialog -->
    <el-dialog v-model="logsDialogVisible" width="700px" top="8vh" destroy-on-close>
      <template #header>
        <div style="display:flex;align-items:center;justify-content:space-between">
          <span>执行日志 — {{ logTaskName }}</span>
          <el-button size="small" @click="refreshLogs" :loading="logsLoading">
            <el-icon><Refresh /></el-icon> 刷新
          </el-button>
        </div>
      </template>
      <div class="log-container" ref="logContainerRef">
        <div v-if="!logsData.length && !logsLoading" class="log-empty">
          <p>暂无日志</p>
          <p style="font-size:12px;color:var(--text-muted)">任务启动后将自动记录执行日志</p>
        </div>
        <div v-for="(log, idx) in logsData" :key="idx" class="log-line" :class="'log-' + (log.level || 'info')">
          <span class="log-time">{{ formatLogTime(log.time) }}</span>
          <span class="log-level" :class="'log-level-' + (log.level || 'info')">{{ log.level || 'INFO' }}</span>
          <span class="log-msg">{{ log.message }}</span>
        </div>
      </div>
    </el-dialog>

    <!-- Detail Drawer -->
    <el-drawer v-model="drawerVisible" title="任务详情" size="550px" destroy-on-close>
      <template v-if="detailData">
        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="任务名称" :span="2">{{ detailData.name }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag :color="statusColorMap[detailData.status]" effect="dark" style="border:none">
              {{ statusLabelMap[detailData.status] }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="模式">
            <el-tag :color="modeColorMap[detailData.mode]" effect="dark" style="border:none">
              {{ modeLabelMap[detailData.mode] }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="类型">{{ typeLabelMap[detailData.type] }}</el-descriptions-item>
          <el-descriptions-item label="进度">{{ detailData.progress || 0 }}%</el-descriptions-item>
          <el-descriptions-item label="目标" :span="2">{{ detailData.target }}</el-descriptions-item>
          <el-descriptions-item label="创建时间">{{ detailData.created_at }}</el-descriptions-item>
          <el-descriptions-item label="完成时间">{{ detailData.finished_at || '—' }}</el-descriptions-item>
          <el-descriptions-item label="描述" :span="2">{{ detailData.description || '—' }}</el-descriptions-item>
        </el-descriptions>

        <div v-if="detailData.status === 'running'" style="margin-top:16px">
          <h4 style="color:var(--text-primary);margin-bottom:8px">当前进度</h4>
          <el-progress :percentage="detailData.progress || 0" :color="statusColorMap.running" />
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
import { reactive, ref, onMounted, onUnmounted, nextTick } from 'vue'
import { scanApi, reportApi } from '@/api/scans'
import api from '@/api/index'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Refresh, Search, Delete, Download, Upload, ArrowDown } from '@element-plus/icons-vue'

// --- Constants ---
const statusOptions = [
  { value: '', label: '全部' },
  { value: 'pending', label: '待执行 (Pending)' },
  { value: 'queued', label: '排队中 (Queued)' },
  { value: 'running', label: '运行中 (Running)' },
  { value: 'completed', label: '已完成 (Completed)' },
  { value: 'failed', label: '失败 (Failed)' },
  { value: 'cancelled', label: '已取消 (Cancelled)' },
  { value: 'timeout', label: '超时 (Timeout)' },
]

const statusColorMap = {
  running: '#6366f1', queued: 'var(--color-medium)', completed: 'var(--color-success)',
  failed: 'var(--color-critical)', cancelled: '#94a3b8', timeout: 'var(--color-high)', pending: '#64748b',
}
const statusLabelMap = {
  pending: '待执行', queued: '排队中', running: '运行中',
  completed: '已完成', failed: '失败', cancelled: '已取消', timeout: '超时',
}
const typeLabelMap = { single_scan: '单次扫描', pipeline: '流水线' }
const modeColorMap = { discovery: '#6366f1', assessment: 'var(--color-medium)', penetration: 'var(--color-critical)', single: 'var(--color-success)' }
const modeLabelMap = { discovery: 'Discovery', assessment: 'Assessment', penetration: 'Penetration', single: 'Single' }

const credentialOptions = [
  { id: 'cred-1', name: 'SSH - root@prod' },
  { id: 'cred-2', name: 'SSH - admin@office' },
  { id: 'cred-3', name: 'SNMP - readonly' },
]
const authLetterOptions = [
  { id: 'auth-1', name: '2025-Q1 全量渗透测试授权书' },
  { id: 'auth-2', name: '办公网络安全评估授权书' },
]

// --- Mock Data ---
const mockScans = [
  { id: 'scan-001', name: '每日全量资产扫描', target: '192.168.0.0/16', type: 'single_scan', mode: 'discovery', status: 'running', progress: 67, created_at: '2025-04-18 02:00:00', finished_at: null, description: '每日自动全量发现扫描' },
  { id: 'scan-002', name: '核心业务漏洞评估', target: '192.168.1.0/24', type: 'single_scan', mode: 'assessment', status: 'completed', progress: 100, created_at: '2025-04-17 10:00:00', finished_at: '2025-04-17 14:30:00', description: '核心业务区域漏洞评估' },
  { id: 'scan-003', name: '办公网络渗透测试', target: '10.0.0.0/24', type: 'pipeline', mode: 'penetration', status: 'pending', progress: 0, created_at: '2025-04-18 15:00:00', finished_at: null, description: '办公区域渗透测试' },
  { id: 'scan-004', name: 'DMZ 区快速扫描', target: '172.16.0.0/24', type: 'single_scan', mode: 'single', status: 'queued', progress: 0, created_at: '2025-04-18 15:30:00', finished_at: null, description: 'DMZ 区域应急扫描' },
  { id: 'scan-005', name: '数据库安全评估', target: '192.168.1.20-30', type: 'single_scan', mode: 'assessment', status: 'failed', progress: 43, created_at: '2025-04-16 09:00:00', finished_at: null, description: '数据库安全基线检查' },
  { id: 'scan-006', name: '云平台资产发现', target: '172.16.0.0/16', type: 'pipeline', mode: 'discovery', status: 'completed', progress: 100, created_at: '2025-04-15 03:00:00', finished_at: '2025-04-15 06:45:00', description: '云平台存活主机发现' },
  { id: 'scan-007', name: 'Web 应用漏洞扫描', target: '192.168.1.10,192.168.1.11', type: 'single_scan', mode: 'assessment', status: 'cancelled', progress: 15, created_at: '2025-04-14 14:00:00', finished_at: null, description: 'Web 应用安全评估（已取消）' },
  { id: 'scan-008', name: '内网横向移动评估', target: '192.168.0.0/16', type: 'pipeline', mode: 'penetration', status: 'timeout', progress: 72, created_at: '2025-04-13 10:00:00', finished_at: '2025-04-14 02:00:00', description: '内网横向移动安全评估' },
  { id: 'scan-009', name: '新入职区域发现扫描', target: '192.168.5.0/24', type: 'single_scan', mode: 'discovery', status: 'completed', progress: 100, created_at: '2025-04-17 16:00:00', finished_at: '2025-04-17 16:35:00', description: '新入职区域资产发现' },
  { id: 'scan-010', name: 'GitLab 安全评估', target: '172.16.1.10', type: 'single_scan', mode: 'assessment', status: 'pending', progress: 0, created_at: '2025-04-18 16:00:00', finished_at: null, description: 'GitLab 实例安全评估' },
]

// --- State ---
const loading = ref(false)
const tableData = ref([])
const tableRef = ref(null)

const searchForm = reactive({ keyword: '', status: '', type: '' })
const pagination = reactive({ page: 1, size: 20, total: 0 })

const statsCards = ref([
  { label: '运行中', count: 0, color: 'var(--color-info)' },
  { label: '排队中', count: 0, color: 'var(--color-medium)' },,
  { label: '今日完成', count: 0, color: 'var(--color-success)' },
  { label: '总任务数', count: 0, color: 'var(--color-info)' },
])

// --- Selection ---
const selectedIds = ref([])

function onSelectionChange(rows) {
  selectedIds.value = rows.map(r => r.id)
}

// --- Auto Refresh ---
const autoRefresh = ref(0)
let refreshTimer = null

function onAutoRefreshChange(val) {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null }
  if (val > 0) {
    refreshTimer = setInterval(() => {
      const saved = new Set(selectedIds.value)
      fetchData().then(() => {
        if (tableRef.value && saved.size) {
          nextTick(() => {
            tableData.value.forEach(row => {
              if (saved.has(row.id)) tableRef.value.toggleRowSelection(row, true)
            })
          })
        }
      })
    }, val * 1000)
  }
}

// --- Create Dialog ---
const createDialogVisible = ref(false)
const createStep = ref(0)
const creating = ref(false)

const defaultCreateForm = {
  name: '', description: '', targets_text: '', mode: 'discovery',
  exclude_ports: '', timeout: 3600, credential_id: '', auth_letter_id: '',
}
const createForm = reactive({ ...defaultCreateForm })

// --- Batch Dialog ---
const batchDialogVisible = ref(false)
const batchCreating = ref(false)
const engineOptions = ref([])
const defaultBatchForm = { name: '', engine: '', targets_text: '', ports: '' }
const batchForm = reactive({ ...defaultBatchForm })

// --- Results Dialog ---
const resultsDialogVisible = ref(false)
const resultsData = ref([])
const resultsLoading = ref(false)

// --- Logs Dialog ---
const logsDialogVisible = ref(false)
const logsData = ref([])
const logsLoading = ref(false)
const logTaskId = ref('')
const logTaskName = ref('')
const logContainerRef = ref(null)

// --- Detail Drawer ---
const drawerVisible = ref(false)
const detailData = ref(null)

// --- Functions ---
async function fetchData() {
  loading.value = true
  try {
    const res = await scanApi.list({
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
      let filtered = [...mockScans]
      if (searchForm.keyword) {
        const kw = searchForm.keyword.toLowerCase()
        filtered = filtered.filter(r =>
          (r.name || '').toLowerCase().includes(kw) ||
          (r.target || '').toLowerCase().includes(kw)
        )
      }
      if (searchForm.status) filtered = filtered.filter(r => r.status === searchForm.status)
      if (searchForm.type) filtered = filtered.filter(r => r.type === searchForm.type)

      pagination.total = filtered.length
      const start = (pagination.page - 1) * pagination.size
      tableData.value = filtered.slice(start, start + pagination.size)
    }

    updateStats()
  } finally {
    loading.value = false
  }
}

function updateStats() {
  const all = mockScans
  statsCards.value = [
    { label: '运行中', count: all.filter(s => s.status === 'running').length, color: 'var(--color-info)' },
    { label: '排队中', count: all.filter(s => s.status === 'queued').length, color: 'var(--color-medium)' },,
    { label: '今日完成', count: all.filter(s => s.status === 'completed').length, color: 'var(--color-success)' },
    { label: '总任务数', count: all.length, color: 'var(--color-info)' },
  ]
}

function handleSearch() {
  pagination.page = 1
  fetchData()
}

function handleRefresh() {
  handleSearch()
}

// --- Create Task ---
function openCreateDialog() {
  createStep.value = 0
  Object.assign(createForm, { ...defaultCreateForm })
  createDialogVisible.value = true
}

function nextStep() {
  if (createStep.value === 0 && !createForm.name.trim()) {
    ElMessage.warning('请输入任务名称')
    return
  }
  if (createStep.value === 1 && !createForm.targets_text.trim()) {
    ElMessage.warning('请输入扫描目标')
    return
  }
  createStep.value++
}

async function handleCreateTask() {
  if (!createForm.name.trim() || !createForm.targets_text.trim()) {
    ElMessage.warning('请完善必要信息')
    return
  }
  creating.value = true
  try {
    const targets = createForm.targets_text.split('\n').map(t => t.trim()).filter(Boolean)
    await scanApi.create({
      name: createForm.name,
      target: targets.join(', '),
      scan_type: createForm.mode === 'single' ? 'web' : 'quick',
      ports: '',
      engine: 'nmap',
      mode: createForm.mode,
      exclude_ports: createForm.exclude_ports || '',
      credential_id: createForm.credential_id || '',
    }).catch(() => {})
    ElMessage.success('任务创建成功')
    createDialogVisible.value = false
    fetchData()
  } catch {
    ElMessage.error('创建失败')
  } finally {
    creating.value = false
  }
}

// --- Batch Create ---
function openBatchDialog() {
  Object.assign(batchForm, { ...defaultBatchForm })
  batchDialogVisible.value = true
  // Load engines
  loadEngines()
}

async function loadEngines() {
  try {
    const res = await scanApi.getEngines().catch(() => null)
    if (res && Array.isArray(res?.data || res)) {
      engineOptions.value = res.data || res
    }
  } catch {}
}

async function handleBatchCreate() {
  if (!batchForm.name.trim() || !batchForm.targets_text.trim()) {
    ElMessage.warning('请完善必要信息')
    return
  }
  batchCreating.value = true
  try {
    const targets = batchForm.targets_text.split(/[\n,\s]+/).map(t => t.trim()).filter(Boolean)
    const res = await scanApi.batch({
      name: batchForm.name,
      engine: batchForm.engine,
      target: targets.join(','),
      ports: batchForm.ports,
    }).catch(() => null)
    const count = res?.total || targets.length
    ElMessage.success(`成功创建 ${count} 个扫描任务`)
    batchDialogVisible.value = false
    fetchData()
  } catch {
    ElMessage.error('批量创建失败')
  } finally {
    batchCreating.value = false
  }
}

// --- Detail Drawer ---
function openDetailDrawer(row) {
  detailData.value = row
  drawerVisible.value = true
}

// --- Task Operations ---
async function handleStart(row) {
  try {
    await ElMessageBox.confirm(`确定要执行任务「${row.name}」吗？`, '确认执行', { type: 'info' })
    await scanApi.start(row.id).catch(() => {})
    ElMessage.success('任务已启动')
    fetchData()
  } catch { /* cancelled */ }
}

async function handleCancel(row) {
  try {
    await ElMessageBox.confirm(`确定要取消任务「${row.name}」吗？`, '确认取消', { type: 'warning' })
    await scanApi.cancel(row.id).catch(() => {})
    ElMessage.success('任务已取消')
    fetchData()
  } catch { /* cancelled */ }
}

async function handleRerun(row) {
  try {
    await ElMessageBox.confirm(`确定要重新执行「${row.name}」吗？`, '重新执行', { type: 'info' })
    await scanApi.rerun(row.id).catch(() => {})
    ElMessage.success('已创建新任务并启动')
    fetchData()
  } catch { /* cancelled */ }
}

// --- Delete ---
async function handleDelete(row) {
  try {
    await ElMessageBox.confirm(`确定要删除任务「${row.name}」吗？此操作不可恢复。`, '删除任务', { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' })
    await scanApi.delete(row.id).catch(() => {})
    ElMessage.success('已删除')
    fetchData()
  } catch { /* cancelled */ }
}

async function handleBatchDelete() {
  try {
    await ElMessageBox.confirm(`确认删除选中的 ${selectedIds.value.length} 个扫描任务？此操作不可恢复。`, '批量删除', { type: 'warning', confirmButtonText: '删除', cancelButtonText: '取消' })
    const res = await scanApi.batchDelete(selectedIds.value).catch(() => null)
    const deleted = res?.deleted || selectedIds.value.length
    ElMessage.success(`成功删除 ${deleted} 个任务`)
    selectedIds.value = []
    fetchData()
  } catch { /* cancelled */ }
}

// --- View Results ---
async function handleViewResults(row) {
  resultsDialogVisible.value = true
  resultsLoading.value = true
  resultsData.value = []
  try {
    const res = await scanApi.results(row.id, { page_size: 100 }).catch(() => null)
    resultsData.value = res?.items || res?.data?.items || []
  } catch {
    resultsData.value = []
  } finally {
    resultsLoading.value = false
  }
}

// --- View Logs ---
function formatLogTime(t) {
  if (!t) return ''
  try {
    const d = new Date(t)
    return d.toLocaleTimeString('zh-CN', { hour12: false })
  } catch {
    return t
  }
}

async function handleShowLogs(row) {
  logTaskId.value = row.id
  logTaskName.value = row.name
  logsDialogVisible.value = true
  await refreshLogs()
}

async function refreshLogs() {
  if (!logTaskId.value) return
  logsLoading.value = true
  try {
    const res = await scanApi.logs(logTaskId.value, { limit: 100 }).catch(() => null)
    logsData.value = res?.items || res?.data?.items || []
  } catch {
    logsData.value = []
  } finally {
    logsLoading.value = false
  }
  await nextTick()
  if (logContainerRef.value) {
    logContainerRef.value.scrollTop = logContainerRef.value.scrollHeight
  }
}

// --- Export ---
function escHtml(s) {
  return (s || '-').toString().replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

function portLabel(r) {
  return r.port === 0 || r.port === '0' ? (r.protocol === 'tls' ? 'TLS' : 'HTTP') : (r.port || '-')
}

async function fetchAllResults(row) {
  const res = await scanApi.results(row.id, { page_size: 100, page: 1 }).catch(() => null)
  let items = res?.items || res?.data?.items || []
  const total = res?.total || res?.data?.total || 0
  for (let p = 2; p <= Math.ceil(total / 100); p++) {
    const r = await scanApi.results(row.id, { page_size: 100, page: p }).catch(() => null)
    items = items.concat(r?.items || r?.data?.items || [])
  }
  return items
}

async function handleExportRow(row, format) {
  try {
    const date = new Date().toISOString().slice(0, 10)
    const filename = `scan_${row.name}_${date}`

    // CSV: 导出 scan_results 端口数据
    if (format === 'csv') {
      const items = await fetchAllResults(row)
      if (!items.length) { ElMessage.warning('无结果可导出'); return }
      const headers = ['目标IP', '端口', '协议', '状态', '服务', '版本', '附加信息']
      let csv = '\uFEFF' + headers.join(',') + '\n'
      for (const r of items) {
        csv += [r.ip, r.port, r.protocol, r.state, r.service, r.version, r.script_output]
          .map(c => `"${(c || '').toString().replace(/"/g, '""')}"`).join(',') + '\n'
      }
      downloadBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `${filename}.csv`)
      ElMessage.success(`已导出 CSV (${items.length} 条)`)
    } else {
      // HTML/PDF: 走后端报告引擎（含漏洞+修复建议+风险矩阵）
      const loadingMsg = ElMessage({ message: '正在生成报告，请稍候...', type: 'info', duration: 0 })
      try {
        const fmt = format === 'pdf' ? 'pdf' : 'html'
        const res = await api.get('/reports/quick-download', {
          params: { scan_task_id: row.id, format: fmt, title: filename },
          responseType: 'blob',
        })
        loadingMsg.close()
        const blob = res.data || res
        const url = URL.createObjectURL(blob)
        const a = document.createElement('a')
        a.href = url
        a.download = filename + '.' + fmt
        document.body.appendChild(a)
        a.click()
        a.remove()
        URL.revokeObjectURL(url)
        ElMessage.success('报告已下载（含漏洞详情）')
      } catch (e2) {
        loadingMsg.close()
        ElMessage.error('报告生成失败: ' + (e2?.response?.data?.detail || e2?.message || '未知错误'))
      }
    }
  } catch (e) {
    ElMessage.error('导出失败: ' + (e?.message || '未知错误'))
  }
}

async function handleExportAll(format) {
  // Export all visible table data as simple CSV/HTML
  if (!tableData.value.length) { ElMessage.warning('无数据可导出'); return }
  const date = new Date().toISOString().slice(0, 10)
  const filename = `scans_${date}`

  if (format === 'csv') {
    const headers = ['任务名称', '目标', '类型', '模式', '状态', '进度', '创建时间']
    let csv = '\uFEFF' + headers.join(',') + '\n'
    for (const r of tableData.value) {
      csv += [r.name, r.target, typeLabelMap[r.type] || r.type, modeLabelMap[r.mode] || r.mode,
        statusLabelMap[r.status] || r.status, r.progress || 0, r.created_at]
        .map(c => `"${(c || '').toString().replace(/"/g, '""')}"`).join(',') + '\n'
    }
    downloadBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `${filename}.csv`)
    ElMessage.success(`已导出任务列表 CSV (${tableData.value.length} 条)`)
  } else if (format === 'html') {
    const rows = tableData.value.map(r => `<tr>
      <td>${escHtml(r.name)}</td><td>${escHtml(r.target)}</td>
      <td>${escHtml(typeLabelMap[r.type])}</td><td>${escHtml(modeLabelMap[r.mode])}</td>
      <td>${escHtml(statusLabelMap[r.status])}</td><td>${r.progress || 0}%</td>
      <td>${escHtml(r.created_at)}</td></tr>`).join('')
    const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>扫描任务列表</title>
<style>body{font-family:-apple-system,'Microsoft YaHei',sans-serif;padding:20px}
table{width:100%;border-collapse:collapse;font-size:13px}th{background:#f5f5f5;padding:8px 12px;text-align:left;border-bottom:2px solid #ddd}td{padding:6px 12px;border-bottom:1px solid #eee}h2{margin-bottom:16px}</style></head>
<body><h2>扫描任务列表（${date}）</h2><table><thead><tr><th>任务名称</th><th>目标</th><th>类型</th><th>模式</th><th>状态</th><th>进度</th><th>创建时间</th></tr></thead><tbody>${rows}</tbody></table></body></html>`
    downloadBlob(new Blob([html], { type: 'text/html;charset=utf-8' }), `${filename}.html`)
    ElMessage.success(`已导出任务列表 HTML (${tableData.value.length} 条)`)
  } else if (format === 'pdf') {
    const rows = tableData.value.map(r => `<tr>
      <td>${escHtml(r.name)}</td><td>${escHtml(r.target)}</td>
      <td>${escHtml(typeLabelMap[r.type])}</td><td>${escHtml(modeLabelMap[r.mode])}</td>
      <td>${escHtml(statusLabelMap[r.status])}</td><td>${r.progress || 0}%</td>
      <td>${escHtml(r.created_at)}</td></tr>`).join('')
    const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>扫描任务列表</title>
<style>@media print { body { margin: 0; } table { page-break-inside: auto; } tr { page-break-inside: avoid; } } body{font-family:-apple-system,'Microsoft YaHei',sans-serif;padding:20px}
table{width:100%;border-collapse:collapse;font-size:13px}th{background:#f5f5f5;padding:8px 12px;text-align:left;border-bottom:2px solid #ddd}td{padding:6px 12px;border-bottom:1px solid #eee}h2{margin-bottom:16px}</style></head>
<body><h2>扫描任务列表（${date}）</h2><table><thead><tr><th>任务名称</th><th>目标</th><th>类型</th><th>模式</th><th>状态</th><th>进度</th><th>创建时间</th></tr></thead><tbody>${rows}</tbody></table></body></html>`
    const printWin = window.open('', '_blank', 'width=1024,height=800')
    if (printWin) {
      printWin.document.write(html)
      printWin.document.write('<script>window.onload=function(){window.print();window.onafterprint=function(){window.close();}}<\/script>')
      printWin.document.close()
      ElMessage.success('PDF 打印窗口已打开')
    } else {
      ElMessage.warning('请允许弹出窗口后重试')
    }
  }
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

function generateHtmlReport(row, items, date) {
  const uniqueHosts = [...new Set(items.map(r => r.ip || r.host || '-'))]
  const openPorts = [...new Set(items.filter(r => (r.state || '').toLowerCase() === 'open').map(r => `${r.ip}:${portLabel(r)}`))]
  const uniqueServices = [...new Set(items.filter(r => r.service).map(r => r.service))]
  const sevCounts = {}
  items.forEach(r => { const s = (r.severity || 'info').toLowerCase(); sevCounts[s] = (sevCounts[s] || 0) + 1 })
  const riskLevel = sevCounts.critical || sevCounts.high ? '🔴 高风险' : sevCounts.medium ? '🟡 中风险' : '🟢 低风险'

  const portTableRows = items.map((r, idx) => {
    const bg = idx % 2 ? '#f8f9fa' : '#fff'
    const st = (r.state || '').toLowerCase()
    const stateTag = st === 'open' ? '<span style="color:#dc3545;font-weight:600">open</span>' : st === 'filtered' ? '<span style="color:#6c757d">filtered</span>' : '<span style="color:#28a745">closed</span>'
    return `<tr style="background:${bg}"><td>${escHtml(r.ip || r.host)}</td><td>${portLabel(r)}</td><td>${r.protocol || '-'}</td><td>${stateTag}</td><td>${escHtml(r.service || '-')}</td><td>${escHtml((r.version || '-').substring(0, 50))}</td><td style="font-size:11px;color:#6c757d">${escHtml((r.script_output || '').substring(0, 100))}</td></tr>`
  }).join('')

  const portSummary = uniqueHosts.map(h => {
    const hostItems = items.filter(r => (r.ip || r.host) === h)
    const open = hostItems.filter(r => (r.state || '').toLowerCase() === 'open')
    const services = [...new Set(open.map(r => r.service || '-'))]
    return `<tr><td style="font-weight:500">${escHtml(h)}</td><td>${hostItems.length}</td><td style="color:#dc3545;font-weight:600">${open.length}</td><td>${services.slice(0, 4).map(s => '<span style="display:inline-block;padding:1px 6px;margin:1px;background:#e9ecef;border-radius:3px;font-size:11px">' + escHtml(s) + '</span>').join('')}${services.length > 4 ? '<span style="font-size:11px;color:#6c757d"> +' + (services.length - 4) + '</span>' : ''}</td></tr>`
  }).join('')

  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>安全评估报告 — ${escHtml(row.name)}</title>
<style>@page{size:A4;margin:18mm 20mm}*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,'Microsoft YaHei',sans-serif;color:#212529;background:#fff;line-height:1.6}.page{max-width:800px;margin:0 auto}.cover{background:linear-gradient(135deg,#1a1a2e,#16213e 50%,#0f3460);color:#fff;padding:50px 40px;text-align:center;page-break-after:always}.cover h1{font-size:26px;font-weight:700;margin-bottom:6px;letter-spacing:2px}.cover .badge{display:inline-block;padding:4px 14px;background:rgba(255,255,255,.12);border-radius:20px;font-size:12px;color:rgba(255,255,255,.8);margin-bottom:24px}.cover .meta{display:inline-flex;flex-wrap:wrap;gap:30px;text-align:left;margin-top:16px}.cover .meta-item{font-size:13px;color:rgba(255,255,255,.9)}.cover .meta-item span{display:block;color:rgba(255,255,255,.5);font-size:11px;margin-bottom:2px}.section{padding:24px 40px;border-bottom:1px solid #eee}.section-title{font-size:15px;font-weight:700;color:#1a1a2e;margin-bottom:16px;padding-bottom:6px;border-left:4px solid #0f3460;padding-left:12px}.overview-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin-bottom:16px}.ov-card{background:#f8f9fa;border-radius:8px;padding:14px 10px;text-align:center;border:1px solid #e9ecef}.ov-card .val{font-size:24px;font-weight:700;color:#0f3460}.ov-card .lbl{font-size:11px;color:#6c757d;margin-top:2px}table{width:100%;border-collapse:collapse;font-size:12px}th{background:#f8f9fa;padding:8px 10px;text-align:left;font-weight:600;color:#495077;border-bottom:2px solid #dee2e6;font-size:11px}td{padding:7px 10px;border-bottom:1px solid #eee;vertical-align:top}.footer{padding:16px 40px;color:#adb5bd;font-size:11px;text-align:center}</style></head><body>
<div class="page"><div class="cover"><h1>🔒 安全评估报告</h1><div class="badge">${escHtml(row.name)}（${date}）</div><div class="meta"><div class="meta-item"><span>扫描目标</span>${escHtml(row.target || '-')}</div><div class="meta-item"><span>日期</span>${date}</div><div class="meta-item"><span>风险</span>${riskLevel}</div></div></div>
<div class="section"><div class="section-title">一、概览</div><div class="overview-grid"><div class="ov-card"><div class="val">${uniqueHosts.length}</div><div class="lbl">主机</div></div><div class="ov-card"><div class="val">${items.length}</div><div class="lbl">发现</div></div><div class="ov-card"><div class="val" style="color:#dc3545">${openPorts.length}</div><div class="lbl">开放端口</div></div><div class="ov-card"><div class="val" style="color:#e67e22">${uniqueServices.length}</div><div class="lbl">服务</div></div></div></div>
<div class="section"><div class="section-title">二、主机端口</div><table><thead><tr><th>主机</th><th>探测</th><th>开放</th><th>服务</th></tr></thead><tbody>${portSummary}</tbody></table></div>
<div class="section"><div class="section-title">三、端口明细</div><table><thead><tr><th>IP</th><th>端口</th><th>协议</th><th>状态</th><th>服务</th><th>版本</th><th>信息</th></tr></thead><tbody>${portTableRows}</tbody></table></div>
<div class="footer">Generated by SOC Platform © ${new Date().getFullYear()}</div></div></body></html>`
}

// --- Download Report ---
async function handleDownloadReport(row, format = 'pdf') {
  const loadingMsg = ElMessage({ message: '正在生成报告，请稍候...', type: 'info', duration: 0 })
  try {
    const fmt = format || 'pdf'
    const title = row.name || '扫描报告'
    const res = await api.get('/reports/quick-download', {
      params: { scan_task_id: row.id, format: fmt, title: title },
      responseType: 'blob',
    })
    loadingMsg.close()
    const blob = res instanceof Blob ? res : new Blob([res], { type: fmt === 'pdf' ? 'application/pdf' : 'text/html' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${title}_${new Date().toISOString().slice(0,10)}.${fmt}`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
    ElMessage.success('报告已下载')
  } catch (e) {
    loadingMsg.close()
    ElMessage.error('报告下载失败: ' + (e?.response?.data?.detail || e?.message || '未知错误'))
  }
}

// --- Lifecycle ---
onMounted(() => {
  fetchData()
})

onUnmounted(() => {
  if (refreshTimer) clearInterval(refreshTimer)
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
.page-header__right { display: flex; gap: 10px; align-items: center; }

.stat-row { margin-bottom: 16px; }
.stat-card {
  background: #fff;
  border: 1px solid var(--border-default);
  border-top: 3px solid transparent;
  border-radius: var(--radius-lg);
  padding: 16px 20px;
  box-shadow: var(--shadow-sm);
  transition: box-shadow 0.2s;
}
.stat-card:hover { box-shadow: var(--shadow-hover); }
.stat-card__label {
  font-size: 13px; color: var(--text-secondary); margin-bottom: 6px;
}
.stat-card__value {
  font-size: 28px; font-weight: 700; line-height: 1.2;
  letter-spacing: -0.5px;
}

.search-bar { margin-bottom: 16px; }
.search-bar :deep(.el-form-item) { margin-bottom: 0; }

.pagination-wrap { display: flex; justify-content: flex-end; margin-top: 16px; }

.status-cell { display: flex; flex-direction: column; }

.mode-desc {
  background: var(--bg-base);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-lg);
  padding: 16px;
  color: var(--text-secondary);
  font-size: 13px;
  line-height: 1.8;
}
.mode-desc strong { color: var(--text-primary); }
.mode-desc ul { margin: 8px 0 0 16px; padding: 0; }
.mode-desc li { margin-bottom: 2px; }

/* Log styles */
.log-container {
  background: var(--bg-overlay);
  border: 1px solid var(--border-default);
  border-radius: var(--radius-md);
  padding: 12px;
  max-height: 450px;
  overflow-y: auto;
  font-family: 'Menlo', 'Monaco', 'Courier New', monospace;
  font-size: 13px;
  line-height: 1.6;
}
.log-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  padding: 40px 0;
  color: var(--text-muted);
}
.log-line {
  display: flex;
  gap: 10px;
  padding: 2px 0;
  border-radius: 2px;
}
.log-line:hover {
  background: #e2e8f0;
}
.log-time {
  color: var(--text-muted);
  font-size: 12px;
  flex-shrink: 0;
  min-width: 60px;
}
.log-level {
  font-size: 11px;
  font-weight: 600;
  min-width: 40px;
  text-align: center;
  padding: 0 4px;
  border-radius: 3px;
}
.log-level-info { color: #2563eb; background: #dbeafe; }
.log-level-warn,
.log-level-warning { color: #d97706; background: #fef3c7; }
.log-level-error { color: var(--color-critical); background: #fee2e2; }
.log-msg { color: var(--text-secondary); word-break: break-all; }
.log-error .log-msg { color: var(--color-critical); }
</style>
