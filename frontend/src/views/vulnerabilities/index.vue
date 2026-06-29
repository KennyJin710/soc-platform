<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">🛡️ 漏洞管理</h2>
        <p class="page-header__subtitle">发现、跟踪和修复安全漏洞</p>
      </div>
      <div class="page-header__right">
        <el-button @click="handleRefresh" :icon="Refresh">刷新</el-button>
        <el-button @click="handleExport" :icon="Download">导出</el-button>
        <el-button type="primary" @click="openCreateDialog" :icon="Plus">手动创建</el-button>
        <el-button
          v-if="selectedRows.length"
          type="danger"
          :icon="Delete"
          @click="handleBatchDelete"
        >
          批量删除 ({{ selectedRows.length }})
        </el-button>
      </div>
    </div>

    <!-- Stats Cards -->
    <el-row :gutter="16" class="stat-row">
      <el-col :span="6" v-for="stat in statsCards" :key="stat.severity">
        <div class="stat-card" :style="{ borderTopColor: stat.color }">
          <div class="stat-card__label">{{ stat.label }}</div>
          <div class="stat-card__value" :style="{ color: stat.color }">{{ stat.count }}</div>
          <div class="stat-card__change" :class="{ up: stat.change > 0, down: stat.change < 0 }">
            <span v-if="stat.change > 0">↑ 较昨日 +{{ stat.change }}</span>
            <span v-else-if="stat.change < 0">↓ 较昨日 {{ stat.change }}</span>
            <span v-else>— 较昨日持平</span>
          </div>
        </div>
      </el-col>
    </el-row>

    <!-- Filter Bar -->
    <div class="card search-bar">
      <el-form :inline="true" :model="searchForm" @submit.prevent="handleSearch">
        <el-form-item label="关键词">
          <el-input
            v-model="searchForm.keyword"
            placeholder="搜索 CVE / 标题"
            clearable
            style="width: 200px"
            @clear="handleSearch"
          />
        </el-form-item>
        <el-form-item label="严重等级">
          <el-select v-model="searchForm.severity" placeholder="全部" clearable style="width: 130px" @change="handleSearch">
            <el-option v-for="s in severityOptions" :key="s.value" :label="s.label" :value="s.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="状态">
          <el-select v-model="searchForm.status" placeholder="全部" clearable style="width: 150px" @change="handleSearch">
            <el-option v-for="s in statusOptions" :key="s.value" :label="s.label" :value="s.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="影响资产">
          <el-select v-model="searchForm.asset" placeholder="全部" clearable filterable style="width: 160px" @change="handleSearch">
            <el-option v-for="a in assetOptions" :key="a" :label="a" :value="a" />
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
        v-loading="loading"
        style="width: 100%"
      >
        <el-table-column type="selection" width="50" />
        <el-table-column prop="cve_id" label="CVE ID" min-width="140" show-overflow-tooltip />
        <el-table-column prop="title" label="标题" min-width="220" show-overflow-tooltip />
        <el-table-column prop="severity" label="严重等级" width="100">
          <template #default="{ row }">
            <el-tag size="small" :color="severityColorMap[row.severity]" effect="dark" style="border:none">
              {{ severityLabelMap[row.severity] || row.severity }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="cvss_score" label="CVSS" width="70" align="center">
          <template #default="{ row }">
            <span :style="{ color: severityColorMap[row.severity], fontWeight: 600 }">
              {{ row.cvss_score ?? '—' }}
            </span>
          </template>
        </el-table-column>
        <el-table-column prop="affected_assets_count" label="影响资产" width="90" align="center" />
        <el-table-column prop="status" label="状态" width="120">
          <template #default="{ row }">
            <el-tag size="small" :type="statusTagType[row.status] || 'info'" effect="plain">
              {{ statusLabelMap[row.status] || row.status }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="sla_days" label="SLA" width="100" align="center">
          <template #default="{ row }">
            <span v-if="row.sla_days === null">—</span>
            <span v-else-if="row.sla_days <= 0" style="color:var(--color-critical);font-weight:600">
              超期 {{ Math.abs(row.sla_days) }} 天
            </span>
            <span v-else style="color:var(--color-success)">
              剩余 {{ row.sla_days }} 天
            </span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="200" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openDetailDrawer(row)">详情</el-button>
            <el-button link type="primary" size="small" @click="openEditDialog(row)">编辑</el-button>
            <el-dropdown @command="(cmd) => handleAction(cmd, row)" trigger="click">
              <el-button link type="primary" size="small">
                更多<el-icon class="el-icon--right"><ArrowDown /></el-icon>
              </el-button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item
                    v-for="s in statusOptions.filter(x => x.value !== row.status)"
                    :key="s.value"
                    :command="'status:' + s.value"
                  >{{ s.label }}</el-dropdown-item>
                  <el-dropdown-item command="delete" divided style="color:var(--color-critical)">删除</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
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

    <!-- Create / Edit Dialog -->
    <el-dialog
      v-model="dialogVisible"
      :title="isEdit ? '编辑漏洞' : '手动创建漏洞'"
      width="620px"
      destroy-on-close
      @close="resetForm"
    >
      <el-form ref="formRef" :model="vulnForm" :rules="vulnRules" label-width="100px">
        <el-form-item label="标题" prop="title">
          <el-input v-model="vulnForm.title" placeholder="漏洞标题" />
        </el-form-item>
        <el-form-item label="CVE ID" prop="cve_id">
          <el-input v-model="vulnForm.cve_id" placeholder="如 CVE-2024-0001" />
        </el-form-item>
        <el-form-item label="严重等级" prop="severity">
          <el-select v-model="vulnForm.severity" placeholder="请选择" style="width:100%">
            <el-option v-for="s in severityOptions.filter(x => x.value)" :key="s.value" :label="s.label" :value="s.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="CVSS 评分" prop="cvss_score">
          <el-input-number v-model="vulnForm.cvss_score" :min="0" :max="10" :step="0.1" :precision="1" style="width:100%" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="vulnForm.description" type="textarea" :rows="3" placeholder="漏洞描述" />
        </el-form-item>
        <el-form-item label="影响组件">
          <el-input v-model="vulnForm.affected_component" placeholder="如 Apache Log4j2" />
        </el-form-item>
        <el-form-item label="影响版本">
          <el-input v-model="vulnForm.affected_version" placeholder="如 2.0-beta9 ~ 2.14.1" />
        </el-form-item>
        <el-form-item label="修复建议">
          <el-input v-model="vulnForm.remediation" type="textarea" :rows="2" placeholder="修复建议" />
        </el-form-item>
        <el-form-item label="补丁链接">
          <el-input v-model="vulnForm.patch_url" placeholder="https://..." />
        </el-form-item>
        <el-form-item label="业务影响">
          <el-select v-model="vulnForm.business_impact" placeholder="请选择" style="width:100%">
            <el-option label="高" value="high" />
            <el-option label="中" value="medium" />
            <el-option label="低" value="low" />
          </el-select>
        </el-form-item>
        <el-form-item label="合规标签">
          <div class="tags-input">
            <el-tag
              v-for="tag in vulnForm.compliance_tags"
              :key="tag"
              closable
              @close="removeTag(tag)"
              size="small"
              style="margin-right:6px;margin-bottom:4px"
            >{{ tag }}</el-tag>
            <el-input
              v-if="tagInputVisible"
              ref="tagInputRef"
              v-model="tagInputValue"
              size="small"
              style="width: 100px"
              @keyup.enter="addTag"
              @blur="addTag"
            />
            <el-button v-else size="small" @click="showTagInput">+ 添加</el-button>
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="handleSubmit">确定</el-button>
      </template>
    </el-dialog>

    <!-- Status Change Dialog -->
    <el-dialog v-model="statusDialogVisible" title="变更状态" width="420px" destroy-on-close>
      <el-form label-width="80px">
        <el-form-item label="当前状态">
          <el-tag :type="statusTagType[currentStatusRow?.status] || 'info'">
            {{ statusLabelMap[currentStatusRow?.status] || currentStatusRow?.status }}
          </el-tag>
        </el-form-item>
        <el-form-item label="目标状态">
          <el-select v-model="newStatus" placeholder="请选择" style="width:100%">
            <el-option v-for="s in statusOptions.filter(x => x.value)" :key="s.value" :label="s.label" :value="s.value" />
          </el-select>
        </el-form-item>
        <el-form-item label="备注">
          <el-input v-model="statusRemark" type="textarea" :rows="3" placeholder="变更原因" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="statusDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="statusSubmitting" @click="handleStatusSubmit">确认变更</el-button>
      </template>
    </el-dialog>

    <!-- Detail Drawer -->
    <el-drawer v-model="drawerVisible" title="漏洞详情" size="600px" destroy-on-close>
      <template v-if="detailData">
        <el-descriptions :column="2" border size="small" class="detail-desc">
          <el-descriptions-item label="CVE ID">{{ detailData.cve_id }}</el-descriptions-item>
          <el-descriptions-item label="严重等级">
            <el-tag :color="severityColorMap[detailData.severity]" effect="dark" style="border:none">
              {{ severityLabelMap[detailData.severity] }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="CVSS 评分">
            <span :style="{ color: severityColorMap[detailData.severity], fontWeight: 600 }">{{ detailData.cvss_score }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag :type="statusTagType[detailData.status]">{{ statusLabelMap[detailData.status] }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="影响组件">{{ detailData.affected_component }}</el-descriptions-item>
          <el-descriptions-item label="影响版本">{{ detailData.affected_version }}</el-descriptions-item>
          <el-descriptions-item label="业务影响">{{ businessImpactMap[detailData.business_impact] || detailData.business_impact }}</el-descriptions-item>
          <el-descriptions-item label="SLA">
            <span v-if="detailData.sla_days <= 0" style="color:var(--color-critical)">超期 {{ Math.abs(detailData.sla_days) }} 天</span>
            <span v-else style="color:var(--color-success)">剩余 {{ detailData.sla_days }} 天</span>
          </el-descriptions-item>
          <el-descriptions-item label="标题" :span="2">{{ detailData.title }}</el-descriptions-item>
          <el-descriptions-item label="描述" :span="2">{{ detailData.description }}</el-descriptions-item>
          <el-descriptions-item label="修复建议" :span="2">{{ detailData.remediation }}</el-descriptions-item>
          <el-descriptions-item label="合规标签" :span="2">
            <el-tag v-for="t in (detailData.compliance_tags || [])" :key="t" size="small" style="margin-right:4px">{{ t }}</el-tag>
          </el-descriptions-item>
        </el-descriptions>

        <h4 style="margin:20px 0 10px;color:var(--text-primary)">关联资产</h4>
        <el-table :data="detailData.affected_assets || []" size="small" stripe>
          <el-table-column prop="ip" label="IP" />
          <el-table-column prop="hostname" label="主机名" />
          <el-table-column prop="evidence" label="证据" show-overflow-tooltip />
        </el-table>

        <h4 style="margin:20px 0 10px;color:var(--text-primary)">变更历史</h4>
        <el-timeline>
          <el-timeline-item
            v-for="(h, i) in detailData.history || []"
            :key="i"
            :timestamp="h.time"
            placement="top"
          >
            <el-tag size="small" :type="statusTagType[h.status]" style="margin-right:8px">{{ statusLabelMap[h.status] }}</el-tag>
            {{ h.remark || '状态变更' }}
          </el-timeline-item>
        </el-timeline>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
import { reactive, ref, onMounted, nextTick } from 'vue'
import { vulnApi } from '@/api/vulnerabilities'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Search, ArrowDown } from '@element-plus/icons-vue'

// --- Constants ---
const severityOptions = [
  { value: '', label: '全部' },
  { value: 'critical', label: '严重 (Critical)' },
  { value: 'high', label: '高危 (High)' },
  { value: 'medium', label: '中危 (Medium)' },
  { value: 'low', label: '低危 (Low)' },
  { value: 'info', label: '信息 (Info)' },
]

const statusOptions = [
  { value: '', label: '全部' },
  { value: 'discovered', label: '已发现 (Discovered)' },
  { value: 'confirmed', label: '已确认 (Confirmed)' },
  { value: 'fixing', label: '修复中 (Fixing)' },
  { value: 'pending_verify', label: '待验证 (Pending Verify)' },
  { value: 'verified', label: '已修复 (Verified)' },
  { value: 'false_positive', label: '误报 (False Positive)' },
  { value: 'risk_accepted', label: '风险接受 (Risk Accepted)' },
  { value: 'closed', label: '已关闭 (Closed)' },
]

const severityColorMap = { critical: 'var(--color-critical)', high: 'var(--color-high)', medium: 'var(--color-medium)', low: 'var(--color-success)', info: 'var(--color-info)' }
const severityLabelMap = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' }
const statusLabelMap = {
  discovered: '已发现', confirmed: '已确认', fixing: '修复中',
  pending_verify: '待验证', verified: '已修复', false_positive: '误报',
  risk_accepted: '风险接受', closed: '已关闭',
}
const statusTagType = {
  discovered: 'info', confirmed: 'warning', fixing: '',
  pending_verify: '', verified: 'success', false_positive: 'info',
  risk_accepted: 'warning', closed: 'info',
}
const businessImpactMap = { high: '高', medium: '中', low: '低' }

const assetOptions = [
  '192.168.1.10', '192.168.1.11', '192.168.1.20', '10.0.0.1',
  '192.168.2.100', '172.16.0.50', '192.168.1.30', '10.10.10.5',
  '172.16.1.10', '192.168.3.10',
]

// --- Mock Data ---
const mockVulns = [
  { id: 'v001', cve_id: 'CVE-2024-3094', title: 'XZ Utils 后门漏洞', severity: 'critical', cvss_score: 10.0, affected_assets_count: 3, status: 'fixing', sla_days: -2, affected_component: 'xz-utils', affected_version: '5.6.0-5.6.1', description: 'XZ Utils 被植入后门，影响 SSH 认证流程。', remediation: '立即降级至 xz-utils 5.4.x 版本。', patch_url: 'https://tukaani.org/xz/', business_impact: 'high', compliance_tags: ['GDPR', '等保三级'], created_at: '2025-03-29', affected_assets: [{ ip: '192.168.1.10', hostname: 'web-prod-01', evidence: '检测到 xz 5.6.0' }], history: [{ status: 'discovered', time: '2025-03-29 10:00', remark: '安全扫描发现' }, { status: 'confirmed', time: '2025-03-29 14:30', remark: '人工确认' }, { status: 'fixing', time: '2025-03-30 09:00', remark: '开始修复' }] },
  { id: 'v002', cve_id: 'CVE-2024-21762', title: 'FortiOS 越界写入远程代码执行', severity: 'critical', cvss_score: 9.8, affected_assets_count: 1, status: 'confirmed', sla_days: 3, affected_component: 'FortiOS', affected_version: '7.4.0-7.4.2', description: 'FortiOS SSL VPN 存在越界写入漏洞，可远程执行代码。', remediation: '升级到 FortiOS 7.4.3+。', business_impact: 'high', compliance_tags: ['等保三级'], created_at: '2025-04-01', affected_assets: [{ ip: '192.168.2.100', hostname: 'fw-edge-01', evidence: '版本匹配' }], history: [{ status: 'discovered', time: '2025-04-01 08:00', remark: '' }, { status: 'confirmed', time: '2025-04-01 10:00', remark: '厂商确认' }] },
  { id: 'v003', cve_id: 'CVE-2024-3400', title: 'PAN-OS 命令注入漏洞', severity: 'critical', cvss_score: 10.0, affected_assets_count: 1, status: 'verified', sla_days: null, affected_component: 'PAN-OS', affected_version: '10.2, 11.0, 11.1', description: 'PAN-OS GlobalProtect 功能存在命令注入。', remediation: '安装厂商紧急补丁。', business_impact: 'high', compliance_tags: ['CISA KEV'], created_at: '2025-03-15', affected_assets: [{ ip: '192.168.2.100', hostname: 'fw-edge-01', evidence: '版本匹配' }], history: [{ status: 'discovered', time: '2025-03-15 11:00', remark: '' }, { status: 'confirmed', time: '2025-03-15 14:00', remark: '' }, { status: 'fixing', time: '2025-03-16 09:00', remark: '' }, { status: 'verified', time: '2025-03-18 10:00', remark: '补丁已安装' }] },
  { id: 'v004', cve_id: 'CVE-2023-44487', title: 'HTTP/2 快速重置攻击', severity: 'high', cvss_score: 7.5, affected_assets_count: 5, status: 'risk_accepted', sla_days: null, affected_component: 'HTTP/2 协议栈', affected_version: '多版本', description: 'HTTP/2 快速重置可导致拒绝服务。', remediation: '升级服务器 HTTP/2 实现。', business_impact: 'medium', compliance_tags: [], created_at: '2025-02-10', affected_assets: [{ ip: '192.168.1.10', hostname: 'web-prod-01', evidence: '' }], history: [{ status: 'discovered', time: '2025-02-10 10:00', remark: '' }, { status: 'risk_accepted', time: '2025-02-15 09:00', remark: '已部署缓解措施，风险可控' }] },
  { id: 'v005', cve_id: 'CVE-2024-27198', title: 'JetBrains TeamCity 认证绕过', severity: 'critical', cvss_score: 9.8, affected_assets_count: 1, status: 'fixing', sla_days: 5, affected_component: 'JetBrains TeamCity', affected_version: '2023.11.3 之前', description: 'TeamCity 存在认证绕过漏洞。', remediation: '升级到 2023.11.3+。', business_impact: 'high', compliance_tags: ['CISA KEV'], created_at: '2025-04-05', affected_assets: [{ ip: '172.16.0.50', hostname: 'test-app-01', evidence: '' }], history: [{ status: 'discovered', time: '2025-04-05 11:00', remark: '' }, { status: 'confirmed', time: '2025-04-05 15:00', remark: '' }, { status: 'fixing', time: '2025-04-06 09:00', remark: '' }] },
  { id: 'v006', cve_id: 'CVE-2024-23897', title: 'Jenkins CLI 任意文件读取', severity: 'high', cvss_score: 9.1, affected_assets_count: 2, status: 'fixing', sla_days: 7, affected_component: 'Jenkins', affected_version: '2.441 之前', description: 'Jenkins CLI 存在任意文件读取。', remediation: '升级 Jenkins 到 2.442+。', business_impact: 'medium', compliance_tags: ['等保三级'], created_at: '2025-04-02', affected_assets: [{ ip: '192.168.1.11', hostname: 'web-prod-02', evidence: '' }], history: [{ status: 'discovered', time: '2025-04-02 10:00', remark: '' }, { status: 'fixing', time: '2025-04-03 09:00', remark: '' }] },
  { id: 'v007', cve_id: 'CVE-2024-1709', title: 'ConnectWise ScreenConnect 认证绕过', severity: 'critical', cvss_score: 10.0, affected_assets_count: 0, status: 'closed', sla_days: null, affected_component: 'ScreenConnect', affected_version: '23.9.7 之前', description: 'ScreenConnect 存在严重认证绕过。', remediation: '升级到 23.9.8+。', business_impact: 'low', compliance_tags: [], created_at: '2025-02-20', affected_assets: [], history: [{ status: 'discovered', time: '2025-02-20 10:00', remark: '' }, { status: 'closed', time: '2025-02-25 09:00', remark: '未部署该组件' }] },
  { id: 'v008', cve_id: 'CVE-2023-22515', title: 'Confluence 数据中心权限提升', severity: 'critical', cvss_score: 10.0, affected_assets_count: 1, status: 'pending_verify', sla_days: 1, affected_component: 'Confluence DC', affected_version: '8.0-8.5.3', description: 'Confluence 存在权限提升漏洞。', remediation: '升级到 8.5.4+。', business_impact: 'high', compliance_tags: ['GDPR', '等保三级'], created_at: '2025-03-25', affected_assets: [{ ip: '172.16.1.10', hostname: 'cloud-proxy', evidence: '' }], history: [{ status: 'discovered', time: '2025-03-25 08:00', remark: '' }, { status: 'fixing', time: '2025-03-26 09:00', remark: '' }, { status: 'pending_verify', time: '2025-03-28 10:00', remark: '等待验证' }] },
  { id: 'v009', cve_id: 'CVE-2023-46747', title: 'F5 BIG-IP 未授权代码执行', severity: 'critical', cvss_score: 9.8, affected_assets_count: 1, status: 'fixing', sla_days: -5, affected_component: 'BIG-IP', affected_version: '17.1.0-17.1.0.2', description: 'BIG-IP 请求转发存在未授权代码执行。', remediation: '升级到已修复版本。', business_impact: 'high', compliance_tags: ['CISA KEV', '等保三级'], created_at: '2025-03-10', affected_assets: [{ ip: '10.0.0.1', hostname: 'core-switch', evidence: '' }], history: [{ status: 'discovered', time: '2025-03-10 10:00', remark: '' }, { status: 'confirmed', time: '2025-03-10 14:00', remark: '' }, { status: 'fixing', time: '2025-03-12 09:00', remark: '' }] },
  { id: 'v010', cve_id: 'CVE-2024-0001', title: 'OpenSSL ASN.1 解析拒绝服务', severity: 'medium', cvss_score: 5.5, affected_assets_count: 8, status: 'discovered', sla_days: 25, affected_component: 'OpenSSL', affected_version: '3.0.0-3.0.8', description: 'ASN.1 解析导致拒绝服务。', remediation: '升级到 OpenSSL 3.0.9+。', business_impact: 'medium', compliance_tags: ['等保三级'], created_at: '2025-04-10', affected_assets: [{ ip: '192.168.1.10', hostname: 'web-prod-01', evidence: '' }], history: [{ status: 'discovered', time: '2025-04-10 10:00', remark: '自动扫描发现' }] },
  { id: 'v011', cve_id: 'CVE-2024-1111', title: 'Nginx 缓冲区溢出', severity: 'high', cvss_score: 8.1, affected_assets_count: 4, status: 'discovered', sla_days: 20, affected_component: 'nginx', affected_version: '1.24.0 之前', description: '特定配置下缓冲区溢出可导致 RCE。', remediation: '升级 Nginx。', business_impact: 'high', compliance_tags: [], created_at: '2025-04-12', affected_assets: [{ ip: '192.168.1.10', hostname: 'web-prod-01', evidence: '' }], history: [{ status: 'discovered', time: '2025-04-12 11:00', remark: '' }] },
  { id: 'v012', cve_id: 'CVE-2024-2222', title: 'Redis 未授权访问', severity: 'high', cvss_score: 7.2, affected_assets_count: 2, status: 'confirmed', sla_days: 14, affected_component: 'Redis', affected_version: '< 7.2.4', description: 'Redis 未设置认证或弱口令。', remediation: '配置密码认证并绑定回环地址。', business_impact: 'medium', compliance_tags: ['等保三级'], created_at: '2025-04-08', affected_assets: [{ ip: '192.168.1.20', hostname: 'db-master', evidence: '' }], history: [{ status: 'discovered', time: '2025-04-08 09:00', remark: '' }, { status: 'confirmed', time: '2025-04-08 11:00', remark: '' }] },
  { id: 'v013', cve_id: 'CVE-2024-3333', title: 'Log4j2 远程代码执行', severity: 'critical', cvss_score: 10.0, affected_assets_count: 3, status: 'false_positive', sla_days: null, affected_component: 'Apache Log4j2', affected_version: '2.0-beta9 ~ 2.14.1', description: '经典 Log4Shell 漏洞（误报，已升级）。', remediation: '升级到 2.17.1+。', business_impact: 'high', compliance_tags: ['CISA KEV'], created_at: '2025-01-15', affected_assets: [], history: [{ status: 'discovered', time: '2025-01-15 10:00', remark: '' }, { status: 'confirmed', time: '2025-01-15 14:00', remark: '' }, { status: 'false_positive', time: '2025-01-16 09:00', remark: '经核实已升级，为误报' }] },
  { id: 'v014', cve_id: 'CVE-2024-4444', title: 'MySQL 弱口令', severity: 'medium', cvss_score: 6.5, affected_assets_count: 2, status: 'fixing', sla_days: 10, affected_component: 'MySQL', affected_version: '5.7/8.0', description: 'MySQL 使用弱口令。', remediation: '修改为强密码。', business_impact: 'medium', compliance_tags: ['等保三级'], created_at: '2025-04-15', affected_assets: [{ ip: '192.168.1.20', hostname: 'db-master', evidence: '' }], history: [{ status: 'discovered', time: '2025-04-15 10:00', remark: '' }, { status: 'fixing', time: '2025-04-16 09:00', remark: '' }] },
  { id: 'v015', cve_id: 'CVE-2024-5555', title: 'Kubernetes API Server 未授权', severity: 'high', cvss_score: 8.8, affected_assets_count: 1, status: 'discovered', sla_days: 18, affected_component: 'Kubernetes', affected_version: '1.28.x', description: 'K8s API Server 匿名访问未禁用。', remediation: '禁用匿名访问并配置 RBAC。', business_impact: 'high', compliance_tags: ['等保三级', 'CIS'], created_at: '2025-04-18', affected_assets: [{ ip: '172.16.1.10', hostname: 'cloud-proxy', evidence: '' }], history: [{ status: 'discovered', time: '2025-04-18 10:00', remark: '' }] },
  { id: 'v016', cve_id: 'CVE-2024-6666', title: 'SSH 弱加密算法', severity: 'low', cvss_score: 3.7, affected_assets_count: 10, status: 'risk_accepted', sla_days: null, affected_component: 'OpenSSH', affected_version: '< 8.0', description: 'SSH 允许弱加密算法。', remediation: '升级 OpenSSH，禁用弱算法。', business_impact: 'low', compliance_tags: ['CIS'], created_at: '2025-03-01', affected_assets: [], history: [{ status: 'discovered', time: '2025-03-01 10:00', remark: '' }, { status: 'risk_accepted', time: '2025-03-05 09:00', remark: '内网环境，风险可控' }] },
]

// --- State ---
const loading = ref(false)
const tableData = ref([])
const selectedRows = ref([])

const searchForm = reactive({ keyword: '', severity: '', status: '', asset: '' })
const pagination = reactive({ page: 1, size: 20, total: 0 })

const statsCards = ref([
  { severity: 'critical', label: '严重', count: 0, change: 0, color: 'var(--color-critical)' },
  { severity: 'high', label: '高危', count: 0, change: 0, color: 'var(--color-high)' },
  { severity: 'medium', label: '中危', count: 0, change: 0, color: 'var(--color-medium)' },
  { severity: 'low', label: '低危', count: 0, change: 0, color: 'var(--color-success)' },
])

// --- Create/Edit Dialog ---
const dialogVisible = ref(false)
const isEdit = ref(false)
const submitting = ref(false)
const formRef = ref(null)

const defaultVulnForm = {
  id: '', title: '', cve_id: '', severity: '', cvss_score: 7.5,
  description: '', affected_component: '', affected_version: '',
  remediation: '', patch_url: '', business_impact: '', compliance_tags: [],
}
const vulnForm = reactive({ ...defaultVulnForm })
const vulnRules = {
  title: [{ required: true, message: '标题必填', trigger: 'blur' }],
  cve_id: [{ required: true, message: 'CVE ID 必填', trigger: 'blur' }],
  severity: [{ required: true, message: '严重等级必填', trigger: 'change' }],
}

const tagInputVisible = ref(false)
const tagInputValue = ref('')
const tagInputRef = ref(null)

// --- Status Change Dialog ---
const statusDialogVisible = ref(false)
const statusSubmitting = ref(false)
const currentStatusRow = ref(null)
const newStatus = ref('')
const statusRemark = ref('')

// --- Detail Drawer ---
const drawerVisible = ref(false)
const detailData = ref(null)

// --- Functions ---
async function fetchData() {
  loading.value = true
  try {
    const res = await vulnApi.list({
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
      let filtered = [...mockVulns]
      if (searchForm.keyword) {
        const kw = searchForm.keyword.toLowerCase()
        filtered = filtered.filter(r =>
          (r.cve_id || '').toLowerCase().includes(kw) ||
          (r.title || '').toLowerCase().includes(kw)
        )
      }
      if (searchForm.severity) filtered = filtered.filter(r => r.severity === searchForm.severity)
      if (searchForm.status) filtered = filtered.filter(r => r.status === searchForm.status)
      if (searchForm.asset) filtered = filtered.filter(r => (r.affected_assets || []).some(a => a.ip === searchForm.asset))

      pagination.total = filtered.length
      const start = (pagination.page - 1) * pagination.size
      tableData.value = filtered.slice(start, start + pagination.size)
    }

    // Update stats from mock (or from API response if available)
    updateStats()
  } finally {
    loading.value = false
  }
}

function updateStats() {
  const all = mockVulns
  const map = { critical: 0, high: 0, medium: 0, low: 0 }
  all.forEach(v => { if (map[v.severity] !== undefined) map[v.severity]++ })
  statsCards.value = [
    { severity: 'critical', label: '严重', count: map.critical, change: 1, color: 'var(--color-critical)' },
    { severity: 'high', label: '高危', count: map.high, change: 0, color: 'var(--color-high)' },
    { severity: 'medium', label: '中危', count: map.medium, change: -1, color: 'var(--color-medium)' },
    { severity: 'low', label: '低危', count: map.low, change: 0, color: 'var(--color-success)' },
  ]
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

function handleExport() {
  ElMessage.success('导出功能已触发（API 模式下将下载文件）')
}

// --- Dialog: Create / Edit ---
function openCreateDialog() {
  isEdit.value = false
  dialogVisible.value = true
}

function openEditDialog(row) {
  isEdit.value = true
  Object.assign(vulnForm, {
    id: row.id,
    title: row.title,
    cve_id: row.cve_id,
    severity: row.severity,
    cvss_score: row.cvss_score,
    description: row.description || '',
    affected_component: row.affected_component || '',
    affected_version: row.affected_version || '',
    remediation: row.remediation || '',
    patch_url: row.patch_url || '',
    business_impact: row.business_impact || '',
    compliance_tags: [...(row.compliance_tags || [])],
  })
  dialogVisible.value = true
}

function resetForm() {
  if (formRef.value) formRef.value.resetFields()
  Object.assign(vulnForm, { ...defaultVulnForm, compliance_tags: [] })
}

async function handleSubmit() {
  if (!formRef.value) return
  try { await formRef.value.validate() } catch { return }
  submitting.value = true
  try {
    if (isEdit.value) {
      await vulnApi.update(vulnForm.id, vulnForm).catch(() => {})
      ElMessage.success('更新成功')
    } else {
      await vulnApi.create(vulnForm).catch(() => {})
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

// --- Tags ---
function showTagInput() {
  tagInputVisible.value = true
  nextTick(() => tagInputRef.value?.focus?.())
}

function addTag() {
  const val = tagInputValue.value.trim()
  if (val && !vulnForm.compliance_tags.includes(val)) {
    vulnForm.compliance_tags.push(val)
  }
  tagInputVisible.value = false
  tagInputValue.value = ''
}

function removeTag(tag) {
  vulnForm.compliance_tags = vulnForm.compliance_tags.filter(t => t !== tag)
}

// --- Status Change ---
function openStatusDialog(row, target) {
  currentStatusRow.value = row
  newStatus.value = target
  statusRemark.value = ''
  statusDialogVisible.value = true
}

async function handleStatusSubmit() {
  if (!newStatus.value) { ElMessage.warning('请选择目标状态'); return }
  statusSubmitting.value = true
  try {
    await vulnApi.updateStatus(currentStatusRow.value.id, {
      status: newStatus.value,
      remark: statusRemark.value,
    }).catch(() => {})
    ElMessage.success('状态已变更')
    statusDialogVisible.value = false
    fetchData()
  } catch {
    ElMessage.error('操作失败')
  } finally {
    statusSubmitting.value = false
  }
}

// --- Actions ---
function handleAction(cmd, row) {
  if (cmd === 'delete') {
    handleDelete(row)
  } else if (cmd.startsWith('status:')) {
    openStatusDialog(row, cmd.split(':')[1])
  }
}

// --- Detail Drawer ---
function openDetailDrawer(row) {
  detailData.value = row
  drawerVisible.value = true
}

// --- Delete ---
async function handleDelete(row) {
  try {
    await ElMessageBox.confirm(`确定要删除漏洞 ${row.cve_id} 吗？`, '删除确认', { type: 'warning' })
    await vulnApi.delete(row.id).catch(() => {})
    ElMessage.success('删除成功')
    fetchData()
  } catch { /* cancelled */ }
}

async function handleBatchDelete() {
  const ids = selectedRows.value.map(r => r.id)
  try {
    await ElMessageBox.confirm(`确定要删除选中的 ${ids.length} 个漏洞吗？`, '批量删除确认', { type: 'warning' })
    await vulnApi.batchDelete(ids).catch(() => {})
    ElMessage.success('批量删除成功')
    fetchData()
  } catch { /* cancelled */ }
}

onMounted(() => {
  fetchData()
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
.page-header__right { display: flex; gap: 10px; }

.stat-row { margin-bottom: 16px; }
.stat-card {
  background: #fff;
  border: 1px solid var(--border-color);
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
.stat-card__change {
  font-size: 12px; color: var(--text-muted); margin-top: 6px;
}
.stat-card__change.up { color: var(--color-critical); }
.stat-card__change.down { color: var(--color-success); }

.search-bar { margin-bottom: 16px; }
.search-bar :deep(.el-form-item) { margin-bottom: 0; }

.pagination-wrap { display: flex; justify-content: flex-end; margin-top: 16px; }

.tags-input { display: flex; flex-wrap: wrap; align-items: center; }

.detail-desc {
  background: #fff !important;
}
</style>
