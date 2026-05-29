<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">🔧 修复建议</h2>
        <p class="page-header__subtitle">管理漏洞修复建议与验证状态</p>
      </div>
      <div class="page-header__right">
        <el-button type="primary" :icon="Plus" @click="openDialog(null)">添加建议</el-button>
      </div>
    </div>

    <!-- Filters -->
    <div class="card filter-bar">
      <el-input v-model="filterVulnType" placeholder="漏洞类型" clearable style="width: 200px" :prefix-icon="Search" />
      <el-select v-model="filterSeverity" placeholder="严重等级" clearable style="width: 140px; margin-left: 12px">
        <el-option label="全部" value="" />
        <el-option label="严重" value="严重" />
        <el-option label="高危" value="高危" />
        <el-option label="中危" value="中危" />
        <el-option label="低危" value="低危" />
      </el-select>
      <el-select v-model="filterVerifyStatus" placeholder="验证状态" clearable style="width: 140px; margin-left: 12px">
        <el-option label="全部" value="" />
        <el-option label="未验证" value="未验证" />
        <el-option label="已验证" value="已验证" />
        <el-option label="已废弃" value="已废弃" />
      </el-select>
    </div>

    <!-- Table -->
    <div class="card">
      <el-table :data="filteredRemediations" stripe style="width: 100%" empty-text="暂无修复建议">
        <el-table-column prop="title" label="标题" min-width="220" show-overflow-tooltip />
        <el-table-column prop="vulnType" label="漏洞类型" width="150" />
        <el-table-column label="严重等级" width="100">
          <template #default="{ row }">
            <el-tag :type="severityType(row.severity)" size="small" effect="dark">{{ row.severity }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="component" label="适用组件" width="160" show-overflow-tooltip />
        <el-table-column label="验证状态" width="100">
          <template #default="{ row }">
            <el-tag :type="verifyType(row.verifyStatus)" size="small">{{ row.verifyStatus }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="240" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openDrawer(row)">查看</el-button>
            <el-button link type="warning" size="small" @click="openDialog(row)">编辑</el-button>
            <el-button link type="success" size="small" :disabled="row.verifyStatus === '已验证' || row.verifyStatus === '已废弃'" @click="handleVerify(row)">✓ 验证</el-button>
            <el-button link type="info" size="small" :disabled="row.verifyStatus === '已废弃'" @click="handleDeprecate(row)">废弃</el-button>
            <el-button link type="danger" size="small" @click="handleDelete(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- Add / Edit Dialog -->
    <el-dialog v-model="dialogVisible" :title="editingRow ? '编辑建议' : '添加建议'" width="560px" destroy-on-close>
      <el-form :model="form" label-width="90px" label-position="right">
        <el-form-item label="标题" required>
          <el-input v-model="form.title" placeholder="请输入建议标题" />
        </el-form-item>
        <el-form-item label="漏洞类型">
          <el-input v-model="form.vulnType" placeholder="如：SQL注入、XSS、RCE" />
        </el-form-item>
        <el-form-item label="适用组件">
          <el-input v-model="form.component" placeholder="如：登录模块、文件上传服务" />
        </el-form-item>
        <el-form-item label="严重等级">
          <el-select v-model="form.severity" placeholder="选择等级" style="width: 100%">
            <el-option label="严重" value="严重" />
            <el-option label="高危" value="高危" />
            <el-option label="中危" value="中危" />
            <el-option label="低危" value="低危" />
          </el-select>
        </el-form-item>
        <el-form-item label="修复步骤">
          <el-input v-model="form.steps" type="textarea" :rows="4" placeholder="请输入修复步骤" />
        </el-form-item>
        <el-form-item label="参考链接">
          <el-input v-model="form.reference" placeholder="https://..." />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" @click="handleSave">确认</el-button>
      </template>
    </el-dialog>

    <!-- Detail Drawer -->
    <el-drawer v-model="drawerVisible" title="修复建议详情" size="520px" destroy-on-close>
      <template v-if="drawerRow">
        <el-descriptions :column="1" border>
          <el-descriptions-item label="标题">{{ drawerRow.title }}</el-descriptions-item>
          <el-descriptions-item label="漏洞类型">{{ drawerRow.vulnType }}</el-descriptions-item>
          <el-descriptions-item label="严重等级">
            <el-tag :type="severityType(drawerRow.severity)" size="small" effect="dark">{{ drawerRow.severity }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="适用组件">{{ drawerRow.component }}</el-descriptions-item>
          <el-descriptions-item label="验证状态">
            <el-tag :type="verifyType(drawerRow.verifyStatus)" size="small">{{ drawerRow.verifyStatus }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="参考链接">
            <a v-if="drawerRow.reference" :href="drawerRow.reference" target="_blank" style="color: #409eff">{{ drawerRow.reference }}</a>
            <span v-else style="color: var(--text-secondary)">无</span>
          </el-descriptions-item>
        </el-descriptions>

        <h4 style="margin: 20px 0 12px; color: var(--text-primary)">修复步骤</h4>
        <div style="color: var(--text-secondary); line-height: 1.8; white-space: pre-wrap;">{{ drawerRow.steps }}</div>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Search } from '@element-plus/icons-vue'

const severityType = (s) => ({ '严重': 'danger', '高危': 'warning', '中危': '', '低危': 'info' }[s] || 'info')
const verifyType = (s) => ({ '未验证': 'warning', '已验证': 'success', '已废弃': 'info' }[s] || 'info')

const mockRemediations = ref([
  { id: 1, title: '使用参数化查询替代字符串拼接', vulnType: 'SQL注入', severity: '严重', component: '登录模块 / 搜索接口', verifyStatus: '已验证', steps: '1. 将所有SQL拼接改为PreparedStatement\n2. 使用ORM框架进行数据库操作\n3. 对用户输入进行白名单校验', reference: 'https://owasp.org/www-community/attacks/SQL_Injection' },
  { id: 2, title: '对所有用户输入进行HTML转义', vulnType: 'XSS', severity: '高危', component: '用户中心 / 评论模块', verifyStatus: '未验证', steps: '1. 前端使用DOMPurify库进行输入过滤\n2. 后端设置Content-Security-Policy头\n3. 对输出进行编码转义处理', reference: 'https://owasp.org/www-community/attacks/xss/' },
  { id: 3, title: '限制文件上传类型与大小', vulnType: 'RCE', severity: '严重', component: '文件上传服务', verifyStatus: '处理中', steps: '1. 白名单限制允许的文件扩展名\n2. 限制上传文件大小不超过5MB\n3. 上传文件存储到非Web可访问目录', reference: '' },
  { id: 4, title: '配置SSRF白名单过滤', vulnType: 'SSRF', severity: '高危', component: 'API网关 / 代理服务', verifyStatus: '未验证', steps: '1. 对请求URL进行白名单校验\n2. 禁止访问内网IP地址段\n3. 限制协议为http/https', reference: 'https://owasp.org/www-community/attacks/Server_Side_Request_Forgery' },
  { id: 5, title: '升级Log4j至安全版本', vulnType: 'RCE', severity: '严重', component: '日志服务', verifyStatus: '已验证', steps: '1. 升级log4j-core至2.17.1+\n2. 检查所有依赖树确认无残留\n3. 配置JVM参数-Dlog4j2.formatMsgNoLookups=true', reference: 'https://logging.apache.org/log4j/2.x/security.html' },
  { id: 6, title: '启用CORS严格配置', vulnType: 'CSRF', severity: '中危', component: '前端应用 / API服务', verifyStatus: '已废弃', steps: '1. 配置Access-Control-Allow-Origin白名单\n2. 禁止使用通配符*\n3. 启用credentials支持', reference: '' },
  { id: 7, title: '实现RBAC权限校验中间件', vulnType: '权限绕过', severity: '高危', component: '权限控制模块', verifyStatus: '未验证', steps: '1. 设计角色-权限矩阵\n2. 实现中间件进行API级别鉴权\n3. 管理后台支持动态权限配置', reference: '' },
  { id: 8, title: '配置HTTPS与HSTS头', vulnType: '中间人攻击', severity: '中危', component: 'Web服务器 / Nginx', verifyStatus: '已验证', steps: '1. 申请并配置SSL证书\n2. 强制HTTPS重定向\n3. 添加Strict-Transport-Security头', reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security' },
])

const filterVulnType = ref('')
const filterSeverity = ref('')
const filterVerifyStatus = ref('')

const filteredRemediations = computed(() => {
  return mockRemediations.value.filter((r) => {
    const matchVuln = !filterVulnType.value || r.vulnType.toLowerCase().includes(filterVulnType.value.toLowerCase())
    const matchSev = !filterSeverity.value || r.severity === filterSeverity.value
    const matchVerify = !filterVerifyStatus.value || r.verifyStatus === filterVerifyStatus.value
    return matchVuln && matchSev && matchVerify
  })
})

// Dialog
const dialogVisible = ref(false)
const editingRow = ref(null)
const form = ref({ title: '', vulnType: '', component: '', severity: '中危', steps: '', reference: '' })

const openDialog = (row) => {
  editingRow.value = row
  if (row) {
    form.value = { title: row.title, vulnType: row.vulnType, component: row.component, severity: row.severity, steps: row.steps, reference: row.reference }
  } else {
    form.value = { title: '', vulnType: '', component: '', severity: '中危', steps: '', reference: '' }
  }
  dialogVisible.value = true
}

const handleSave = () => {
  if (!form.value.title) { ElMessage.warning('请输入建议标题'); return }
  if (editingRow.value) {
    Object.assign(editingRow.value, {
      title: form.value.title,
      vulnType: form.value.vulnType || '—',
      component: form.value.component || '—',
      severity: form.value.severity || '中危',
      steps: form.value.steps,
      reference: form.value.reference,
    })
    ElMessage.success('修改成功')
  } else {
    const id = Math.max(...mockRemediations.value.map((r) => r.id), 0) + 1
    mockRemediations.value.unshift({
      id,
      title: form.value.title,
      vulnType: form.value.vulnType || '—',
      component: form.value.component || '—',
      severity: form.value.severity || '中危',
      verifyStatus: '未验证',
      steps: form.value.steps,
      reference: form.value.reference,
    })
    ElMessage.success('添加成功')
  }
  dialogVisible.value = false
}

// Actions
const handleVerify = (row) => {
  ElMessageBox.confirm(`确认「${row.title}」验证通过？`, '确认验证').then(() => {
    row.verifyStatus = '已验证'
    ElMessage.success('已标记为已验证')
  }).catch(() => {})
}

const handleDeprecate = (row) => {
  ElMessageBox.confirm(`确认废弃「${row.title}」？`, '确认废弃', { type: 'warning' }).then(() => {
    row.verifyStatus = '已废弃'
    ElMessage.success('已标记为已废弃')
  }).catch(() => {})
}

const handleDelete = (row) => {
  ElMessageBox.confirm(`确定删除「${row.title}」？`, '确认删除', { type: 'warning' }).then(() => {
    const idx = mockRemediations.value.findIndex((r) => r.id === row.id)
    if (idx !== -1) mockRemediations.value.splice(idx, 1)
    ElMessage.success('已删除')
  }).catch(() => {})
}

// Drawer
const drawerVisible = ref(false)
const drawerRow = ref(null)

const openDrawer = (row) => {
  drawerRow.value = row
  drawerVisible.value = true
}
</script>

<style scoped>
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
.filter-bar {
  display: flex;
  align-items: center;
  margin-bottom: 16px;
  padding: 16px;
}
.card {
  background: var(--el-bg-color-overlay, #1a2332);
  border-radius: 8px;
  padding: 16px;
}
</style>
