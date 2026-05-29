<template>
  <div class="page-container">
    <!-- Page Header -->
    <div class="page-header">
      <div class="page-header__left">
        <h2 class="page-header__title">📋 工单管理</h2>
        <p class="page-header__subtitle">跟踪和管理安全工单的全生命周期</p>
      </div>
      <div class="page-header__right">
        <el-button type="primary" :icon="Plus" @click="openCreateDialog">创建工单</el-button>
      </div>
    </div>

    <!-- Filters -->
    <div class="card filter-bar">
      <el-select v-model="filterStatus" placeholder="状态筛选" clearable style="width: 160px">
        <el-option label="全部" value="" />
        <el-option label="待处理" value="待处理" />
        <el-option label="处理中" value="处理中" />
        <el-option label="已解决" value="已解决" />
        <el-option label="已关闭" value="已关闭" />
      </el-select>
      <el-input
        v-model="filterKeyword"
        placeholder="搜索编号、标题、负责人"
        clearable
        style="width: 280px; margin-left: 12px"
        :prefix-icon="Search"
      />
    </div>

    <!-- Table -->
    <div class="card">
      <el-table :data="filteredWorkorders" stripe style="width: 100%" empty-text="暂无工单数据">
        <el-table-column prop="id" label="工单编号" width="150" />
        <el-table-column prop="title" label="标题" min-width="200" show-overflow-tooltip />
        <el-table-column prop="vuln" label="关联漏洞" width="160" />
        <el-table-column prop="assignee" label="负责人" width="110" />
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small" effect="dark">{{ row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="优先级" width="90">
          <template #default="{ row }">
            <el-tag :type="priorityType(row.priority)" size="small">{{ row.priority }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="createdAt" label="创建时间" width="170" />
        <el-table-column label="操作" width="220" fixed="right">
          <template #default="{ row }">
            <el-button link type="primary" size="small" @click="openDrawer(row)">查看</el-button>
            <el-dropdown trigger="click" @command="(cmd) => changeStatus(row, cmd)">
              <el-button link type="warning" size="small">编辑状态</el-button>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item command="待处理" :disabled="row.status === '待处理'">待处理</el-dropdown-item>
                  <el-dropdown-item command="处理中" :disabled="row.status === '处理中'">处理中</el-dropdown-item>
                  <el-dropdown-item command="已解决" :disabled="row.status === '已解决'">已解决</el-dropdown-item>
                  <el-dropdown-item command="已关闭" :disabled="row.status === '已关闭'">已关闭</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
            <el-button link type="danger" size="small" @click="handleDelete(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </div>

    <!-- Create Dialog -->
    <el-dialog v-model="createDialogVisible" title="创建工单" width="560px" destroy-on-close>
      <el-form :model="createForm" label-width="90px" label-position="right">
        <el-form-item label="标题" required>
          <el-input v-model="createForm.title" placeholder="请输入工单标题" />
        </el-form-item>
        <el-form-item label="关联漏洞">
          <el-select v-model="createForm.vuln" placeholder="选择关联漏洞" clearable style="width: 100%">
            <el-option v-for="v in vulnOptions" :key="v" :label="v" :value="v" />
          </el-select>
        </el-form-item>
        <el-form-item label="负责人">
          <el-select v-model="createForm.assignee" placeholder="选择负责人" style="width: 100%">
            <el-option v-for="a in assigneeOptions" :key="a" :label="a" :value="a" />
          </el-select>
        </el-form-item>
        <el-form-item label="优先级">
          <el-select v-model="createForm.priority" placeholder="选择优先级" style="width: 100%">
            <el-option label="紧急" value="紧急" />
            <el-option label="高" value="高" />
            <el-option label="中" value="中" />
            <el-option label="低" value="低" />
          </el-select>
        </el-form-item>
        <el-form-item label="截止日期">
          <el-date-picker v-model="createForm.deadline" type="date" placeholder="选择日期" value-format="YYYY-MM-DD" style="width: 100%" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="createForm.description" type="textarea" :rows="4" placeholder="请输入工单描述" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="handleCreate">确认创建</el-button>
      </template>
    </el-dialog>

    <!-- Detail Drawer -->
    <el-drawer v-model="drawerVisible" title="工单详情" size="520px" destroy-on-close>
      <template v-if="drawerRow">
        <el-descriptions :column="1" border>
          <el-descriptions-item label="工单编号">{{ drawerRow.id }}</el-descriptions-item>
          <el-descriptions-item label="标题">{{ drawerRow.title }}</el-descriptions-item>
          <el-descriptions-item label="关联漏洞">{{ drawerRow.vuln }}</el-descriptions-item>
          <el-descriptions-item label="负责人">{{ drawerRow.assignee }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag :type="statusType(drawerRow.status)" size="small" effect="dark">{{ drawerRow.status }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="优先级">
            <el-tag :type="priorityType(drawerRow.priority)" size="small">{{ drawerRow.priority }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="创建时间">{{ drawerRow.createdAt }}</el-descriptions-item>
        </el-descriptions>

        <h4 style="margin: 20px 0 12px; color: var(--text-primary)">操作日志</h4>
        <el-timeline>
          <el-timeline-item
            v-for="(log, idx) in operationLogs"
            :key="idx"
            :timestamp="log.time"
            placement="top"
            :type="log.type"
          >
            <strong>{{ log.user }}</strong> {{ log.action }}
          </el-timeline-item>
        </el-timeline>
      </template>
    </el-drawer>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Search } from '@element-plus/icons-vue'

const statusType = (s) => ({ '待处理': 'warning', '处理中': '', '已解决': 'success', '已关闭': 'info' }[s] || 'info')
const priorityType = (p) => ({ '紧急': 'danger', '高': 'warning', '中': '', '低': 'info' }[p] || 'info')

const vulnOptions = ['CVE-2026-0012 SQL注入', 'CVE-2026-0035 XSS跨站', 'CVE-2026-0089 RCE远程执行', 'CVE-2026-0101 SSRF', 'CVE-2026-0144 权限绕过']
const assigneeOptions = ['张三', '李四', '王五', '赵六']

const mockWorkorders = ref([
  { id: 'WO-2026-001', title: '修复登录页面SQL注入漏洞', vuln: 'CVE-2026-0012 SQL注入', assignee: '张三', status: '已解决', priority: '紧急', createdAt: '2026-05-18 09:30:00' },
  { id: 'WO-2026-002', title: '处理用户中心XSS跨站脚本', vuln: 'CVE-2026-0035 XSS跨站', assignee: '李四', status: '处理中', priority: '高', createdAt: '2026-05-19 14:15:00' },
  { id: 'WO-2026-003', title: '排查API网关SSRF风险', vuln: 'CVE-2026-0101 SSRF', assignee: '王五', status: '待处理', priority: '高', createdAt: '2026-05-20 10:00:00' },
  { id: 'WO-2026-004', title: '修复文件上传RCE漏洞', vuln: 'CVE-2026-0089 RCE远程执行', assignee: '赵六', status: '处理中', priority: '紧急', createdAt: '2026-05-20 16:45:00' },
  { id: 'WO-2026-005', title: '审计权限控制模块越权问题', vuln: 'CVE-2026-0144 权限绕过', assignee: '张三', status: '待处理', priority: '中', createdAt: '2026-05-21 08:20:00' },
  { id: 'WO-2026-006', title: '升级日志组件依赖版本', vuln: 'CVE-2026-0012 SQL注入', assignee: '李四', status: '已关闭', priority: '低', createdAt: '2026-05-21 11:30:00' },
  { id: 'WO-2026-007', title: '修复搜索接口SQL注入', vuln: 'CVE-2026-0012 SQL注入', assignee: '王五', status: '待处理', priority: '高', createdAt: '2026-05-22 09:00:00' },
  { id: 'WO-2026-008', title: '加固WebSocket连接安全配置', vuln: 'CVE-2026-0089 RCE远程执行', assignee: '赵六', status: '已解决', priority: '中', createdAt: '2026-05-23 15:10:00' },
])

const filterStatus = ref('')
const filterKeyword = ref('')

const filteredWorkorders = computed(() => {
  return mockWorkorders.value.filter((w) => {
    const matchStatus = !filterStatus.value || w.status === filterStatus.value
    const kw = filterKeyword.value.toLowerCase()
    const matchKw = !kw || w.id.toLowerCase().includes(kw) || w.title.toLowerCase().includes(kw) || w.assignee.includes(kw)
    return matchStatus && matchKw
  })
})

// Create dialog
const createDialogVisible = ref(false)
const createForm = ref({ title: '', vuln: '', assignee: '', priority: '中', deadline: '', description: '' })

const openCreateDialog = () => {
  createForm.value = { title: '', vuln: '', assignee: '', priority: '中', deadline: '', description: '' }
  createDialogVisible.value = true
}

const handleCreate = () => {
  if (!createForm.value.title) { ElMessage.warning('请输入工单标题'); return }
  const num = String(mockWorkorders.value.length + 1).padStart(3, '0')
  mockWorkorders.value.unshift({
    id: `WO-2026-${num}`,
    title: createForm.value.title,
    vuln: createForm.value.vuln || '—',
    assignee: createForm.value.assignee || '—',
    status: '待处理',
    priority: createForm.value.priority || '中',
    createdAt: new Date().toLocaleString('zh-CN', { hour12: false }).replace(/\//g, '-'),
  })
  createDialogVisible.value = false
  ElMessage.success('工单创建成功')
}

// Status change
const changeStatus = (row, newStatus) => {
  row.status = newStatus
  ElMessage.success(`工单 ${row.id} 状态已变更为「${newStatus}」`)
}

// Delete
const handleDelete = (row) => {
  ElMessageBox.confirm(`确定删除工单 ${row.id}？`, '确认删除', { type: 'warning' }).then(() => {
    const idx = mockWorkorders.value.findIndex((w) => w.id === row.id)
    if (idx !== -1) mockWorkorders.value.splice(idx, 1)
    ElMessage.success('已删除')
  }).catch(() => {})
}

// Detail drawer
const drawerVisible = ref(false)
const drawerRow = ref(null)

const operationLogs = [
  { time: '2026-05-23 16:00', user: '赵六', action: '标记为已解决', type: 'success' },
  { time: '2026-05-22 10:30', user: '赵六', action: '开始处理工单', type: 'primary' },
  { time: '2026-05-21 14:20', user: '王五', action: '添加备注：需协调运维组', type: 'warning' },
  { time: '2026-05-20 17:00', user: '系统', action: '自动创建工单', type: 'info' },
  { time: '2026-05-20 16:45', user: '漏洞扫描', action: '触发工单创建', type: 'info' },
]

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
