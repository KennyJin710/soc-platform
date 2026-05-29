<template>
  <div>
    <el-card class="soc-card">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span class="page-title">扫描计划</span>
          <el-button type="primary" @click="showCreate = true"><el-icon><Plus /></el-icon> 创建计划</el-button>
        </div>
      </template>

      <el-table :data="list" v-loading="loading"
         >
        <el-table-column prop="name" label="计划名称" min-width="180" />
        <el-table-column prop="template" label="扫描模板" width="140" />
        <el-table-column prop="cron_expr" label="Cron 表达式" width="140">
          <template #default="{ row }"><code>{{ row.cron_expr }}</code></template>
        </el-table-column>
        <el-table-column prop="last_run" label="上次执行" width="170" />
        <el-table-column prop="next_run" label="下次执行" width="170" />
        <el-table-column prop="enabled" label="状态" width="80">
          <template #default="{ row }">
            <el-switch v-model="row.enabled" size="small" @change="toggle(row)" />
          </template>
        </el-table-column>
        <el-table-column label="操作" width="160" fixed="right">
          <template #default="{ row }">
            <el-button type="primary" link size="small" @click="viewHistory(row)">执行历史</el-button>
            <el-button type="primary" link size="small" @click="editSchedule(row)">编辑</el-button>
            <el-button type="danger" link size="small" @click="deleteSchedule(row.id)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div style="display:flex;justify-content:flex-end;margin-top:16px">
        <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="load" />
      </div>
    </el-card>

    <el-dialog v-model="showCreate" :title="editing ? '编辑计划' : '创建扫描计划'" width="500px">
      <el-form :model="form" label-width="80px">
        <el-form-item label="名称" required><el-input v-model="form.name" /></el-form-item>
        <el-form-item label="扫描模板">
          <el-select v-model="form.template_id" style="width:100%" placeholder="选择模板">
            <el-option v-for="t in templates" :key="t.id" :label="t.name" :value="t.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="扫描目标"><el-input v-model="form.targets" placeholder="IP 或域名，逗号分隔" /></el-form-item>
        <el-form-item label="Cron 表达式">
          <el-input v-model="form.cron_expr" placeholder="如: 0 2 * * * (每天凌晨2点)" />
        </el-form-item>
        <el-form-item label="启用"><el-switch v-model="form.enabled" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showCreate = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="save">确认</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="showHistory" title="执行历史" width="600px">
      <el-table :data="history" v-loading="historyLoading"
         >
        <el-table-column prop="started_at" label="开始时间" width="170" />
        <el-table-column prop="finished_at" label="结束时间" width="170" />
        <el-table-column prop="status" label="状态" width="80">
          <template #default="{ row }"><el-tag :type="{ completed: 'success', failed: 'danger', running: 'warning' }[row.status] || ''" size="small">{{ row.status }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="findings" label="发现数" width="80" />
      </el-table>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { scanScheduleApi, scanApi } from '../api/scans'

const list = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const templates = ref([])
const showCreate = ref(false)
const editing = ref(false)
const submitting = ref(false)
const form = reactive({ id: '', name: '', template_id: '', targets: '', cron_expr: '0 2 * * *', enabled: true })
const showHistory = ref(false)
const history = ref([])
const historyLoading = ref(false)

async function load() {
  loading.value = true
  try {
    const { data } = await scanScheduleApi.list({ page: page.value, page_size: pageSize.value })
    list.value = data.items || []; total.value = data.total || 0
  } catch {} finally { loading.value = false }
}

async function loadTemplates() {
  try { const { data } = await scanApi.templates(); templates.value = (data.items || data || []) } catch {}
}

function editSchedule(row) {
  editing.value = true
  Object.assign(form, { id: row.id, name: row.name, template_id: row.template_id, targets: row.targets, cron_expr: row.cron_expr, enabled: row.enabled })
  showCreate.value = true
}

async function save() {
  if (!form.name) return ElMessage.warning('请输入名称')
  submitting.value = true
  try {
    const payload = { name: form.name, scan_template_id: form.template_id, target: form.targets, cron_expr: form.cron_expr, enabled: form.enabled, scan_type: 'quick' }
    if (editing.value) await scanScheduleApi.update(form.id, payload); else await scanScheduleApi.create(payload)
    ElMessage.success('保存成功'); showCreate.value = false; load()
  } catch {} finally { submitting.value = false }
}

async function toggle(row) {
  try { await scanScheduleApi.toggle(row.id, row.enabled) } catch { row.enabled = !row.enabled }
}

async function deleteSchedule(id) {
  await ElMessageBox.confirm('确认删除？', '提示', { type: 'warning' })
  try { await scanScheduleApi.delete(id); ElMessage.success('已删除'); load() } catch {}
}

async function viewHistory(row) {
  showHistory.value = true; historyLoading.value = true
  try { const { data } = await scanScheduleApi.history(row.id); history.value = data || [] } catch {} finally { historyLoading.value = false }
}

onMounted(() => { load(); loadTemplates() })
</script>
