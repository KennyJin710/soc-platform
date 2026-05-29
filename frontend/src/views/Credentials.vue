<template>
  <div>
    <el-card class="soc-card">
      <template #header>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span class="page-title">凭证管理</span>
          <el-button type="primary" @click="showDialog = true"><el-icon><Plus /></el-icon> 新增凭证</el-button>
        </div>
      </template>

      <el-table :data="list" v-loading="loading"
         >
        <el-table-column prop="name" label="名称" min-width="150" />
        <el-table-column prop="auth_type" label="类型" width="100">
          <template #default="{ row }"><el-tag size="small">{{ typeLabel(row.auth_type) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="username" label="用户名/标识" width="150" />
        <el-table-column label="密码/密钥" width="150">
          <template #default="{ row }">
            <span v-if="row._showSecret">{{ maskSecret(row.password || '') }}</span>
            <span v-else>••••••••</span>
            <el-button type="primary" link size="small" @click="row._showSecret = !row._showSecret">
              <el-icon><component :is="row._showSecret ? 'Hide' : 'View'" /></el-icon>
            </el-button>
          </template>
        </el-table-column>
        <el-table-column prop="description" label="描述" min-width="150" show-overflow-tooltip />
        <el-table-column label="操作" width="180" fixed="right">
          <template #default="{ row }">
            <el-button type="primary" link size="small" @click="editCred(row)">编辑</el-button>
            <el-button type="success" link size="small" :loading="row._testing" @click="testCred(row)">测试</el-button>
            <el-button type="danger" link size="small" @click="deleteCred(row.id)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div style="display:flex;justify-content:flex-end;margin-top:16px">
        <el-pagination v-model:current-page="page" v-model:page-size="pageSize" :total="total" layout="total, prev, pager, next" @current-change="load" />
      </div>
    </el-card>

    <el-dialog v-model="showDialog" :title="editing ? '编辑凭证' : '新增凭证'" width="500px">
      <el-form :model="form" label-width="80px">
        <el-form-item label="名称" required><el-input v-model="form.name" /></el-form-item>
        <el-form-item label="类型">
          <el-select v-model="form.auth_type" style="width:100%">
            <el-option label="SSH" value="ssh" /><el-option label="数据库" value="database" /><el-option label="SNMP" value="snmp" />
          </el-select>
        </el-form-item>
        <el-form-item label="用户名"><el-input v-model="form.username" /></el-form-item>
        <el-form-item label="密码/密钥"><el-input v-model="form.password" type="password" show-password /></el-form-item>
        <el-form-item label="备注"><el-input v-model="form.description" type="textarea" :rows="2" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="showDialog = false">取消</el-button>
        <el-button type="primary" :loading="submitting" @click="save">确认</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { credentialApi } from '../api/credentials'

function typeLabel(t) { return { ssh: 'SSH', database: '数据库', snmp: 'SNMP' }[t] || t }
function maskSecret(s) { return s ? s.slice(0, 4) + '••••' + s.slice(-4) : '-' }

const list = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(20)
const loading = ref(false)
const showDialog = ref(false)
const editing = ref(false)
const submitting = ref(false)
const form = reactive({ id: '', name: '', auth_type: 'ssh', username: '', password: '', description: '' })

async function load() {
  loading.value = true
  try {
    const { data } = await credentialApi.list({ page: page.value, page_size: pageSize.value })
    list.value = (data.items || []).map(i => ({ ...i, _showSecret: false, _testing: false }))
    total.value = data.total || 0
  } catch {} finally { loading.value = false }
}

function editCred(row) {
  editing.value = true
  Object.assign(form, { id: row.id, name: row.name, auth_type: row.auth_type, username: row.username, password: '', description: row.description })
  showDialog.value = true
}

async function save() {
  if (!form.name) return ElMessage.warning('请输入名称')
  submitting.value = true
  try {
    const payload = { name: form.name, auth_type: form.auth_type, username: form.username, password: form.password, description: form.description }
    if (editing.value) await credentialApi.update(form.id, payload); else await credentialApi.create(payload)
    ElMessage.success('保存成功'); showDialog.value = false; load()
  } catch {} finally { submitting.value = false }
}

async function testCred(row) {
  row._testing = true
  try {
    await credentialApi.test(row.id, { target: row.username })
    ElMessage.success('测试请求已发送')
  } catch {} finally { row._testing = false }
}

async function deleteCred(id) {
  await ElMessageBox.confirm('确认删除？', '提示', { type: 'warning' })
  try { await credentialApi.delete(id); ElMessage.success('已删除'); load() } catch {}
}

onMounted(load)
</script>
