<template>
  <div>
    <el-card class="soc-card">
      <template #header><span class="page-title">扫描对比</span></template>
      <el-form :inline="true" style="display:flex;gap:12px;align-items:flex-end">
        <el-form-item label="基线扫描">
          <el-select v-model="baseScanId" placeholder="选择基线" filterable style="width:260px">
            <el-option v-for="s in completedScans" :key="s.id" :label="`${s.name} (${s.target})`" :value="s.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="对比扫描">
          <el-select v-model="compareScanId" placeholder="选择对比" filterable style="width:260px">
            <el-option v-for="s in completedScans" :key="s.id" :label="`${s.name} (${s.target})`" :value="s.id" />
          </el-select>
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="comparing" :disabled="!baseScanId || !compareScanId" @click="runDiff">开始对比</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <div v-if="diffResult" v-loading="comparing">
      <el-row :gutter="16" style="margin:20px 0">
        <el-col :span="6"><StatCard title="新增主机" :value="diffResult.new_hosts?.length || 0" icon="Plus" color="var(--color-primary)" /></el-col>
        <el-col :span="6"><StatCard title="消失主机" :value="diffResult.gone_hosts?.length || 0" icon="Minus" color="var(--color-danger)" /></el-col>
        <el-col :span="6"><StatCard title="新增端口" :value="diffResult.new_ports?.length || 0" icon="Switch" color="var(--color-warning)" /></el-col>
        <el-col :span="6"><StatCard title="关闭端口" :value="diffResult.closed_ports?.length || 0" icon="Switch" color="var(--color-warning)" /></el-col>
      </el-row>

      <el-collapse style="margin-top:16px">
        <el-collapse-item title="新增主机" :name="1">
          <el-table :data="diffResult.new_hosts || []" size="small"
             >
            <el-table-column prop="ip" label="IP" /><el-table-column prop="hostname" label="主机名" /><el-table-column prop="ports" label="开放端口" />
          </el-table>
        </el-collapse-item>
        <el-collapse-item title="消失主机" :name="2">
          <el-table :data="diffResult.gone_hosts || []" size="small"
             >
            <el-table-column prop="ip" label="IP" /><el-table-column prop="hostname" label="主机名" />
          </el-table>
        </el-collapse-item>
        <el-collapse-item title="新增漏洞" :name="3">
          <el-table :data="diffResult.new_vulns || []" size="small"
             >
            <el-table-column prop="title" label="标题" min-width="200" /><el-table-column prop="severity" label="级别" width="100" /><el-table-column prop="cve_id" label="CVE" width="150" />
          </el-table>
        </el-collapse-item>
        <el-collapse-item title="已修复漏洞" :name="4">
          <el-table :data="diffResult.fixed_vulns || []" size="small"
             >
            <el-table-column prop="title" label="标题" min-width="200" /><el-table-column prop="severity" label="级别" width="100" /><el-table-column prop="cve_id" label="CVE" width="150" />
          </el-table>
        </el-collapse-item>
      </el-collapse>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { scanApi } from '../api/scans'

const completedScans = ref([])
const baseScanId = ref('')
const compareScanId = ref('')
const comparing = ref(false)
const diffResult = ref(null)

async function loadScans() {
  const { data } = await scanApi.list({ page_size: 100, status: 'completed' })
  completedScans.value = data.items || []
}

async function runDiff() {
  comparing.value = true
  diffResult.value = null
  try {
    const { data } = await scanApi.diff(baseScanId.value, compareScanId.value)
    diffResult.value = data
  } catch {} finally { comparing.value = false }
}

onMounted(loadScans)
</script>
