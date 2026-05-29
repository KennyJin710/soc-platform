<template>
  <div class="threat-intel-dashboard">
    <!-- 头部统计 -->
    <div class="stats-section">
      <el-row :gutter="20">
        <el-col :span="6">
          <el-card class="stat-card">
            <div class="stat-content">
              <div class="stat-icon ioc-icon">
                <el-icon><DataLine /></el-icon>
              </div>
              <div class="stat-info">
                <div class="stat-number">{{ stats.total_iocs }}</div>
                <div class="stat-label">总IOC数量</div>
              </div>
            </div>
          </el-card>
        </el-col>
        <el-col :span="6">
          <el-card class="stat-card">
            <div class="stat-content">
              <div class="stat-icon threat-icon">
                <el-icon><Warning /></el-icon>
              </div>
              <div class="stat-info">
                <div class="stat-number">{{ stats.total_intelligence }}</div>
                <div class="stat-label">威胁情报</div>
              </div>
            </div>
          </el-card>
        </el-col>
        <el-col :span="6">
          <el-card class="stat-card">
            <div class="stat-content">
              <div class="stat-icon source-icon">
                <el-icon><Connection /></el-icon>
              </div>
              <div class="stat-info">
                <div class="stat-number">{{ stats.sources_count }}</div>
                <div class="stat-label">数据源</div>
              </div>
            </div>
          </el-card>
        </el-col>
        <el-col :span="6">
          <el-card class="stat-card">
            <div class="stat-content">
              <div class="stat-icon correlation-icon">
                <el-icon><Link /></el-icon>
              </div>
              <div class="stat-info">
                <div class="stat-number">{{ stats.total_correlations }}</div>
                <div class="stat-label">告警关联</div>
              </div>
            </div>
          </el-card>
        </el-col>
      </el-row>
    </div>

    <!-- 主要内容区 -->
    <div class="main-content">
      <el-row :gutter="20">
        <!-- IOC查询区域 -->
        <el-col :span="12">
          <el-card title="IOC查询" class="query-section">
            <div class="query-form">
              <el-form :model="queryForm" :inline="true">
                <el-form-item label="IOC值">
                  <el-input
                    v-model="queryForm.value"
                    placeholder="输入IP/域名/Hash值"
                    clearable
                  />
                </el-form-item>
                <el-form-item label="类型">
                  <el-select v-model="queryForm.ioc_type" placeholder="选择IOC类型" clearable>
                    <el-option label="IPv4" value="ipv4" />
                    <el-option label="IPv6" value="ipv6" />
                    <el-option label="域名" value="domain" />
                    <el-option label="URL" value="url" />
                    <el-option label="MD5" value="file_hash_md5" />
                    <el-option label="SHA1" value="file_hash_sha1" />
                    <el-option label="SHA256" value="file_hash_sha256" />
                    <el-option label="邮箱" value="email" />
                  </el-select>
                </el-form-item>
                <el-form-item>
                  <el-button type="primary" @click="queryIOCs">
                    <el-icon><Search /></el-icon>
                    查询
                  </el-button>
                </el-form-item>
              </el-form>
            </div>

            <!-- 批量查询 -->
            <div class="batch-query">
              <el-divider>批量查询</el-divider>
              <el-input
                v-model="batchValues"
                type="textarea"
                :rows="4"
                placeholder="每行一个IOC值"
              />
              <div class="batch-actions">
                <el-button @click="clearBatchQuery">清空</el-button>
                <el-button type="primary" @click="batchQueryIOCs">
                  批量查询 ({{ batchCount }})
                </el-button>
              </div>
            </div>

            <!-- 查询结果 -->
            <div v-if="queryResults.length > 0" class="query-results">
              <div class="result-header">
                <span>查询结果 ({{ queryResults.length }})</span>
                <el-button size="small" @click="exportResults">导出结果</el-button>
              </div>
              <el-table :data="queryResults" stripe style="width: 100%">
                <el-table-column prop="value" label="IOC值" width="200" />
                <el-table-column prop="ioc_type" label="类型" width="120">
                  <template #default="{ row }">
                    <el-tag :type="getIOCTypeTag(row.ioc_type)">
                      {{ row.ioc_type }}
                    </el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="threat_type" label="威胁类型" width="120" />
                <el-table-column prop="threat_actor" label="威胁行为者" width="120" />
                <el-table-column prop="malware_family" label="恶意软件家族" width="120" />
                <el-table-column prop="severity" label="严重程度" width="100">
                  <template #default="{ row }">
                    <el-tag :type="getSeverityTag(row.severity)">
                      {{ row.severity }}
                    </el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="confidence_score" label="置信度" width="100">
                  <template #default="{ row }">
                    <el-progress :percentage="row.confidence_score" :show-text="false" />
                    <span class="confidence-text">{{ row.confidence_score }}%</span>
                  </template>
                </el-table-column>
                <el-table-column prop="source" label="来源" width="120" />
                <el-table-column label="操作">
                  <template #default="{ row }">
                    <el-button size="small" @click="showIOCDetail(row)">详情</el-button>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </el-card>
        </el-col>

        <!-- 威胁情报源管理 -->
        <el-col :span="12">
          <el-card title="威胁情报源管理" class="sources-section">
            <div class="sources-header">
              <el-button type="primary" size="small" @click="showSourceDialog">
                <el-icon><Plus /></el-icon>
                添加数据源
              </el-button>
              <el-button size="small" @click="refreshSources">
                <el-icon><Refresh /></el-icon>
                刷新
              </el-button>
            </div>

            <div class="sources-list">
              <el-table :data="sources" stripe style="width: 100%">
                <el-table-column prop="display_name" label="名称" width="150" />
                <el-table-column prop="source_type" label="类型" width="100">
                  <template #default="{ row }">
                    <el-tag>{{ row.source_type }}</el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="description" label="描述" />
                <el-table-column prop="is_active" label="状态" width="80">
                  <template #default="{ row }">
                    <el-tag :type="row.is_active ? 'success' : 'danger'">
                      {{ row.is_active ? '启用' : '禁用' }}
                    </el-tag>
                  </template>
                </el-table-column>
                <el-table-column prop="last_sync_at" label="最后同步" width="120">
                  <template #default="{ row }">
                    {{ row.last_sync_at || '从未同步' }}
                  </template>
                </el-table-column>
                <el-table-column prop="feeds_count" label="数据源数量" width="100" />
                <el-table-column label="操作">
                  <template #default="{ row }">
                    <el-button 
                      v-if="row.is_active"
                      size="small" 
                      type="primary"
                      @click="syncSource(row.id)"
                    >
                      同步
                    </el-button>
                    <el-button size="small" @click="showSourceDetail(row)">详情</el-button>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </el-card>
        </el-col>
      </el-row>

      <!-- 关联分析 -->
      <el-row style="margin-top: 20px;">
        <el-col :span="24">
          <el-card title="告警关联分析">
            <div class="correlation-section">
              <el-form :inline="true">
                <el-form-item label="告警ID">
                  <el-input v-model="correlationForm.alert_id" placeholder="输入告警ID" />
                </el-form-item>
                <el-form-item>
                  <el-button type="primary" @click="correlateAlert">
                    关联分析
                  </el-button>
                </el-form-item>
              </el-form>

              <div v-if="correlationResult" class="correlation-result">
                <el-alert
                  :type="correlationResult.success ? 'success' : 'error'"
                  :closable="false"
                >
                  <template #title>
                    {{ correlationResult.message }}
                  </template>
                  <div v-if="correlationResult.success" class="correlation-details">
                    <p>关联分数: {{ correlationResult.total_score }}</p>
                    <p>关联数量: {{ correlationResult.correlation_count }}</p>
                    <div class="correlation-list">
                      <h4>关联详情:</h4>
                      <el-table :data="correlationResult.correlations" stripe style="width: 100%">
                        <el-table-column prop="ioc_value" label="IOC值" width="150" />
                        <el-table-column prop="threat_type" label="威胁类型" width="120" />
                        <el-table-column prop="threat_actor" label="威胁行为者" width="120" />
                        <el-table-column prop="malware_family" label="恶意软件家族" width="120" />
                        <el-table-column prop="confidence" label="置信度" width="100">
                          <template #default="{ row }">
                            <el-progress :percentage="row.confidence" :show-text="false" />
                            <span class="confidence-text">{{ row.confidence }}%</span>
                          </template>
                        </el-table-column>
                        <el-table-column prop="correlation_score" label="关联分数" width="100" />
                      </el-table>
                    </div>
                  </div>
                </el-alert>
              </div>
            </div>
          </el-card>
        </el-col>
      </el-row>
    </div>

    <!-- IOC详情对话框 -->
    <el-dialog v-model="iocDetailDialog" title="IOC详情" width="60%">
      <div v-if="selectedIOC" class="ioc-detail">
        <el-descriptions :column="2" border>
          <el-descriptions-item label="IOC值">{{ selectedIOC.value }}</el-descriptions-item>
          <el-descriptions-item label="类型">{{ selectedIOC.ioc_type }}</el-descriptions-item>
          <el-descriptions-item label="威胁类型">{{ selectedIOC.threat_type }}</el-descriptions-item>
          <el-descriptions-item label="严重程度">
            <el-tag :type="getSeverityTag(selectedIOC.severity)">
              {{ selectedIOC.severity }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="威胁行为者">{{ selectedIOC.threat_actor }}</el-descriptions-item>
          <el-descriptions-item label="恶意软件家族">{{ selectedIOC.malware_family }}</el-descriptions-item>
          <el-descriptions-item label="置信度">{{ selectedIOC.confidence_score }}%</el-descriptions-item>
          <el-descriptions-item label="来源">{{ selectedIOC.source }}</el-descriptions-item>
          <el-descriptions-item label="描述">{{ selectedIOC.description }}</el-descriptions-item>
          <el-descriptions-item label="标签">
            <el-tag v-for="tag in selectedIOC.tags" :key="tag" size="small" style="margin-right: 5px;">
              {{ tag }}
            </el-tag>
          </el-descriptions-item>
        </el-descriptions>
      </div>
    </el-dialog>

    <!-- 数据源详情对话框 -->
    <el-dialog v-model="sourceDetailDialog" title="数据源详情" width="60%">
      <div v-if="selectedSource" class="source-detail">
        <el-descriptions :column="2" border>
          <el-descriptions-item label="名称">{{ selectedSource.display_name }}</el-descriptions-item>
          <el-descriptions-item label="类型">{{ selectedSource.source_type }}</el-descriptions-item>
          <el-descriptions-item label="描述">{{ selectedSource.description }}</el-descriptions-item>
          <el-descriptions-item label="状态">
            <el-tag :type="selectedSource.is_active ? 'success' : 'danger'">
              {{ selectedSource.is_active ? '启用' : '禁用' }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="最后同步时间">{{ selectedSource.last_sync_at || '从未同步' }}</el-descriptions-item>
          <el-descriptions-item label="同步间隔">{{ selectedSource.sync_interval }}秒</el-descriptions-item>
          <el-descriptions-item label="创建时间">{{ selectedSource.created_at }}</el-descriptions-item>
        </el-descriptions>
      </div>
    </el-dialog>

    <!-- 添加数据源对话框 -->
    <el-dialog v-model="sourceDialog" title="添加数据源" width="50%">
      <el-form :model="sourceForm" label-width="120px">
        <el-form-item label="源名称" required>
          <el-input v-model="sourceForm.name" placeholder="唯一标识名称" />
        </el-form-item>
        <el-form-item label="显示名称" required>
          <el-input v-model="sourceForm.display_name" placeholder="显示名称" />
        </el-form-item>
        <el-form-item label="源类型" required>
          <el-select v-model="sourceForm.source_type" placeholder="选择源类型">
            <el-option label="API" value="api" />
            <el-option label="文件" value="file" />
            <el-option label="手动" value="manual" />
          </el-select>
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="sourceForm.description" type="textarea" />
        </el-form-item>
        <el-form-item v-if="sourceForm.source_type === 'api'" label="API地址">
          <el-input v-model="sourceForm.base_url" placeholder="API端点地址" />
        </el-form-item>
        <el-form-item v-if="sourceForm.source_type === 'api'" label="API密钥">
          <el-input v-model="sourceForm.api_key" type="password" placeholder="API密钥" show-password />
        </el-form-item>
        <el-form-item v-if="sourceForm.source_type === 'file'" label="文件路径">
          <el-input v-model="sourceConfig.file_path" placeholder="文件路径" />
        </el-form-item>
        <el-form-item label="同步间隔(秒)">
          <el-input-number v-model="sourceForm.sync_interval" :min="360" />
        </el-form-item>
      </el-form>
      <template #footer>
        <span class="dialog-footer">
          <el-button @click="sourceDialog = false">取消</el-button>
          <el-button type="primary" @click="createSource">确定</el-button>
        </span>
      </template>
    </el-dialog>
  </div>
</template>

<script>
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { Search, Plus, Refresh, DataLine, Warning, Connection, Link } from '@element-plus/icons-vue'
import axios from 'axios'

export default {
  name: 'ThreatIntel',
  components: {
    Search, Plus, Refresh, DataLine, Warning, Connection, Link
  },
  setup() {
    const stats = ref({})
    const sources = ref([])
    const queryResults = ref([])
    const batchValues = ref('')
    const correlationResult = ref(null)
    
    // 对话框状态
    const iocDetailDialog = ref(false)
    const sourceDetailDialog = ref(false)
    const sourceDialog = ref(false)
    const selectedIOC = ref(null)
    const selectedSource = ref(null)
    
    // 表单数据
    const queryForm = ref({
      value: '',
      ioc_type: '',
      limit: 50,
      offset: 0
    })
    
    const correlationForm = ref({
      alert_id: ''
    })
    
    const sourceForm = ref({
      name: '',
      display_name: '',
      description: '',
      source_type: 'api',
      base_url: '',
      api_key: '',
      sync_interval: 3600
    })
    
    const sourceConfig = ref({
      file_path: '',
      format: 'json'
    })
    
    // 获取统计信息
    const getStatistics = async () => {
      try {
        const response = await axios.get('/api/v1/threat_intel/statistics')
        stats.value = response.data
      } catch (error) {
        ElMessage.error('获取统计信息失败')
      }
    }
    
    // 获取威胁情报源列表
    const getSources = async () => {
      try {
        const response = await axios.get('/api/v1/threat_intel/sources')
        sources.value = response.data
      } catch (error) {
        ElMessage.error('获取数据源列表失败')
      }
    }
    
    // IOC查询
    const queryIOCs = async () => {
      try {
        const response = await axios.get('/api/v1/threat_intel/iocs/search', {
          params: {
            value: queryForm.value.value,
            ioc_type: queryForm.value.ioc_type,
            limit: queryForm.value.limit
          }
        })
        queryResults.value = response.data.results
        ElMessage.success(`查询完成，找到 ${response.data.total} 个结果`)
      } catch (error) {
        ElMessage.error('查询失败')
      }
    }
    
    // 批量IOC查询
    const batchQueryIOCs = async () => {
      if (!batchValues.value.trim()) {
        ElMessage.warning('请输入要查询的IOC值')
        return
      }
      
      const iocValues = batchValues.value.trim().split('\n').map(v => v.trim()).filter(v => v)
      
      try {
        const response = await axios.post('/api/v1/threat_intel/iocs/query', {
          ioc_values: iocValues,
          ioc_types: null
        })
        queryResults.value = Object.values(response.data.results)
        ElMessage.success(`批量查询完成，找到 ${response.data.count} 个结果`)
      } catch (error) {
        ElMessage.error('批量查询失败')
      }
    }
    
    // 清空批量查询
    const clearBatchQuery = () => {
      batchValues.value = ''
      queryResults.value = []
    }
    
    // 获取IOC数量
    const getBatchCount = () => {
      if (!batchValues.value.trim()) return 0
      return batchValues.value.trim().split('\n').map(v => v.trim()).filter(v => v).length
    }
    
    // 同步数据源
    const syncSource = async (sourceId) => {
      try {
        await axios.post(`/api/v1/threat_intel/sources/${sourceId}/sync`)
        ElMessage.success('数据源同步开始')
        await getSources()
      } catch (error) {
        ElMessage.error('同步失败')
      }
    }
    
    // 关联分析
    const correlateAlert = async () => {
      if (!correlationForm.value.alert_id.trim()) {
        ElMessage.warning('请输入告警ID')
        return
      }
      
      try {
        const response = await axios.post(`/api/v1/threat_intel/alerts/${correlationForm.value.alert_id}/correlate`)
        correlationResult.value = response.data
      } catch (error) {
        ElMessage.error('关联分析失败')
      }
    }
    
    // 显示IOC详情
    const showIOCDetail = (ioc) => {
      selectedIOC.value = ioc
      iocDetailDialog.value = true
    }
    
    // 显示数据源详情
    const showSourceDetail = (source) => {
      selectedSource.value = source
      sourceDetailDialog.value = true
    }
    
    // 刷新数据源列表
    const refreshSources = async () => {
      await getSources()
      ElMessage.success('数据源列表已刷新')
    }
    
    // 创建数据源
    const createSource = async () => {
      try {
        // 构建完整的配置数据
        const config = { ...sourceForm.value }
        if (sourceForm.value.source_type === 'file') {
          config.config = sourceConfig.value
        }
        
        await axios.post('/api/v1/threat_intel/sources', config)
        ElMessage.success('数据源创建成功')
        sourceDialog.value = false
        await getSources()
      } catch (error) {
        ElMessage.error('创建数据源失败')
      }
    }
    
    // 显示添加数据源对话框
    const showSourceDialog = () => {
      sourceForm.value = {
        name: '',
        display_name: '',
        description: '',
        source_type: 'api',
        base_url: '',
        api_key: '',
        sync_interval: 3600
      }
      sourceConfig.value = {
        file_path: '',
        format: 'json'
      }
      sourceDialog.value = true
    }
    
    // 导出结果
    const exportResults = () => {
      if (queryResults.value.length === 0) {
        ElMessage.warning('没有可导出的数据')
        return
      }
      
      const csvContent = [
        ['IOC值', '类型', '威胁类型', '威胁行为者', '恶意软件家族', '严重程度', '置信度', '来源', '描述'],
        ...queryResults.value.map(row => [
          row.value,
          row.ioc_type,
          row.threat_type,
          row.threat_actor,
          row.malware_family,
          row.severity,
          row.confidence_score,
          row.source,
          row.description
        ])
      ].map(row => row.join(',')).join('\n')
      
      const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' })
      const link = document.createElement('a')
      link.href = URL.createObjectURL(blob)
      link.download = 'ioc_query_results.csv'
      link.click()
    }
    
    // 获取IOC类型标签
    const getIOCTypeTag = (type) => {
      const typeMap = {
        'ipv4': 'primary',
        'ipv6': 'primary',
        'domain': 'success',
        'url': 'warning',
        'file_hash_md5': 'danger',
        'file_hash_sha1': 'danger',
        'file_hash_sha256': 'danger',
        'email': 'info'
      }
      return typeMap[type] || 'info'
    }
    
    // 获取严重程度标签
    const getSeverityTag = (severity) => {
      const severityMap = {
        'critical': 'danger',
        'high': 'warning',
        'medium': 'primary',
        'low': 'success',
        'info': 'info'
      }
      return severityMap[severity] || 'info'
    }
    
    // 计算批量查询数量
    const batchCount = computed(() => getBatchCount())
    
    // 组件挂载时加载数据
    onMounted(() => {
      getStatistics()
      getSources()
    })
    
    return {
      stats,
      sources,
      queryResults,
      batchValues,
      correlationResult,
      iocDetailDialog,
      sourceDetailDialog,
      sourceDialog,
      selectedIOC,
      selectedSource,
      queryForm,
      correlationForm,
      sourceForm,
      sourceConfig,
      batchCount,
      queryIOCs,
      batchQueryIOCs,
      clearBatchQuery,
      syncSource,
      correlateAlert,
      showIOCDetail,
      showSourceDetail,
      refreshSources,
      createSource,
      showSourceDialog,
      exportResults,
      getIOCTypeTag,
      getSeverityTag
    }
  }
}
</script>

<style scoped>
.threat-intel-dashboard {
  padding: 20px;
}

.stats-section {
  margin-bottom: 20px;
}

.stat-card {
  height: 100px;
}

.stat-content {
  display: flex;
  align-items: center;
  height: 100%;
}

.stat-icon {
  font-size: 40px;
  margin-right: 20px;
}

.ioc-icon { color: #409eff; }
.threat-icon { color: #f56c6c; }
.source-icon { color: #67c23a; }
.correlation-icon { color: #e6a23c; }

.stat-info {
  flex: 1;
}

.stat-number {
  font-size: 28px;
  font-weight: bold;
  color: #303133;
}

.stat-label {
  font-size: 14px;
  color: #606266;
}

.query-section {
  margin-bottom: 20px;
}

.batch-query {
  margin-top: 20px;
  padding: 15px;
  background-color: #f5f7fa;
  border-radius: 4px;
}

.batch-actions {
  margin-top: 10px;
  display: flex;
  justify-content: flex-end;
  gap: 10px;
}

.query-results {
  margin-top: 20px;
}

.result-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 10px;
  font-weight: bold;
}

.sources-section {
  margin-bottom: 20px;
}

.sources-header {
  margin-bottom: 15px;
  display: flex;
  justify-content: space-between;
}

.correlation-section {
  margin-top: 20px;
}

.correlation-result {
  margin-top: 15px;
}

.correlation-details {
  margin-top: 15px;
}

.correlation-list {
  margin-top: 10px;
}

.confidence-text {
  margin-left: 5px;
  font-size: 12px;
}

.ioc-detail, .source-detail {
  margin-top: 15px;
}
</style>