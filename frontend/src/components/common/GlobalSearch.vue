<template>
  <teleport to="body">
    <transition name="search-fade">
      <div v-if="visible" class="global-search-overlay" @click.self="close">
        <div class="global-search-container">
          <div class="search-input-wrap">
            <el-icon class="search-icon"><Search /></el-icon>
            <input
              ref="inputRef"
              v-model="query"
              class="search-input"
              placeholder="搜索资产、漏洞、POC、扫描任务..."
              @input="handleInput"
              @keydown.down.prevent="moveDown"
              @keydown.up.prevent="moveUp"
              @keydown.enter.prevent="selectCurrent"
              @keydown.esc="close"
            />
            <kbd class="search-kbd">ESC</kbd>
          </div>

          <!-- Results -->
          <div v-if="query && results.length" class="search-results">
            <div
              v-for="(group, gIdx) in results"
              :key="group.category"
              class="result-group"
            >
              <div class="result-group__header">{{ group.category }}</div>
              <div
                v-for="(item, iIdx) in group.items"
                :key="item.id"
                class="result-item"
                :class="{ 'result-item--active': gIdx === activeGroup && iIdx === activeIndex }"
                @click="navigate(item)"
                @mouseenter="activeGroup = gIdx; activeIndex = iIdx"
              >
                <span class="result-item__icon">{{ group.icon }}</span>
                <div class="result-item__content">
                  <div class="result-item__title">{{ item.title }}</div>
                  <div class="result-item__desc">{{ item.desc }}</div>
                </div>
                <el-tag v-if="item.tag" size="small" :type="item.tagType || 'info'" effect="dark">{{ item.tag }}</el-tag>
              </div>
            </div>
          </div>

          <!-- Empty state -->
          <div v-else-if="query && !results.length" class="search-empty">
            <el-empty description="未找到匹配结果" :image-size="80" />
          </div>

          <!-- Placeholder -->
          <div v-if="!query" class="search-placeholder">
            <p>输入关键词搜索：</p>
            <div class="search-hints">
              <span class="search-hint">📄 资产</span>
              <span class="search-hint">🐛 漏洞</span>
              <span class="search-hint">📝 POC</span>
              <span class="search-hint">🔍 扫描</span>
            </div>
          </div>
        </div>
      </div>
    </transition>
  </teleport>
</template>

<script setup>
import { ref, nextTick, onMounted, onUnmounted } from 'vue'
import { useRouter } from 'vue-router'
import { searchApi } from '@/api/search'
import { Search } from '@element-plus/icons-vue'

const router = useRouter()
const visible = ref(false)
const query = ref('')
const results = ref([])
const inputRef = ref(null)
const activeGroup = ref(0)
const activeIndex = ref(0)

// Mock data for fallback
const mockAssets = [
  { id: '1', title: '192.168.1.10', desc: 'web-prod-01', type: 'asset' },
  { id: '2', title: '192.168.1.20', desc: 'db-master', type: 'asset' },
  { id: '3', title: '10.0.0.1', desc: 'core-switch', type: 'asset' },
]
const mockVulns = [
  { id: 'v1', title: 'CVE-2021-44228', desc: 'Apache Log4j2 RCE', type: 'vuln', tag: '严重', tagType: 'danger' },
  { id: 'v2', title: 'CVE-2024-3094', desc: 'XZ Utils Backdoor', type: 'vuln', tag: '严重', tagType: 'danger' },
  { id: 'v3', title: 'CVE-2023-44487', desc: 'HTTP/2 Rapid Reset', type: 'vuln', tag: '高危', tagType: 'danger' },
]
const mockPocs = [
  { id: 'p1', title: 'CVE-2021-44228-Log4Shell', desc: 'Nuclei 模板', type: 'poc', tag: 'Nuclei', tagType: 'warning' },
  { id: 'p2', title: 'SQL-Injection-Union-Based', desc: 'Python 脚本', type: 'poc', tag: 'Python', tagType: '' },
]
const mockScans = [
  { id: 's1', title: '全量扫描-生产环境', desc: '已完成', type: 'scan', tag: '已完成', tagType: 'success' },
  { id: 's2', title: 'Web漏洞扫描-测试', desc: '运行中', type: 'scan', tag: '运行中', tagType: '' },
]

function open() {
  visible.value = true
  query.value = ''
  results.value = []
  activeGroup.value = 0
  activeIndex.value = 0
  nextTick(() => { inputRef.value?.focus() })
}

function close() {
  visible.value = false
  query.value = ''
  results.value = []
}

function handleInput() {
  if (!query.value.trim()) {
    results.value = []
    return
  }
  doSearch(query.value.trim())
}

let searchTimer = null
async function doSearch(q) {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(async () => {
    try {
      const res = await searchApi.search({ q, limit: 20 }).catch(() => null)
      if (res && Array.isArray(res?.results)) {
        results.value = groupResults(res.results)
        return
      }
    } catch { /* fallback */ }

    // Mock fallback
    const kw = q.toLowerCase()
    const grouped = []

    const assets = mockAssets.filter(r => r.title.includes(kw) || r.desc.toLowerCase().includes(kw))
    if (assets.length) {
      grouped.push({
        category: '📄 资产',
        icon: '🖥️',
        items: assets.map(a => ({ ...a, title: `${a.title} (${a.desc})`, desc: a.type })),
      })
    }

    const vulns = mockVulns.filter(r => r.title.toLowerCase().includes(kw) || r.desc.toLowerCase().includes(kw))
    if (vulns.length) {
      grouped.push({
        category: '🐛 漏洞',
        icon: '🛡️',
        items: vulns,
      })
    }

    const pocs = mockPocs.filter(r => r.title.toLowerCase().includes(kw) || r.desc.toLowerCase().includes(kw))
    if (pocs.length) {
      grouped.push({
        category: '📝 POC',
        icon: '🎯',
        items: pocs,
      })
    }

    const scans = mockScans.filter(r => r.title.toLowerCase().includes(kw) || r.desc.includes(kw))
    if (scans.length) {
      grouped.push({
        category: '🔍 扫描任务',
        icon: '📡',
        items: scans,
      })
    }

    results.value = grouped
  }, 200)
}

function groupResults(items) {
  const map = {
    asset: { category: '📄 资产', icon: '🖥️', route: '/assets' },
    vulnerability: { category: '🐛 漏洞', icon: '🛡️', route: '/vulnerabilities' },
    poc: { category: '📝 POC', icon: '🎯', route: '/poc' },
    scan: { category: '🔍 扫描任务', icon: '📡', route: '/scans' },
  }
  const groups = {}
  for (const item of items) {
    const type = item.type || 'asset'
    const config = map[type] || map.asset
    if (!groups[type]) {
      groups[type] = { category: config.category, icon: config.icon, items: [] }
    }
    groups[type].items.push(item)
  }
  return Object.values(groups)
}

function moveDown() {
  if (!results.value.length) return
  const group = results.value[activeGroup.value]
  if (!group) return
  if (activeIndex.value < group.items.length - 1) {
    activeIndex.value++
  } else if (activeGroup.value < results.value.length - 1) {
    activeGroup.value++
    activeIndex.value = 0
  }
}

function moveUp() {
  if (!results.value.length) return
  if (activeIndex.value > 0) {
    activeIndex.value--
  } else if (activeGroup.value > 0) {
    activeGroup.value--
    activeIndex.value = results.value[activeGroup.value].items.length - 1
  }
}

function selectCurrent() {
  const group = results.value[activeGroup.value]
  if (!group) return
  const item = group.items[activeIndex.value]
  if (item) navigate(item)
}

function navigate(item) {
  close()
  const routeMap = {
    asset: `/assets/${item.id}`,
    vulnerability: '/vulnerabilities',
    poc: '/poc',
    scan: '/scans',
  }
  const path = routeMap[item.type] || '/dashboard'
  if (item.type === 'asset' && item.id) {
    router.push(`/assets/${item.id}`)
  } else {
    router.push(path)
  }
}

function handleKeydown(e) {
  if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
    e.preventDefault()
    if (visible.value) {
      close()
    } else {
      open()
    }
  }
}

onMounted(() => { document.addEventListener('keydown', handleKeydown) })
onUnmounted(() => { document.removeEventListener('keydown', handleKeydown); clearTimeout(searchTimer) })

defineExpose({ open, close })
</script>

<style scoped>
.global-search-overlay {
  position: fixed;
  inset: 0;
  z-index: 3000;
  background: rgba(0, 0, 0, 0.6);
  display: flex;
  justify-content: center;
  padding-top: 80px;
  backdrop-filter: blur(4px);
}

.global-search-container {
  width: 640px;
  max-height: 500px;
  background: #0d2137;
  border: 1px solid rgba(0, 212, 255, 0.15);
  border-radius: 12px;
  box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.search-input-wrap {
  display: flex;
  align-items: center;
  padding: 16px 20px;
  border-bottom: 1px solid rgba(0, 212, 255, 0.1);
  gap: 12px;
}

.search-icon {
  font-size: 18px;
  color: var(--text-muted);
  flex-shrink: 0;
}

.search-input {
  flex: 1;
  background: transparent;
  border: none;
  outline: none;
  font-size: 15px;
  color: #e0e0e0;
  font-family: inherit;
}

.search-input::placeholder { color: #5a6a7a; }

.search-kbd {
  font-size: 11px;
  background: rgba(255, 255, 255, 0.06);
  border: 1px solid rgba(255, 255, 255, 0.1);
  border-radius: 4px;
  padding: 2px 6px;
  color: #5a6a7a;
  font-family: monospace;
}

.search-results {
  flex: 1;
  overflow-y: auto;
  padding: 8px 0;
}

.result-group__header {
  padding: 8px 20px;
  font-size: 12px;
  color: #5a6a7a;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.5px;
}

.result-item {
  display: flex;
  align-items: center;
  padding: 10px 20px;
  gap: 12px;
  cursor: pointer;
  transition: background 0.15s;
}

.result-item:hover,
.result-item--active {
  background: rgba(0, 212, 255, 0.08);
}

.result-item__icon {
  font-size: 18px;
  flex-shrink: 0;
  width: 28px;
  text-align: center;
}

.result-item__content {
  flex: 1;
  min-width: 0;
}

.result-item__title {
  font-size: 14px;
  color: #e0e0e0;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.result-item__desc {
  font-size: 12px;
  color: var(--text-muted);
  margin-top: 2px;
}

.search-empty {
  padding: 40px 20px;
}

.search-placeholder {
  padding: 24px 20px;
  text-align: center;
}

.search-placeholder p {
  color: #5a6a7a;
  font-size: 13px;
  margin-bottom: 12px;
}

.search-hints {
  display: flex;
  gap: 16px;
  justify-content: center;
}

.search-hint {
  font-size: 13px;
  color: var(--text-muted);
  padding: 4px 12px;
  background: rgba(255, 255, 255, 0.04);
  border-radius: 6px;
}

/* Transition */
.search-fade-enter-active,
.search-fade-leave-active {
  transition: opacity 0.2s ease;
}

.search-fade-enter-from,
.search-fade-leave-to {
  opacity: 0;
}

.search-fade-enter-active .global-search-container {
  animation: searchSlideIn 0.2s ease;
}

@keyframes searchSlideIn {
  from { transform: translateY(-20px); opacity: 0; }
  to { transform: translateY(0); opacity: 1; }
}
</style>
