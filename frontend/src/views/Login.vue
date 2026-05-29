<template>
  <div class="login-page">
    <!-- 动态网格背景 -->
    <div class="login-bg">
      <canvas ref="canvasRef" class="bg-canvas"></canvas>
      <div class="bg-overlay"></div>
    </div>

    <!-- 登录卡片 -->
    <div class="login-card">
      <!-- 品牌 -->
      <div class="brand">
        <div class="brand-icon">
          <svg viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg" width="48" height="48">
            <rect x="4" y="4" width="40" height="40" rx="12" stroke="url(#login-logo-grad)" stroke-width="2" fill="none"/>
            <path d="M15 24l6 6 12-12" stroke="url(#login-logo-grad)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
            <circle cx="24" cy="24" r="20" stroke="url(#login-logo-grad)" stroke-width="0.5" stroke-dasharray="3 3" opacity="0.3"/>
            <defs>
              <linearGradient id="login-logo-grad" x1="4" y1="4" x2="44" y2="44">
                <stop stop-color="#38bdf8"/><stop offset="1" stop-color="#a78bfa"/>
              </linearGradient>
            </defs>
          </svg>
        </div>
        <h1 class="brand-title">SecOps</h1>
        <p class="brand-subtitle">安全运维平台</p>
      </div>

      <!-- 分隔线 -->
      <div class="divider"><span></span></div>

      <!-- 表单 -->
      <el-form ref="formRef" :model="form" :rules="rules" @submit.prevent="handleLogin" class="login-form">
        <el-form-item prop="username">
          <el-input
            v-model="form.username"
            placeholder="请输入用户名"
            prefix-icon="User"
            size="large"
            clearable
          />
        </el-form-item>
        <el-form-item prop="password">
          <el-input
            v-model="form.password"
            type="password"
            placeholder="请输入密码"
            prefix-icon="Lock"
            size="large"
            show-password
            @keyup.enter="handleLogin"
          />
        </el-form-item>
        <el-form-item>
          <el-button
            type="primary"
            size="large"
            class="login-btn"
            :loading="loading"
            @click="handleLogin"
          >
            <span v-if="!loading">登 录</span>
            <span v-else>验证中...</span>
          </el-button>
        </el-form-item>
      </el-form>

      <p class="login-hint">安全运维一体化平台 · v4.1.0</p>
    </div>

    <!-- 底部版权 -->
    <div class="login-footer">
      <span>© 2026 SecOps Platform</span>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, onUnmounted } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { useUserStore } from '../stores/user'

const router = useRouter()
const store = useUserStore()
const formRef = ref()
const canvasRef = ref()
const loading = ref(false)
let animFrame = null

const form = reactive({ username: '', password: '' })
const rules = {
  username: [{ required: true, message: '请输入用户名', trigger: 'blur' }],
  password: [{ required: true, message: '请输入密码', trigger: 'blur' }],
}

async function handleLogin() {
  await formRef.value.validate()
  loading.value = true
  try {
    await store.login(form.username, form.password)
    ElMessage.success('登录成功')
    router.push('/dashboard')
  } catch (e) {
    ElMessage.error(e.response?.data?.detail || '登录失败')
  } finally {
    loading.value = false
  }
}

/* ── 网格动画背景 ── */
function initGrid() {
  const canvas = canvasRef.value
  if (!canvas) return
  const ctx = canvas.getContext('2d')
  let w, h, cols, rows
  const cellSize = 60
  const points = []

  function resize() {
    w = canvas.width = window.innerWidth
    h = canvas.height = window.innerHeight
    cols = Math.ceil(w / cellSize) + 1
    rows = Math.ceil(h / cellSize) + 1
    points.length = 0
    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        points.push({
          x: c * cellSize,
          y: r * cellSize,
          baseX: c * cellSize,
          baseY: r * cellSize,
          phase: Math.random() * Math.PI * 2,
          speed: 0.003 + Math.random() * 0.005,
          amplitude: 3 + Math.random() * 6,
        })
      }
    }
  }

  let time = 0
  function draw() {
    time++
    ctx.clearRect(0, 0, w, h)

    // 更新点位置
    for (const p of points) {
      p.x = p.baseX + Math.sin(time * p.speed + p.phase) * p.amplitude
      p.y = p.baseY + Math.cos(time * p.speed * 0.8 + p.phase) * p.amplitude
    }

    // 画连线
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.06)'
    ctx.lineWidth = 0.5
    for (const p of points) {
      for (const q of points) {
        const dx = p.x - q.x
        const dy = p.y - q.y
        if (Math.abs(dx) <= cellSize && Math.abs(dy) <= cellSize && (dx !== 0 || dy !== 0)) {
          ctx.beginPath()
          ctx.moveTo(p.x, p.y)
          ctx.lineTo(q.x, q.y)
          ctx.stroke()
        }
      }
    }

    // 画点
    ctx.fillStyle = 'rgba(56, 189, 248, 0.15)'
    for (const p of points) {
      ctx.beginPath()
      ctx.arc(p.x, p.y, 1.2, 0, Math.PI * 2)
      ctx.fill()
    }

    animFrame = requestAnimationFrame(draw)
  }

  resize()
  window.addEventListener('resize', resize)
  draw()
}

onMounted(() => initGrid())
onUnmounted(() => {
  if (animFrame) cancelAnimationFrame(animFrame)
})
</script>

<style scoped>
.login-page {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  position: relative;
  overflow: hidden;
  background: var(--bg-base);
}

/* 背景 */
.login-bg {
  position: fixed;
  inset: 0;
  z-index: 0;
}
.bg-canvas {
  width: 100%;
  height: 100%;
}
.bg-overlay {
  position: absolute;
  inset: 0;
  background: radial-gradient(ellipse at 50% 50%, transparent 0%, var(--bg-base) 70%);
  pointer-events: none;
}

/* 登录卡片 */
.login-card {
  position: relative;
  z-index: 1;
  width: 400px;
  padding: 40px 36px 32px;
  background: rgba(17, 24, 39, 0.85);
  backdrop-filter: blur(20px) saturate(1.2);
  -webkit-backdrop-filter: blur(20px) saturate(1.2);
  border-radius: var(--radius-lg);
  border: 1px solid var(--border-primary);
  box-shadow:
    0 8px 32px rgba(0, 0, 0, 0.5),
    0 0 80px rgba(56, 189, 248, 0.04);
}

/* 品牌 */
.brand {
  text-align: center;
  margin-bottom: 28px;
}
.brand-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 16px;
}
.brand-title {
  font-size: 26px;
  font-weight: 800;
  letter-spacing: 2px;
  margin: 0 0 6px;
  background: linear-gradient(135deg, #38bdf8 0%, #a78bfa 100%);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  background-clip: text;
}
.brand-subtitle {
  color: var(--text-muted);
  font-size: 14px;
  margin: 0;
  letter-spacing: 4px;
}

/* 分隔线 */
.divider {
  margin: 0 0 28px;
  position: relative;
  height: 1px;
  background: var(--border-subtle);
}
.divider span {
  position: absolute;
  left: 50%;
  top: 50%;
  transform: translate(-50%, -50%);
  width: 40px;
  height: 3px;
  border-radius: 2px;
  background: linear-gradient(90deg, #38bdf8, #a78bfa);
}

/* 表单 */
.login-form :deep(.el-input__wrapper) {
  background: var(--bg-overlay);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
  box-shadow: none;
  transition: border-color var(--transition-fast);
}
.login-form :deep(.el-input__wrapper:hover) {
  border-color: var(--border-hover);
}
.login-form :deep(.el-input__wrapper.is-focus) {
  border-color: var(--color-primary);
  box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.1);
}
.login-form :deep(.el-input__prefix .el-icon) {
  color: var(--text-muted);
}

.login-btn {
  width: 100%;
  height: 42px;
  border-radius: var(--radius-sm);
  font-size: 15px;
  font-weight: 600;
  letter-spacing: 2px;
  background: linear-gradient(135deg, #38bdf8 0%, #6366f1 100%);
  border: none;
  transition: all var(--transition-normal);
}
.login-btn:hover {
  transform: translateY(-1px);
  box-shadow: 0 4px 16px rgba(56, 189, 248, 0.3);
}

.login-hint {
  text-align: center;
  color: var(--text-muted);
  font-size: 12px;
  margin: 20px 0 0;
  opacity: 0.6;
}

/* 底部版权 */
.login-footer {
  position: relative;
  z-index: 1;
  margin-top: 40px;
  color: var(--text-muted);
  font-size: 12px;
  opacity: 0.4;
}
</style>
