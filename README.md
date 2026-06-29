# SOC Platform v5.0.0

Security Operations Center — 安全运营平台

## 架构

```
┌──────────────┐   ┌──────────────┐   ┌──────────────┐
│  Frontend     │──▶│  Backend     │──▶│  MySQL/Redis  │
│  Vue 3 + NG  │   │  FastAPI     │   │              │
└──────────────┘   └──────┬───────┘   └──────────────┘
                          │
                   ┌──────▼───────┐
                   │ Celery Worker│
                   │ + Beat       │
                   └──────────────┘
```

## 技术栈

- **Backend**: Python 3.13 + FastAPI + SQLAlchemy 2.0 + Celery
- **Frontend**: Vue 3 + Vite + Element Plus + Nginx
- **Database**: MySQL 8.0 + Redis 7
- **Infra**: Docker Compose
- **Scanning**: Nmap / Masscan / Nuclei / SQLMap / ZAP

## 快速开始

```bash
# 1. 环境配置
cp .env.example .env
# 编辑 .env 填入真实值

# 2. 构建并启动
docker compose build
docker compose up -d

# 3. 验证
curl http://localhost:9090/api/v1/system/health
```

## CI/CD

- **CI**: push to main 自动触发 lint + test + build validation
- **Deploy**: GitHub Actions → Deploy to Production → 手动审批后部署

## 目录结构

```
├── .github/workflows/   # CI/CD
├── backend/              # FastAPI 后端
│   ├── api/             # 认证与权限
│   ├── core/            # 配置、数据库、缓存
│   ├── models/          # SQLAlchemy 模型
│   ├── routers/         # API 路由
│   ├── services/        # 业务逻辑
│   ├── tasks/           # Celery 任务
│   └── templates/       # 报告模板
├── frontend/             # Vue 3 前端
├── deploy/              # 部署配置
├── scripts/             # 工具脚本
└── docker-compose.yml
```
