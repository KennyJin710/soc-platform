"""API v2 package — new versioned router."""

from fastapi import APIRouter

router = APIRouter(prefix="/api/v2")

from api.v2 import (
    auth, users, assets, scans, vulnerabilities, credentials,
    alerts, reports, webhook, poc, search, notifications,
    dashboard, threat_intel, correlation, system,
)

router.include_router(auth.router, prefix="/auth", tags=["认证"])
router.include_router(users.router, prefix="/users", tags=["用户管理"])
router.include_router(assets.router, prefix="/assets", tags=["资产管理"])
router.include_router(scans.router, prefix="/scans", tags=["扫描任务"])
router.include_router(vulnerabilities.router, prefix="/vulnerabilities", tags=["漏洞管理"])
router.include_router(credentials.router, prefix="/credentials", tags=["凭证管理"])
router.include_router(alerts.router, prefix="/alerts", tags=["告警管理"])
router.include_router(reports.router, prefix="/reports", tags=["报告中心"])
router.include_router(webhook.router, prefix="/webhooks", tags=["Webhook"])
router.include_router(poc.router, prefix="/poc", tags=["POC管理"])
router.include_router(search.router, prefix="/search", tags=["全局搜索"])
router.include_router(notifications.router, prefix="/notifications", tags=["通知"])
router.include_router(dashboard.router, prefix="/dashboard", tags=["态势感知"])
router.include_router(threat_intel.router, prefix="/threat-intel", tags=["威胁情报"])
router.include_router(correlation.router, prefix="/correlation", tags=["关联分析"])
router.include_router(system.router, prefix="/system", tags=["系统管理"])
