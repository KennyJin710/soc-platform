import os
import sys
import uuid
import logging
import traceback
from datetime import datetime, timezone
from datetime import timedelta
_BJT = timezone(timedelta(hours=8))
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.exc import SQLAlchemyError
import re

from core.config import settings, BASE_DIR
from core.database import init_db, SessionLocal, check_db_connection
from core.auth import hash_password
from core.rate_limit import api_rate_limit
from core.audit import get_last_hash
from core.logging import get_logger, set_request_id
from models.models import User
from routers import auth, dashboard, assets, scans, vulnerabilities, alerts, reports, system, workorders, remediations, credentials, threat_intel, events, asset_topology, asset_criticality, correlation, attack_matrix, siem

logger = get_logger(__name__)


def _ensure_dirs():
    for d in [os.path.dirname(settings.SSL_CERT), settings.REPORTS_DIR, settings.TEMPLATES_DIR]:
        os.makedirs(d, exist_ok=True)


def _generate_ssl_cert():
    if os.path.exists(settings.SSL_CERT) and os.path.exists(settings.SSL_KEY):
        return
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "SOC Platform"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SOC"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(_BJT))
        .not_valid_after(datetime.now(_BJT).replace(year=datetime.now().year + 10))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").IPv4Address("0.0.0.0"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    with open(settings.SSL_KEY, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    with open(settings.SSL_CERT, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def ensure_admin():
    db = SessionLocal()
    try:
        admin = db.query(User).filter(User.username == "admin").first()
        if not admin:
            admin = User(
                id=str(uuid.uuid4()), username="admin",
                password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
                role="security_admin", display_name="Administrator", is_active=True,
            )
            db.add(admin)
            db.commit()
    finally:
        db.close()


def init_templates(db):
    from models.models import ScanTemplate
    try:
        if db.query(ScanTemplate).filter(ScanTemplate.is_builtin == True).first():
            return
        builtin = [
            {"name": "全端口扫描", "description": "对目标进行1-65535全端口扫描，T3时序模板", "engine": "nmap", "scan_type": "full", "ports": "1-65535", "strategy": "T3", "config": "{\"timing_template\": \"T3\"}"},
            {"name": "Web漏洞深度检测", "description": "使用Nuclei对常见Web端口进行漏洞扫描", "engine": "nuclei", "scan_type": "cves", "ports": "80,443,8080,8443", "strategy": "", "config": "{\"severity\": \"critical,high,medium\"}"},

            {"name": "内网横向渗透预检", "description": "检测内网常见高危服务端口", "engine": "nmap", "scan_type": "custom", "ports": "22,445,3389,5900,6379,3306,1433,6443", "strategy": "service", "config": "{\"scan_type\": \"lateral_movement\"}"},
            {"name": "数据库安全审计", "description": "全面数据库弱口令和配置安全检查", "engine": "database", "scan_type": "mysql", "ports": "3306,5432,1433,6379,27017", "strategy": "", "config": "{\"db_type\": \"all\"}"},
        ]
        for item in builtin:
            db.add(ScanTemplate(
                id=str(uuid.uuid4()), is_builtin=True,
                created_at=datetime.now(_BJT),
                **{k: v for k, v in item.items()},
            ))
        db.commit()
    finally:
        db.close()


async def lifespan(app: FastAPI):
    _ensure_dirs()
    _generate_ssl_cert()
    if not check_db_connection():
        logger.error("Cannot connect to MySQL, exiting")
        sys.exit(1)
    init_db()
    ensure_admin()
    init_templates(SessionLocal())
    from services.init_remediations import init_remediations
    init_remediations(SessionLocal())
    from services.init_scan_templates import init_scan_templates
    init_scan_templates(SessionLocal())

    from services.scheduler import scheduler
    scheduler.start()
    logger.info("SOC Platform started on %s:%s", settings.APP_HOST, settings.APP_PORT)
    yield
    scheduler.stop()
    logger.info("SOC Platform stopped")


app = FastAPI(title="SOC Platform", version="5.0.0", lifespan=lifespan, redirect_slashes=True)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_SECURITY_HEADERS = {
    "X-Frame-Options": "SAMEORIGIN",
    "X-XSS-Protection": "1; mode=block",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self';",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Permitted-Cross-Domain-Policies": "none",
}


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def send_with_headers(msg):
            if msg["type"] == "http.response.start":
                hdrs = list(msg.get("headers", []))
                for k, v in _SECURITY_HEADERS.items():
                    hdrs.append((k.encode(), v.encode()))
                msg["headers"] = hdrs
            await send(msg)
        await self.app(scope, receive, send_with_headers)


app.add_middleware(SecurityHeadersMiddleware)


@app.middleware("http")
async def no_cache_api_middleware(request: Request, call_next):
    """Add Cache-Control headers to API responses."""
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/api/"):
        # 高频只读接口允许 5s 短期缓存（nginx 也做了 proxy_cache 控制）
        if request.method == "GET" and any(p in path for p in ("/dashboard", "/assets")):
            response.headers["Cache-Control"] = "public, max-age=5, stale-while-revalidate=10"
        else:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
    return response


_XSS_PATTERN = re.compile(r'<script|\.\.[/\\]', re.IGNORECASE)


@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    rid = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    set_request_id(rid)
    request.state.request_id = rid
    response = await call_next(request)
    response.headers["X-Request-ID"] = rid
    return response


@app.middleware("http")
async def input_validation_middleware(request: Request, call_next):
    check_str = str(request.query_params)
    if _XSS_PATTERN.search(check_str):
        return Response(status_code=403, content='{"detail":"Forbidden"}', media_type="application/json")
    if request.method in ("POST", "PUT", "PATCH") and request.headers.get("content-type", "").startswith("application/json"):
        try:
            body = await request.body()
            if body and _XSS_PATTERN.search(body.decode("utf-8", errors="ignore")):
                return Response(status_code=403, content='{"detail":"Forbidden"}', media_type="application/json")
        except Exception:
            pass
    return await call_next(request)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if not request.url.path.startswith("/api/"):
        return await call_next(request)
    try:
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            from core.rate_limit import write_rate_limit
            write_rate_limit(request)
        else:
            from core.rate_limit import api_rate_limit
            api_rate_limit(request)
    except Exception:
        return Response(status_code=429, content='{"detail":"Rate limit exceeded"}', media_type="application/json")
    return await call_next(request)


@app.exception_handler(SQLAlchemyError)
async def sqlalchemy_exception_handler(request: Request, exc: SQLAlchemyError):
    logger.error("DB error: %s\n%s", exc, traceback.format_exc())
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": {"code": 500, "message": "Database error", "detail": "Internal server error"},
        },
    )


@app.exception_handler(ValueError)
async def value_error_handler(request: Request, exc: ValueError):
    logger.warning("Validation error: %s", exc)
    return JSONResponse(
        status_code=422,
        content={
            "success": False,
            "error": {"code": 422, "message": str(exc), "detail": None},
        },
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled exception: %s\n%s", exc, traceback.format_exc())
    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "error": {"code": 500, "message": "Internal server error", "detail": "Internal server error"},
        },
    )


# ---- v1 routers (DEPRECATED — retained for backward compatibility) ----
ROUTERS_V1 = [
    (auth, "/auth"), (dashboard, "/dashboard"), (assets, "/assets"),
    (scans, "/scans"), (vulnerabilities, "/vulnerabilities"),
    (alerts, "/alerts"), (reports, "/reports"), (system, "/system"),
    (workorders, "/workorders"),
    (remediations, "/remediations"),

    (credentials, "/credentials"),
    (threat_intel, "/threat_intel"),
    (events, "/events"),
    (correlation, "/correlation"),
    (asset_topology, "/asset-topology"),
    (asset_criticality, "/asset-criticality"),
    (attack_matrix, "/attack-matrix"),
    (siem, "/siem"),
]
for module, sub_prefix in ROUTERS_V1:
    app.include_router(module.router, prefix=f"/api/v1{sub_prefix}")

# ---- v2 routers (new API) ----
try:
    from api.v2 import router as v2_router
    app.include_router(v2_router)
    logger.info("API v2 routes registered")
except ImportError as e:
    logger.warning("API v2 router not available: %s", e)

frontend_dist = str(BASE_DIR / ".." / "frontend" / "dist")
if os.path.isdir(frontend_dist):
    app.mount("/assets", StaticFiles(directory=os.path.join(frontend_dist, "assets")), name="static")


@app.middleware("http")
async def spa_middleware(request: Request, call_next):
    if request.url.path.startswith("/api/") or request.url.path.startswith("/docs") or request.url.path.startswith("/openapi"):
        return await call_next(request)
    path = request.url.path
    file_path = os.path.join(frontend_dist, path.lstrip("/")) if os.path.isdir(frontend_dist) else ""
    if file_path and os.path.isfile(file_path):
        from starlette.responses import FileResponse
        return FileResponse(file_path)
    if os.path.isdir(frontend_dist):
        from starlette.responses import FileResponse
        index = os.path.join(frontend_dist, "index.html")
        if os.path.isfile(index):
            return FileResponse(index)
    return await call_next(request)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=settings.APP_HOST, port=settings.APP_PORT,
                ssl_certfile=settings.SSL_CERT, ssl_keyfile=settings.SSL_KEY, server_header=False)

# ---- v2 route aliases under /api/v1 (for frontend compatibility) ----
try:
    from api.v2 import (
        notifications as _v2_notif,
        poc as _v2_poc,
        webhook as _v2_webhook,
        search as _v2_search,
    )
    app.include_router(_v2_notif.router, prefix="/api/v1/notifications", tags=["notifications-alias"])
    app.include_router(_v2_poc.router, prefix="/api/v1/poc", tags=["poc-alias"])
    app.include_router(_v2_webhook.router, prefix="/api/v1/webhooks", tags=["webhooks-alias"])
    app.include_router(_v2_search.router, prefix="/api/v1/search", tags=["search-alias"])
    # threat_intel 已在 v1 路由中注册（/api/v1/threat_intel），通过 v2 proxy 自动同步
    logger.info("v2 route aliases registered under /api/v1")
except ImportError as e:
    logger.warning("Failed to register v2 aliases: %s", e)
