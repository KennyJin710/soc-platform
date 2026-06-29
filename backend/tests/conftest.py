"""Shared test configuration — SQLite in-memory DB, mocked Redis."""
import sys
import os
from unittest.mock import MagicMock, patch
import sqlalchemy
import pytest
from fastapi.testclient import TestClient

# Ensure backend dir is on sys.path so imports work
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

# Patch os.path.isdir before main import to prevent StaticFiles crash
_original_isdir = os.path.isdir
def _safe_isdir(path):
    if "frontend" in str(path) and "dist" in str(path):
        return False
    return _original_isdir(path)
os.path.isdir = _safe_isdir

# ── Create test SQLite engine BEFORE importing any backend module ───
# Use StaticPool so the SAME connection is shared across threads.
# This is critical: FastAPI TestClient runs app endpoints in worker threads,
# and SQLite :memory: databases are per-connection. Without StaticPool,
# the test thread and app thread see different databases.
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

from sqlalchemy import create_engine, event
from sqlalchemy.pool import StaticPool
from sqlalchemy.orm import sessionmaker

_test_engine = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
    # StaticPool needs an absolute ref; create_all must happen before any query
)

_TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_test_engine)

@event.listens_for(_test_engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

# Save original create_engine and mock it to strip MySQL-only kwargs
_original_create_engine = sqlalchemy.create_engine
def _safe_create_engine(url, **kwargs):
    if "sqlite" in str(url):
        for key in ("pool_size", "max_overflow", "pool_recycle", "pool_pre_ping", "pool_timeout", "pool_use_lifo"):
            kwargs.pop(key, None)
    return _original_create_engine(url, **kwargs)

# Apply the patch at the sqlalchemy level before any backend import
sqlalchemy.create_engine = _safe_create_engine

# Now import backend modules safely
from core.database import Base, get_db
import core.database as _db_mod
_db_mod.engine = _test_engine
_db_mod.SessionLocal = _TestSessionLocal

from models.models import User, Asset, Vulnerability, AlertRule, Alert, AuditLog

# Restore original create_engine for tests
sqlalchemy.create_engine = _original_create_engine


def _create_test_app():
    """Create app with overridden dependencies, bypassing lifespan."""
    import main as _main_module

    # Patch all init functions called in lifespan to be no-ops
    _main_module.ensure_admin = MagicMock()
    _main_module.init_templates = MagicMock()
    _main_module._generate_ssl_cert = MagicMock()
    _main_module.check_db_connection = MagicMock(return_value=True)
    _main_module.init_db = MagicMock()
    _main_module.SessionLocal = _TestSessionLocal

    # Patch all service init modules that lifespan imports
    import services.init_remediations
    services.init_remediations.init_remediations = MagicMock()
    import services.init_scan_templates
    services.init_scan_templates.init_scan_templates = MagicMock()
    import services.init_compliance
    services.init_compliance.init_compliance = MagicMock()
    import services.scheduler
    services.scheduler.scheduler = MagicMock()
    services.scheduler.scheduler.start = MagicMock()
    services.scheduler.scheduler.stop = MagicMock()

    from main import app
    return app


_app = None

def get_app():
    global _app
    if _app is None:
        _app = _create_test_app()
    return _app


def override_get_db():
    db = _TestSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(autouse=True)
def setup_db():
    # Reset global rate limit state
    import core.rate_limit as rl_mod
    rl_mod._fallback_attempts.clear()
    # Create all tables if not exist
    Base.metadata.create_all(bind=_test_engine)
    yield
    # Reset global state
    from services.token_blacklist import _fallback_blacklist
    _fallback_blacklist.clear()
    import core.audit as audit_mod
    audit_mod._last_hash = ""
    rl_mod._fallback_attempts.clear()


@pytest.fixture
def client():
    app = get_app()
    from core.database import get_db as _route_get_db
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[_route_get_db] = override_get_db
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture
def db_session():
    return _TestSessionLocal()


@pytest.fixture
def test_user(db_session):
    import uuid
    from core.auth import hash_password
    uid = str(uuid.uuid4())[:8]
    user = User(
        id=str(uuid.uuid4()),
        username=f"testuser_{uid}",
        password_hash=hash_password("Test@12345"),
        role="security_admin",
        display_name="Test User",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def test_viewer(db_session):
    import uuid
    from core.auth import hash_password
    uid = str(uuid.uuid4())[:8]
    user = User(
        id=str(uuid.uuid4()),
        username=f"viewer_{uid}",
        password_hash=hash_password("Viewer@12345"),
        role="viewer",
        display_name="Viewer",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def test_analyst(db_session):
    import uuid
    from core.auth import hash_password
    uid = str(uuid.uuid4())[:8]
    user = User(
        id=str(uuid.uuid4()),
        username=f"analyst_{uid}",
        password_hash=hash_password("Analyst@12345"),
        role="security_analyst",
        display_name="Analyst",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture
def auth_headers(test_user):
    from core.auth import create_access_token
    token = create_access_token(test_user.id, test_user.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def viewer_headers(test_viewer):
    from core.auth import create_access_token
    token = create_access_token(test_viewer.id, test_viewer.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def analyst_headers(test_analyst):
    from core.auth import create_access_token
    token = create_access_token(test_analyst.id, test_analyst.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def test_asset(db_session):
    import uuid
    asset = Asset(
        id=str(uuid.uuid4()),
        ip_address="192.168.1.100",
        hostname="test-server",
        asset_type="server",
        criticality="high",
    )
    db_session.add(asset)
    db_session.commit()
    db_session.refresh(asset)
    return asset


@pytest.fixture
def mock_redis():
    with patch("services.token_blacklist._get_redis", return_value=None):
        yield
