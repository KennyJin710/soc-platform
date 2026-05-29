import logging
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from sqlalchemy.exc import SQLAlchemyError

from core.config import settings
import redis

logger = logging.getLogger(__name__)

_redis_client = None


def get_redis_client():
    global _redis_client
    if _redis_client is None:
        _redis_client = redis.from_url(settings.redis_url, decode_responses=True)
    return _redis_client

engine = create_engine(
    settings.database_url,
    pool_size=10,
    max_overflow=20,
    pool_recycle=3600,
    pool_pre_ping=True,
    echo=settings.DB_ECHO,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Initialize DB: run Alembic migrations, then create_all as fallback for missing tables."""
    import subprocess
    import sys
    alembic_ini = str(Path(__file__).resolve().parent.parent / "alembic.ini")
    try:
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "-c", alembic_ini, "upgrade", "head"],
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode == 0:
            logger.info("Alembic migrations applied successfully")
        else:
            logger.warning("Alembic migration failed (fallback to create_all): %s", result.stderr[:500])
            Base.metadata.create_all(bind=engine)
    except Exception as e:
        logger.warning("Alembic not available, falling back to create_all: %s", e)
        Base.metadata.create_all(bind=engine)


def check_db_connection() -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(__import__("sqlalchemy").text("SELECT 1"))
        logger.info("MySQL connection OK: %s:%s/%s",
                     settings.MYSQL_HOST, settings.MYSQL_PORT, settings.MYSQL_DATABASE)
        return True
    except SQLAlchemyError as e:
        logger.error("MySQL connection failed: %s", e)
        return False
