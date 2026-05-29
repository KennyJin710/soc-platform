import os
import secrets
from pathlib import Path
from typing import List, Optional

import yaml
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env", override=True)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="",
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # MySQL
    MYSQL_HOST: str = "localhost"
    MYSQL_PORT: int = 3306
    MYSQL_USER: str = "root"
    MYSQL_PASSWORD: str = ""
    MYSQL_DATABASE: str = "soc_platform"

    # Redis
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0
    REDIS_PASSWORD: str = ""
    REDIS_URL: str = ""

    # Direct URL override (Docker)
    DATABASE_URL: str = ""

    # App
    APP_HOST: str = "0.0.0.0"
    APP_PORT: int = 9090

    # JWT
    ACCESS_TOKEN_EXPIRE: int = 15 * 60
    REFRESH_TOKEN_EXPIRE: int = 7 * 24 * 3600

    # Rate limiting
    LOGIN_RATE_LIMIT: int = 5
    LOGIN_RATE_WINDOW: int = 300
    API_RATE_LIMIT: int = 120
    API_RATE_WINDOW: int = 60

    # Security
    DEFAULT_ADMIN_PASSWORD: str = "Admin@2026"
    CORS_ORIGINS: str = "http://10.128.16.59:29480,http://localhost:29480,http://localhost:9090"

    # DB
    DB_ECHO: bool = False

    # Scan
    SCAN_CONCURRENCY: int = 10

    # Wazuh SIEM
    WAZUH_API_URL: str = "https://wazuh-manager:55000"
    WAZUH_API_USER: str = "wazuh"
    WAZUH_API_PASS: str = ""
    WAZUH_INDEXER_URL: str = "https://wazuh-indexer:9200"
    WAZUH_INDEXER_USER: str = "admin"
    WAZUH_INDEXER_PASS: str = ""

    # Paths
    SSL_CERT: str = str(BASE_DIR / "ssl" / "cert.pem")
    SSL_KEY: str = str(BASE_DIR / "ssl" / "key.pem")
    REPORTS_DIR: str = str(BASE_DIR / "reports")
    TEMPLATES_DIR: str = str(BASE_DIR / "templates")
    FRONTEND_DIST: str = str(BASE_DIR / ".." / "frontend" / "dist")
    DEBUG: bool = False

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def database_url(self) -> str:
        if self.DATABASE_URL:
            return self.DATABASE_URL
        return (
            f"mysql+pymysql://{self.MYSQL_USER}:{self.MYSQL_PASSWORD}"
            f"@{self.MYSQL_HOST}:{self.MYSQL_PORT}/{self.MYSQL_DATABASE}"
            f"?charset=utf8mb4"
        )

    @property
    def async_database_url(self) -> str:
        url = self.database_url
        return url.replace("mysql+pymysql", "mysql+aiomysql")

    @property
    def redis_url(self) -> str:
        if self.REDIS_URL:
            return self.REDIS_URL
        auth = f":{self.REDIS_PASSWORD}@" if self.REDIS_PASSWORD else ""
        return f"redis://{auth}{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"


def _load_yaml_settings() -> dict:
    yaml_path = BASE_DIR / "config" / "settings.yaml"
    if not yaml_path.exists():
        return {}
    with open(yaml_path, "r") as f:
        data = yaml.safe_load(f) or {}
    flat = {}
    for k, v in data.items():
        if isinstance(v, dict):
            for sk, sv in v.items():
                flat[f"{k}_{sk}".upper()] = sv
        else:
            flat[k.upper()] = v
    return flat


SECRET_KEY_PATH = BASE_DIR / ".secret_key"


def get_or_create_secret_key() -> str:
    if SECRET_KEY_PATH.exists():
        return SECRET_KEY_PATH.read_text().strip()
    key = secrets.token_hex(32)
    SECRET_KEY_PATH.write_text(key)
    SECRET_KEY_PATH.chmod(0o600)
    return key


def get_settings() -> Settings:
    return Settings()


settings = get_settings()

# Backward-compatible exports
SECRET_KEY = get_or_create_secret_key()
ACCESS_TOKEN_EXPIRE = settings.ACCESS_TOKEN_EXPIRE
REFRESH_TOKEN_EXPIRE = settings.REFRESH_TOKEN_EXPIRE
REPORTS_DIR = settings.REPORTS_DIR
PORT = settings.APP_PORT
