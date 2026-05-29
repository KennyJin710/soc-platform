from enum import Enum
from pydantic import BaseModel, Field
from typing import Optional


class AssetTypeEnum(str, Enum):
    physical_server = "physical_server"
    virtual_machine = "virtual_machine"
    storage = "storage"
    network_device = "network_device"
    management_console = "management_console"
    database_server = "database_server"
    store_backend = "store_backend"
    unknown = "unknown"


class ImportTypeEnum(str, Enum):
    idc = "idc"
    store = "store"


class AssetImportError(BaseModel):
    row: int
    ip: str = ""
    reason: str


class AssetImportResult(BaseModel):
    success_count: int = 0
    skip_count: int = 0
    error_count: int = 0
    errors: list[AssetImportError] = []
