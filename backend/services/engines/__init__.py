from services.engines.nmap_engine import NmapEngine
from services.engines.masscan_engine import MasscanEngine
from services.engines.nuclei_engine import NucleiEngine
from services.engines.web_scan_engine import WebSecurityEngine
from services.engines.zap_engine import ZAPEngine
from services.engines.sqlmap_engine import SqlmapEngine
from services.engines.trivy_engine import TrivyEngine
from services.engines.database_engine import DatabaseEngine
from services.engines.db_audit_engine import DbAuditEngine
from services.engines.auth_scan_engine import AuthScanEngine
from services.engines.web_full_engine import WebFullScanEngine
from services.engines.mail_security_engine import MailSecurityEngine

ALL_ENGINES = [MasscanEngine, NmapEngine, NucleiEngine, WebSecurityEngine, WebFullScanEngine, ZAPEngine, SqlmapEngine, TrivyEngine, DatabaseEngine, DbAuditEngine, AuthScanEngine, MailSecurityEngine]
ENGINE_MAP = {e.name: e for e in ALL_ENGINES}
