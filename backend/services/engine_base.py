import subprocess
from abc import ABC, abstractmethod


class BaseEngine(ABC):
    name: str = ""
    engine_type: str = ""
    description: str = ""

    def is_available(self) -> bool:
        return self._cmd_exists(self._binary())

    def scan(self, target: str, scan_type: str, ports: str = "", **kwargs) -> dict:
        if not self.is_available():
            raise RuntimeError(f"{self.name} is not installed")
        return self._scan(target, scan_type, ports, **kwargs)

    @abstractmethod
    def _scan(self, target: str, scan_type: str, ports: str, **kwargs) -> dict:
        ...

    def _binary(self) -> str:
        return ""

    @staticmethod
    def _cmd_exists(cmd: str) -> bool:
        try:
            subprocess.run(["which", cmd], capture_output=True, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

    @staticmethod
    def _run_cmd(cmd: list, timeout: int = 300) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    @staticmethod
    def _build_summary(findings: list) -> dict:
        s = {"total": len(findings), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info").lower()
            if sev in s:
                s[sev] += 1
        return s
