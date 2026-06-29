import hashlib
import threading
from typing import Optional
from services.engine_base import BaseEngine
from services.engines.web_scan_engine import WebSecurityEngine
from services.engines.nuclei_engine import NucleiEngine
from services.engines.sqlmap_engine import SqlmapEngine


class WebFullScanEngine(BaseEngine):
    name = "web_full"
    engine_type = "web"
    description = "综合Web扫描（安全头+CORS+Cookie+信息泄露+Nuclei漏洞+SQL注入检测）"

    def _binary(self) -> str:
        return ""

    def is_available(self) -> bool:
        return True

    def _scan(self, target: str, scan_type: str = "full", ports: str = "", **kwargs) -> dict:
        if not target.startswith(("http://", "https://")):
            target = f"https://{target}"

        # 拆分多目标（空格分隔的 URL 列表），逐个扫描
        targets = target.strip().split()
        if len(targets) > 1:
            all_merged = {"findings": [], "summary": {"total": 0, "by_engine": {}, "by_severity": {}, "dedup_removed": 0}}
            for t in targets:
                r = self._scan_single(t, scan_type, ports, **kwargs)
                all_merged["findings"].extend(r.get("findings", []))
            # 去重
            deduped = _deduplicate(all_merged["findings"])
            all_merged["findings"] = deduped
            all_merged["summary"]["total"] = len(deduped)
            for f in deduped:
                s = f.get("severity", "info")
                all_merged["summary"]["by_severity"][s] = all_merged["summary"].get("by_severity", {}).get(s, 0) + 1
            return all_merged
        return self._scan_single(target, scan_type, ports, **kwargs)

    def _scan_single(self, target: str, scan_type: str = "full", ports: str = "", **kwargs) -> dict:
        all_findings = []
        results = {}
        engines = []

        web_engine = WebSecurityEngine()
        nuclei_engine = NucleiEngine()
        sqlmap_engine = SqlmapEngine()

        if web_engine.is_available():
            engines.append(("web", web_engine))
        if nuclei_engine.is_available():
            engines.append(("nuclei", nuclei_engine))
        if sqlmap_engine.is_available():
            engines.append(("sqlmap", sqlmap_engine))

        threads = []
        lock = threading.Lock()

        def _run(engine_name: str, engine: BaseEngine):
            try:
                if engine_name == "sqlmap":
                    engine_scan_type = "quick"
                else:
                    engine_scan_type = scan_type
                r = engine.scan(target, engine_scan_type, ports, **kwargs)
                with lock:
                    results[engine_name] = r
            except Exception as e:
                with lock:
                    results[engine_name] = {"findings": [], "error": str(e)}

        for name, eng in engines:
            t = threading.Thread(target=_run, args=(name, eng))
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=300)

        engine_summaries = {}
        for name, r in results.items():
            findings = r.get("findings", [])
            engine_summaries[name] = {
                "findings_count": len(findings),
                "status": "ok" if not r.get("error") else "error",
                "error": r.get("error", ""),
            }
            for f in findings:
                f["_source_engine"] = name
                all_findings.append(f)

        deduped = _deduplicate(all_findings)

        summary = {
            "total": len(deduped),
            "by_engine": engine_summaries,
            "by_severity": {},
            "dedup_removed": len(all_findings) - len(deduped),
        }
        for f in deduped:
            s = f.get("severity", "info")
            summary["by_severity"][s] = summary["by_severity"].get(s, 0) + 1

        return {"findings": deduped, "summary": summary}


def _deduplicate(findings: list) -> list:
    seen = {}
    for f in findings:
        key = _finding_key(f)
        if key in seen:
            existing = seen[key]
            sources = existing.get("_source_engines", [])
            src = f.get("_source_engine", "")
            if src and src not in sources:
                sources.append(src)
            existing["_source_engines"] = sources
            sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            if sev_order.get(f.get("severity", "info"), 9) < sev_order.get(existing.get("severity", "info"), 9):
                existing["severity"] = f["severity"]
        else:
            f["_source_engines"] = [f.get("_source_engine", "")]
            seen[key] = f
    return list(seen.values())


def _finding_key(f: dict) -> str:
    title = (f.get("title") or "").lower().strip()
    host = (f.get("host") or "").lower().strip()
    content = f"{host}:{title}"
    return hashlib.md5(content.encode()).hexdigest()
