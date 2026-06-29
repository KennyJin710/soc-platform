#!/usr/bin/env python3
"""
代码质量基线对比工具 — 跟踪代码质量变化趋势

P2 周末定时任务集成说明:
  此脚本应在 P2 周末定时任务中运行，与上周末基线对比。
  建议 cron 表达式: 0 9 * * 6 (每周六 09:00 执行)
  用法: python3 scripts/code_quality_baseline.py backend/
"""
import os
import re
import json
import sys
from datetime import datetime
from pathlib import Path

BASELINE_DIR = Path(__file__).resolve().parent.parent / ".quality"
BASELINE_FILE = BASELINE_DIR / "baseline_latest.json"


def scan_directory(root: str) -> dict:
    """扫描 Python 文件，收集质量指标"""
    stats = {
        "timestamp": datetime.now().isoformat(),
        "files": {},
        "summary": {
            "total_files": 0,
            "total_loc": 0,  # lines of code (不含空行注释)
            "total_complexity": 0,
            "total_functions": 0,
            "total_classes": 0,
            "total_todos": 0,
        }
    }

    complexity_keywords = r'\b(if|elif|else|for|while|try|except|with|and|or)\b'

    for py_file in Path(root).rglob("*.py"):
        # 排除测试、迁移、__pycache__
        rel = py_file.relative_to(root)
        parts = str(rel).split(os.sep)
        if any(skip in parts for skip in ["__pycache__", "tests", "alembic", ".venv", "migrations"]):
            continue

        content = py_file.read_text(errors="ignore")
        lines = content.splitlines()

        loc = 0
        todos = 0
        for line in lines:
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and not stripped.startswith('"""') and not stripped.startswith("'''"):
                loc += 1
            if re.search(r'#\s*(TODO|FIXME|HACK|XXX)', stripped, re.IGNORECASE):
                todos += 1

        complexity = len(re.findall(complexity_keywords, content))
        functions = len(re.findall(r'^\s*def\s+', content, re.MULTILINE))
        classes = len(re.findall(r'^\s*class\s+', content, re.MULTILINE))

        stats["files"][str(rel)] = {
            "loc": loc,
            "complexity": complexity,
            "functions": functions,
            "classes": classes,
            "todos": todos,
        }
        stats["summary"]["total_files"] += 1
        stats["summary"]["total_loc"] += loc
        stats["summary"]["total_complexity"] += complexity
        stats["summary"]["total_functions"] += functions
        stats["summary"]["total_classes"] += classes
        stats["summary"]["total_todos"] += todos

    return stats


def compare_baselines(old: dict, new: dict) -> dict:
    """对比两次基线，生成变化报告"""
    report = {
        "timestamp": new["timestamp"],
        "previous_timestamp": old.get("timestamp"),
        "changes": [],
        "alerts": [],
    }

    os_ = old["summary"]
    ns_ = new["summary"]

    # LOC 变化
    loc_delta = ns_["total_loc"] - os_["total_loc"]
    report["changes"].append(f"代码行数: {os_['total_loc']} → {ns_['total_loc']} ({'+' if loc_delta >= 0 else ''}{loc_delta})")

    # 文件数变化
    file_delta = ns_["total_files"] - os_["total_files"]
    report["changes"].append(f"文件数: {os_['total_files']} → {ns_['total_files']} ({'+' if file_delta >= 0 else ''}{file_delta})")

    # 复杂度变化
    cx_delta = ns_["total_complexity"] - os_["total_complexity"]
    if os_["total_complexity"] > 0:
        pct = (cx_delta / os_["total_complexity"]) * 100
        report["changes"].append(f"复杂度: {os_['total_complexity']} → {ns_['total_complexity']} ({pct:+.1f}%)")
        if abs(pct) > 20:
            report["alerts"].append(f"⚠️ 复杂度变化超过 20%: {pct:+.1f}%")

    # TODO 变化
    todo_delta = ns_["total_todos"] - os_["total_todos"]
    if todo_delta > 0:
        report["alerts"].append(f"⚠️ TODO/FIXME 净增 {todo_delta} 个")

    # 新增/删除文件
    old_files = set(old["files"].keys())
    new_files = set(new["files"].keys())
    added = new_files - old_files
    removed = old_files - new_files
    if added:
        report["changes"].append(f"新增文件 ({len(added)}): {', '.join(list(added)[:5])}")
    if removed:
        report["alerts"].append(f"🔴 删除文件 ({len(removed)}): {', '.join(list(removed)[:5])}")

    # 单文件复杂度告警
    for fname, fdata in new["files"].items():
        if fdata["complexity"] > 50:
            report["alerts"].append(f"⚠️ 高复杂度文件: {fname} (complexity={fdata['complexity']})")
        if fdata["loc"] > 500:
            report["alerts"].append(f"⚠️ 大文件: {fname} ({fdata['loc']} LOC)")

    return report


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."

    new_stats = scan_directory(root)

    BASELINE_DIR.mkdir(parents=True, exist_ok=True)

    if BASELINE_FILE.exists():
        old_stats = json.loads(BASELINE_FILE.read_text())
        report = compare_baselines(old_stats, new_stats)

        print(f"\n📊 代码质量对比报告")
        print(f"   上次: {report['previous_timestamp']}")
        print(f"   本次: {report['timestamp']}")
        print()
        for change in report["changes"]:
            print(f"   {change}")
        if report["alerts"]:
            print()
            print("🚨 告警:")
            for alert in report["alerts"]:
                print(f"   {alert}")

        # 保存历史
        history_file = BASELINE_DIR / f"baseline_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        history_file.write_text(json.dumps(old_stats, indent=2))
        print(f"\n💾 历史基线已保存: {history_file.name}")
    else:
        print(f"📊 首次基线建立: {new_stats['summary']}")
        report = None

    # 保存最新基线
    BASELINE_FILE.write_text(json.dumps(new_stats, indent=2))
    print(f"💾 最新基线: {BASELINE_FILE}")

    # 同时保存一份到 /tmp 供外部读取
    tmp_file = Path("/tmp/code_quality_baseline.json")
    tmp_file.write_text(json.dumps(new_stats, indent=2, ensure_ascii=False))
    print(f"💾 临时副本: {tmp_file}")

    return report


if __name__ == "__main__":
    main()
