#!/usr/bin/env python3
"""
API 文档验证脚本 — 交叉验证 FastAPI OpenAPI schema 与 API_REFERENCE.md

用法:
    python scripts/validate_api_docs.py [--fix] [--verbose]

功能:
    1. 启动 FastAPI app，读取 OpenAPI schema 中所有端点
    2. 解析 API_REFERENCE.md 中记录的端点
    3. 对比差异并生成报告

输出:
    - 新增端点未文档化 (代码有但文档没有)
    - 已文档化但端点已删除 (文档有但代码没有)
    - 方法不匹配 (文档方法与代码方法不同)
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(description="Validate API docs against OpenAPI schema")
    parser.add_argument("--fix", action="store_true", help="Auto-append missing endpoints to API_REFERENCE.md")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show all matched endpoints")
    return parser.parse_args()


def get_openapi_endpoints():
    """从 FastAPI app 获取 OpenAPI schema 并提取端点列表。

    返回: dict[str, str]  — { "METHOD /path": summary/description }
    """
    # 将 backend 目录加入 sys.path 以便导入 app
    backend_dir = Path(__file__).resolve().parent.parent / "backend"
    sys.path.insert(0, str(backend_dir))

    try:
        from main import app
    except ImportError:
        # 尝试其他可能的入口文件
        try:
            from app import app
        except ImportError:
            print("ERROR: Cannot import FastAPI app. Ensure backend/ is importable.")
            print("       Try: cd backend && python -c 'from main import app; print(app.openapi())'")
            sys.exit(1)

    schema = app.openapi()

    endpoints = {}
    paths = schema.get("paths", {})
    for path, methods in paths.items():
        for method in ("get", "post", "put", "patch", "delete"):
            if method in methods:
                operation = methods[method]
                summary = operation.get("summary") or operation.get("operationId") or ""
                key = f"{method.upper()} {path}"
                endpoints[key] = summary

    return endpoints


def parse_doc_endpoints(doc_path: str):
    """解析 API_REFERENCE.md 中记录的端点。

    匹配模式: `### POST /auth/login` 或 `### GET /assets`

    返回: dict[str, str]  — { "METHOD /path": description }
    """
    endpoints = {}
    pattern = re.compile(r"^###\s+(GET|POST|PUT|PATCH|DELETE)\s+(\/api\/v2\/\S+)", re.MULTILINE)

    with open(doc_path, "r", encoding="utf-8") as f:
        content = f.read()

    for match in pattern.finditer(content):
        method = match.group(1)
        path = match.group(2)

        # 提取下一行的描述（"描述：xxx"）
        start = match.end()
        desc_match = re.search(r"描述[：:]\s*(.+?)(?:\n|$)", content[start:start + 200])
        description = desc_match.group(1).strip() if desc_match else ""

        key = f"{method} {path}"
        endpoints[key] = description

    return endpoints


def diff_endpoints(openapi: dict, docs: dict):
    """对比差异。"""
    in_code_not_doc = set(openapi.keys()) - set(docs.keys())
    in_doc_not_code = set(docs.keys()) - set(openapi.keys())

    method_mismatch = {}
    doc_paths = {k.split(" ", 1)[1]: k.split(" ", 1)[0] for k in docs.keys()}
    code_paths = {k.split(" ", 1)[1]: k.split(" ", 1)[0] for k in openapi.keys()}

    for path in set(doc_paths.keys()) & set(code_paths.keys()):
        if doc_paths[path] != code_paths[path]:
            method_mismatch[path] = {
                "doc_method": doc_paths[path],
                "code_method": code_paths[path],
            }

    return in_code_not_doc, in_doc_not_code, method_mismatch


def generate_fix_content(missing_endpoints: list):
    """为缺失的端点生成 Markdown 文本用于追加到文档。"""
    if not missing_endpoints:
        return ""

    lines = [
        "",
        "<!-- AUTO-GENERATED: Missing endpoints detected by validate_api_docs.py -->",
        "## 待补充文档的端点",
        "",
    ]

    for ep in sorted(missing_endpoints):
        lines.append(f"### {ep}")
        lines.append(f"描述：待补充")
        lines.append(f"认证：Bearer Token")
        lines.append("")

    return "\n".join(lines)


def main():
    args = parse_args()

    project_root = Path(__file__).resolve().parent.parent
    doc_path = str(project_root / "docs" / "API_REFERENCE.md")

    if not os.path.exists(doc_path):
        print(f"ERROR: API_REFERENCE.md not found at {doc_path}")
        sys.exit(1)

    print("=" * 60)
    print("SecOps Platform API 文档验证")
    print("=" * 60)

    # 1. 获取 OpenAPI 端点
    print("\n[1/3] 正在读取 OpenAPI schema...")
    try:
        openapi_endpoints = get_openapi_endpoints()
        print(f"      代码中共有 {len(openapi_endpoints)} 个端点")
    except Exception as e:
        print(f"ERROR: Failed to load OpenAPI schema: {e}")
        sys.exit(1)

    # 2. 解析文档端点
    print("[2/3] 正在解析 API_REFERENCE.md...")
    doc_endpoints = parse_doc_endpoints(doc_path)
    print(f"      文档中共有 {len(doc_endpoints)} 个端点")

    # 3. 对比
    print("[3/3] 正在对比差异...")
    in_code_not_doc, in_doc_not_code, method_mismatch = diff_endpoints(
        openapi_endpoints, doc_endpoints
    )

    # 输出报告
    print("\n" + "=" * 60)
    print("验证报告")
    print("=" * 60)

    has_issues = False

    if in_code_not_doc:
        has_issues = True
        print(f"\n⚠️  新增端点未文档化 ({len(in_code_not_doc)} 个):")
        for ep in sorted(in_code_not_doc):
            print(f"   - {ep}  ({openapi_endpoints[ep]})")

    if in_doc_not_code:
        has_issues = True
        print(f"\n⚠️  已文档化但端点已删除 ({len(in_doc_not_code)} 个):")
        for ep in sorted(in_doc_not_code):
            print(f"   - {ep}  ({doc_endpoints[ep]})")

    if method_mismatch:
        has_issues = True
        print(f"\n⚠️  方法不匹配 ({len(method_mismatch)} 个):")
        for path, info in method_mismatch.items():
            print(f"   - {path}: 文档={info['doc_method']} / 代码={info['code_method']}")

    if not has_issues:
        print("\n✅ 所有端点均已正确文档化，无差异。")

    # Verbose: show all matched
    if args.verbose:
        matched = set(openapi_endpoints.keys()) & set(doc_endpoints.keys())
        print(f"\n已匹配的端点 ({len(matched)} 个):")
        for ep in sorted(matched):
            print(f"   ✓ {ep}")

    # Fix mode
    if args.fix and in_code_not_doc:
        fix_text = generate_fix_content(sorted(in_code_not_doc))
        with open(doc_path, "a", encoding="utf-8") as f:
            f.write(fix_text)
        print(f"\n🔧 已将 {len(in_code_not_doc)} 个缺失端点追加到 {doc_path}")

    print(f"\n总结: 代码 {len(openapi_endpoints)} | 文档 {len(doc_endpoints)} | "
          f"匹配 {len(set(openapi_endpoints) & set(doc_endpoints))}")

    return 1 if has_issues else 0


if __name__ == "__main__":
    sys.exit(main())
