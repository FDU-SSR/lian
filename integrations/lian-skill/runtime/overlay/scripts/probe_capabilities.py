#!/usr/bin/env python3
"""Probe which parsers load and which semantic queries work on this platform.

Usage:
    python3 scripts/probe_capabilities.py            # print measured capabilities JSON
    python3 scripts/probe_capabilities.py --write    # update src/lian/capabilities.json
    python3 scripts/probe_capabilities.py --verify   # exit 1 if the checked-in manifest differs
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from lian import __version__  # noqa: E402
from lian.agent.queries import QueryService  # noqa: E402
from lian.agent.workspace import Workspace  # noqa: E402
from lian.platform_rules import SUPPORTED_PLATFORMS, parser_path, platform_key  # noqa: E402

PARSE_SAMPLES = {
    "python": ("sample.py", "def add(a, b):\n    return a + b\n\nadd(1, 2)\n"),
    "java": ("Sample.java", "class Sample { int add(int a, int b) { return a + b; } }\n"),
    "javascript": ("sample.js", "function add(a, b) { return a + b; }\nadd(1, 2);\n"),
    "typescript": ("sample.ts", "function add(a: number, b: number): number { return a + b; }\nadd(1, 2);\n"),
    "c": ("sample.c", "int add(int a, int b) { return a + b; }\nint main(void) { return add(1, 2); }\n"),
    "cpp": ("sample.cpp", "int add(int a, int b) { return a + b; }\nint main() { return add(1, 2); }\n"),
    "csharp": ("Sample.cs", "class Sample { static int Add(int a, int b) { return a + b; } }\n"),
    "go": ("sample.go", "package main\n\nfunc add(a int, b int) int { return a + b }\n\nfunc main() { _ = add(1, 2) }\n"),
    "php": ("sample.php", "<?php\nfunction add($a, $b) { return $a + $b; }\necho add(1, 2);\n"),
    "ruby": ("sample.rb", "def add(a, b)\n  a + b\nend\nadd(1, 2)\n"),
    "rust": ("sample.rs", "fn add(a: i32, b: i32) -> i32 { a + b }\nfn main() { let _ = add(1, 2); }\n"),
    "smali": ("Sample.smali", ".class public LSample;\n.super Ljava/lang/Object;\n\n.method public static add(II)I\n"
                              "    .registers 3\n    add-int v0, p0, p1\n    return v0\n.end method\n"),
    "llvm": ("sample.ll", "define i32 @add(i32 %a, i32 %b) {\nentry:\n  %r = add i32 %a, %b\n  ret i32 %r\n}\n"),
}

QUERY_SAMPLE = '''"""A small request-to-database data-flow example. Run with Python 3.10+."""

import sqlite3


def require_username(username: str) -> str:
    if not username:
        raise ValueError("A username is required")
    return username


def insert_user(db: sqlite3.Connection, username: str) -> None:
    db.execute("INSERT INTO users (username) VALUES (?)", (username,))


def handle_create_user(db: sqlite3.Connection, request: dict[str, str]) -> None:
    requested_username = request["username"]
    username = require_username(requested_username)
    insert_user(db, username)


def handle_demo_user(db: sqlite3.Connection, request: dict[str, str]) -> None:
    requested_username = request["username"]
    username = require_username(requested_username)
    username = "guest"
    insert_user(db, username)


def main() -> None:
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)")
        handle_create_user(db, {"username": "alice"})
        handle_demo_user(db, {"username": "bob"})
        usernames = db.execute("SELECT username FROM users ORDER BY id").fetchall()
        for username, in usernames:
            print(username)
    finally:
        db.close()


if __name__ == "__main__":
    main()
'''

# Parser binaries that ship in the wheel but have no parse smoke sample. They are listed
# explicitly as available-but-unverified instead of being silently omitted.
UNVERIFIED_PARSERS = {
    "abc": "ABC bytecode parser binary ships without a parse smoke sample",
}

TAINT_SAMPLE = '''\
def f():
    s = source()
    sink(s)

f()
'''


def probe_parse(language: str, filename: str, content: str, scratch: Path) -> bool:
    from lian.config import config
    parser = parser_path(Path(config.LANG_SO_DIR), language)
    if not parser.is_file():
        return False
    project = scratch / f"parse_{language}"
    project.mkdir(parents=True, exist_ok=True)
    sample = project / filename
    sample.write_text(content, encoding="utf-8")
    workspace = project / "lian_workspace"
    main = SRC / "lian" / "main.py"
    try:
        proc = subprocess.run(
            [sys.executable, str(main), "lang", "-l", language, "--nomock", "--strict-parse-mode",
             "-w", str(workspace), str(sample)],
            cwd=str(SRC), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
    except (OSError, subprocess.SubprocessError):
        return False
    output = proc.stdout or ""
    return (proc.returncode == 0 and "Failed to load AST parser" not in output
            and any((workspace / "frontend").glob("*")))


def probe_queries(scratch: Path) -> dict:
    result = {name: {"verified": False, "version": __version__}
              for name in ("call_graph", "value_trace", "flows_from", "flows_to", "taint_flows")}
    workspace = Workspace(scratch / "query_workspace")
    project = scratch / "query_project"
    project.mkdir(parents=True, exist_ok=True)
    sample = project / "sample.py"
    sample.write_text(QUERY_SAMPLE, encoding="utf-8")
    analyzed = workspace.analyze(str(sample), "python", force=True)
    if analyzed.get("status") != "analyzed":
        return result
    service = QueryService(workspace)
    try:
        callers = service.find_callers("insert_user")["callers"]
        path = service.call_path("handle_create_user", "insert_user")
        result["call_graph"] = {"verified": set(callers) >= {"handle_create_user", "handle_demo_user"}
                                and path.get("total_paths", 0) >= 1, "version": __version__}
    except Exception:  # noqa: BLE001
        pass
    try:
        trace = service.trace_value(str(sample), "sample.py", 17, "requested_username",
                                    "sample.py", 19, "username")
        result["value_trace"] = {"verified": trace.get("status") == "observed", "version": __version__}
    except Exception:  # noqa: BLE001
        pass
    try:
        forward = service.flows_from(str(sample), "sample.py", 17, "requested_username")
        lines = {item["line"] for item in forward.get("uses", [])}
        result["flows_from"] = {"verified": forward.get("status") == "observed" and 19 in lines,
                                "version": __version__}
    except Exception:  # noqa: BLE001
        pass
    try:
        backward = service.flows_to(str(sample), "sample.py", 19, "username")
        lines = {item["line"] for item in backward.get("sources", [])}
        result["flows_to"] = {"verified": backward.get("status") == "observed" and 17 in lines,
                              "version": __version__}
    except Exception:  # noqa: BLE001
        pass
    taint_project = scratch / "taint_project"
    taint_project.mkdir(parents=True, exist_ok=True)
    taint_sample = taint_project / "taint.py"
    taint_sample.write_text(TAINT_SAMPLE, encoding="utf-8")
    taint_run = workspace.analyze(str(taint_sample), "python", force=True)
    result["taint_flows"] = {"verified": taint_run.get("taint_flows", 0) >= 1, "version": __version__}
    return result


def measure() -> dict:
    key = platform_key()
    with tempfile.TemporaryDirectory(prefix="lian-capabilities-") as scratch:
        root = Path(scratch)
        parse = {}
        for language, (filename, content) in PARSE_SAMPLES.items():
            parse[language] = {"verified": probe_parse(language, filename, content, root),
                               "version": __version__}
        for language in UNVERIFIED_PARSERS:
            parse[language] = {"verified": False, "version": __version__}
        query = {"python": probe_queries(root)}
    return {"schema_version": 1, "package": "lian-analyzer",
            "platforms": {key: {"parse": parse, "query": query}},
            "notes": [
                "parse[lang] lists languages whose parser binary loaded and parsed a minimal sample.",
                "query[lang][query] lists semantic queries verified by a real sample on this version.",
                "A parse entry with verified=false and available=true (lian capabilities) means the parser binary ships but has no verified smoke sample.",
                "Entries marked verified=false are not claimed as supported."]}


def manifest_path() -> Path:
    return SRC / "lian" / "capabilities.json"


def merge_manifest(measured: dict) -> dict:
    path = manifest_path()
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        current = {"schema_version": 1, "package": "lian-analyzer", "platforms": {}}
    platforms = {}
    for key, value in (current.get("platforms") or {}).items():
        platforms[key] = {"parse": value.get("parse") or {}, "query": value.get("query") or {}}
    for key, value in measured["platforms"].items():
        platforms[key] = {"parse": value.get("parse") or {}, "query": value.get("query") or {}}
    return {"schema_version": measured["schema_version"], "package": measured["package"],
            "platforms": platforms, "notes": measured["notes"]}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    measured = measure()
    if args.write:
        merged = merge_manifest(measured)
        manifest_path().write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(measured, ensure_ascii=False, indent=2))
    if args.verify:
        path = manifest_path()
        current = json.loads(path.read_text(encoding="utf-8"))
        key = platform_key()
        recorded = current.get("platforms", {}).get(key, {})
        if recorded.get("parse") != measured["platforms"][key]["parse"] or \
                recorded.get("query") != measured["platforms"][key]["query"]:
            print("capabilities.json does not match measured capabilities", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
