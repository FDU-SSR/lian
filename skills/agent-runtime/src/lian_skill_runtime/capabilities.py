"""Machine-readable description of what this Lian installation can actually do.

``capabilities.json`` is produced by ``scripts/probe_capabilities.py`` and records two
dimensions per platform:

* ``parse``: languages whose parser binary loaded and parsed a minimal sample (``verified``/``version``)
* ``query``: semantic queries verified by a real sample for a language (``verified``/``version``)

``current_capabilities`` narrows the manifest to the running platform and the parser
binaries that actually exist on disk.
"""
from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

from lian_skill_runtime import __version__
from lian_skill_runtime.engine import load_engine
from lian_skill_runtime.platform_rules import parser_path, platform_key


def load_capabilities() -> dict:
    try:
        text = resources.files("lian_skill_runtime").joinpath("capabilities.json").read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError):
        return {"schema_version": 1, "package": "lian-analyzer", "platforms": {}}
    data = json.loads(text)
    data.setdefault("platforms", {})
    return data


def current_capabilities() -> dict:
    """Return parse/query capabilities for this machine, checked against files on disk."""
    load_engine()
    from lian.config import config

    data = load_capabilities()
    key = platform_key()
    entry = data.get("platforms", {}).get(key) or {}
    raw_parse = entry.get("parse") or {}
    parser_dir = Path(config.LANG_SO_DIR)
    parse = {}
    available = []
    missing = []
    for language, meta in raw_parse.items():
        meta = meta if isinstance(meta, dict) else {"verified": bool(meta), "version": ""}
        exists = parser_path(parser_dir, language, key).is_file()
        if exists:
            available.append(language)
        elif meta.get("verified"):
            missing.append(language)
        parse[language] = {
            "available": exists,
            "verified": bool(meta.get("verified")) and exists,
            "version": meta.get("version", ""),
        }
    raw_query = entry.get("query") or {}
    query = {}
    for language, queries in raw_query.items():
        if not isinstance(queries, dict):
            continue
        query[language] = {}
        for name, meta in queries.items():
            meta = meta if isinstance(meta, dict) else {"verified": bool(meta), "version": ""}
            query[language][name] = {"verified": bool(meta.get("verified")),
                                     "version": meta.get("version", "")}
    semantic_query_verified = {
        language: [name for name, meta in queries.items() if meta["verified"]]
        for language, queries in query.items()
    }
    supported = bool(raw_parse or raw_query)
    return {
        "schema_version": data.get("schema_version", 1),
        "package": data.get("package", "lian-analyzer"),
        "version": __version__,
        "platform": key,
        "platform_supported": supported,
        "parser_dir": config.LANG_SO_DIR,
        "parse": parse,
        "query": query,
        "parsers": sorted(available),
        "missing_parsers": sorted(missing),
        "semantic_query_verified": semantic_query_verified,
        "notes": data.get("notes", []),
    }
