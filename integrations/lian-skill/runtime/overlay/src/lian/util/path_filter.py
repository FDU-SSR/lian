"""Shared path filtering helpers: .gitignore matching and explicit include patterns.

Used by both the agent runtime (source snapshots, language detection) and the engine's
WorkspaceBuilder so that "what is analyzed" and "what is snapshotted" stay identical.
"""
from __future__ import annotations

import fnmatch
import os


def load_gitignore(root) -> list[str]:
    path = os.path.join(root, ".gitignore")
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return []
    patterns = []
    for line in lines:
        line = line.rstrip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def is_gitignored(rel: str, patterns: list[str]) -> bool:
    rel = rel.replace(os.sep, "/")
    ignored = False
    parts = rel.split("/")
    for raw in patterns:
        negate = raw.startswith("!")
        pattern = raw[1:] if negate else raw
        if not pattern:
            continue
        anchored = pattern.startswith("/")
        pattern = pattern.lstrip("/")
        dir_only = pattern.endswith("/")
        pattern = pattern.rstrip("/")
        if not pattern:
            continue
        if "/" in pattern or anchored:
            match = fnmatch.fnmatch(rel, pattern) or rel.startswith(pattern + "/")
        else:
            match = any(fnmatch.fnmatch(part, pattern) for part in parts)
            if dir_only:
                match = any(fnmatch.fnmatch(part, pattern) for part in parts[:-1])
        if match:
            ignored = not negate
    return ignored


def is_included(rel: str, includes: list[str]) -> bool:
    if not includes:
        return False
    rel = rel.replace(os.sep, "/")
    parts = rel.split("/")
    for pattern in includes:
        pattern = pattern.strip()
        while pattern.startswith("./"):
            pattern = pattern[2:]
        pattern = pattern.rstrip("/")
        if not pattern:
            continue
        if fnmatch.fnmatch(rel, pattern) or rel == pattern or rel.startswith(pattern + "/"):
            return True
        if "/" not in pattern and any(fnmatch.fnmatch(part, pattern) for part in parts):
            return True
    return False
