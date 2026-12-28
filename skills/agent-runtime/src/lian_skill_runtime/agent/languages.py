"""Language table, file discovery rules and exclusions shared by the CLI and MCP server."""
from __future__ import annotations

import os
from pathlib import Path

from lian_skill_runtime.util.path_filter import is_gitignored as _is_gitignored
from lian_skill_runtime.util.path_filter import is_included as _is_included
from lian_skill_runtime.util.path_filter import load_gitignore as _load_gitignore_patterns

# Mirrors lian/src/lian/config/lang_config.py LANG_TABLE.
LANG_EXTENSIONS = {
    "abc": [".txt"],
    "c": [".c", ".h", ".i"],
    "cpp": [".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".ii"],
    "csharp": [".cs"],
    "go": [".go"],
    "java": [".java"],
    "javascript": [".js"],
    "python": [".py"],
    "php": [".php"],
    "ruby": [".rb"],
    "rust": [".rs"],
    "smali": [".smali"],
    "typescript": [".ts", ".tsx"],
    "llvm": [".ll"],
}

EXTENSION_LANG = {}
for _lang, _exts in LANG_EXTENSIONS.items():
    for _ext in _exts:
        EXTENSION_LANG.setdefault(_ext, []).append(_lang)

# .txt is too generic to auto-detect; ABC bytecode requires --language abc.
AUTO_DETECT_LANGUAGES = [name for name in LANG_EXTENSIONS if name != "abc"]

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", "build", "dist",
    ".agents", ".claude", ".codex",
}


def extensions_for(language: str) -> list[str]:
    return list(LANG_EXTENSIONS.get(language, []))


def supported_languages() -> list[str]:
    return sorted(LANG_EXTENSIONS)


def _load_gitignore(root: Path) -> list[str]:
    return _load_gitignore_patterns(root)


def _gitignored(rel: str, patterns: list[str]) -> bool:
    return _is_gitignored(rel, patterns)


def _included(rel: str, includes: list[str]) -> bool:
    return _is_included(rel, includes)


def scan_files(path: str | os.PathLike, extensions: list[str] | None = None, *,
               include: list[str] | None = None, respect_gitignore: bool = True,
               excluded_dirs: set[str] | None = None) -> list[Path]:
    """Return files under path (or path itself) that match extensions and the exclusion rules."""
    include = list(include or [])
    excluded = DEFAULT_EXCLUDED_DIRS if excluded_dirs is None else excluded_dirs
    root = Path(path).expanduser().resolve(strict=True)
    exts = {ext.lower() for ext in extensions} if extensions else None
    if root.is_file():
        if exts is None or root.suffix.lower() in exts:
            return [root]
        return []
    patterns = _load_gitignore(root) if respect_gitignore else []
    files = []

    def walk_error(error):
        raise error

    for directory, folders, names in os.walk(root, onerror=walk_error):
        rel_dir = Path(directory).relative_to(root).as_posix()
        kept = []
        for folder in sorted(folders):
            folder_path = Path(directory, folder)
            rel = folder if rel_dir == "." else f"{rel_dir}/{folder}"
            if folder_path.is_symlink():
                continue
            if _included(rel, include):
                kept.append(folder)
                continue
            if folder in excluded:
                continue
            if patterns and _gitignored(rel, patterns):
                continue
            kept.append(folder)
        folders[:] = kept
        for name in sorted(names):
            file = Path(directory, name)
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if file.is_symlink() or not file.is_file():
                continue
            if exts is not None and file.suffix.lower() not in exts:
                continue
            if not _included(rel, include):
                if any(part in excluded for part in Path(rel).parts[:-1]):
                    continue
                if patterns and _gitignored(rel, patterns):
                    continue
            files.append(file)
    return files


def detect_languages(path: str | os.PathLike, *, include: list[str] | None = None,
                     respect_gitignore: bool = True) -> dict:
    """Count analyzable files per language under path."""
    counts: dict[str, int] = {}
    files = scan_files(path, None, include=include, respect_gitignore=respect_gitignore)
    for file in files:
        langs = [lang for lang in EXTENSION_LANG.get(file.suffix.lower(), [])
                 if lang in AUTO_DETECT_LANGUAGES]
        if not langs:
            continue
        # A header .h is attributed to c when only c/cpp files determine the choice.
        language = langs[0]
        counts[language] = counts.get(language, 0) + 1
    return counts
