#!/usr/bin/env python3
"""Standalone, self-contained bootstrap for the Lian Skill (Linux x86_64 only).

This single file replaces the former helper modules (runtime_detection,
runtime_layout, host_registration, platform_rules, mcp_probe) and also absorbs the
Skill copy/uninstall logic of the repository installer.

What a normal run does:

* validate a local wheel (SHA-256, zip structure, ``py3-none-linux_x86_64`` tag,
  internal WHEEL tag, Linux Python parser, CLI and capability manifest) when
  ``--wheel`` is given;
* detect an existing runtime (explicit ``--cli``, host MCP registration, managed
  install directory / manifest including the legacy ``venv/`` layout, PATH) by
  running ``doctor`` and ``capabilities`` in an isolated temporary workspace;
* reuse a compatible runtime (when it is already registered and healthy only
  recheck it; when only the registration is missing add the launcher and
  registration without reinstalling the engine), or install Lian into
  ``runtimes/<version>-<timestamp>-<pid>/venv``, verify CLI/doctor/capabilities
  and a real MCP probe, then atomically switch ``current-runtime``, the stable
  ``start-mcp.sh`` launcher and ``manifest.json``; failures roll back the
  runtime, launcher, pointer, registration and the Skill copy of this run;
* validate ``SKILL.md`` (frontmatter name/description and relative links) and
  atomically copy the Skill to the host/scope target, recording ``tree_hash``
  in the manifest and refusing to overwrite unmanaged or locally modified copies;
* register the ``lian-skill`` stdio MCP server (Claude Code via ``claude mcp``,
  Codex via an isolated TOML table) only after a real MCP probe
  (``list_tools`` + ``current_run`` returning valid JSON) succeeds;
* ``--uninstall`` removes only installer-managed, fingerprint-unchanged MCP
  registrations, Skill copies, runtimes, launchers, pointers and manifest
  records (supporting ``--dry-run``); ``--detect`` and ``--prune-runtimes`` are
  read-only with respect to host configuration and never create a venv.

Only Linux x86_64 is supported, including WSL 2 Ubuntu x86_64. The top level
imports the standard library only; ``anyio``/``mcp`` are imported lazily by the
hidden ``--probe-launcher PATH`` helper that runs inside the installed venv.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

try:  # POSIX file locking; guarded so --help/--detect stay importable on Windows.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX hosts are rejected by main()
    fcntl = None


# ---------------------------------------------------------------------------
# Constants and inline Linux x86_64 platform rules
# ---------------------------------------------------------------------------

SKILL_DIR = Path(__file__).resolve().parent
SKILL_NAME = "lian"
SERVER_NAME = "lian-skill"
SCHEMA_VERSION = 1
INSTALLER_VERSION = "0.1.0"

PLATFORM_KEY = "linux_x86_64"
SUPPORTED_PLATFORMS = ("linux_x86_64",)
LAUNCHER_NAME = "start-mcp.sh"
LEGACY_LAUNCHER_NAME = "start-lian-mcp.sh"
WHEEL_TAG = "linux_x86_64"
WHEEL_FULL_TAG = "py3-none-linux_x86_64"
PARSER_SUFFIX = ".so"
REQUIRED_PARSER = f"lian_skill_runtime/engine/lib/{PLATFORM_KEY}/python{PARSER_SUFFIX}"

REQUIRED_QUERIES = ("call_graph", "value_trace", "flows_from", "flows_to", "taint_flows")
DEFAULT_VERSION = "0.1.0"
DEFAULT_REQUIRES = ">=0.1.0"
DEFAULT_PACKAGE = "lian-analyzer"
SUPPORTED_HOSTS = ("claude-code", "codex")
IGNORE_NAMES = {"__pycache__", ".DS_Store", ".git"}
# Files owned by the legacy install.py <install_dir>/venv layout.
ENGINE_PATHS = ("venv", "engine", "server/lian-mcp.py", "server/value_trace.py", LAUNCHER_NAME, "lian-src")

_POSIX_LAUNCHER_TEXT = """#!/usr/bin/env bash
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
export LIAN_WORKSPACE="${LIAN_WORKSPACE:-$directory/workspace}"
if [[ -f "$directory/current-runtime" ]]; then
    IFS= read -r relative < "$directory/current-runtime"
    [[ -n "$relative" ]] || { echo "Lian current-runtime is empty" >&2; exit 1; }
    exec "$directory/$relative/venv/bin/python" -I "$directory/$relative/venv/bin/lian" mcp serve
fi
if [[ -f "$directory/lian-src" ]]; then
    IFS= read -r LIAN_SRC < "$directory/lian-src"
    export PYTHONPATH="$LIAN_SRC${PYTHONPATH:+:$PYTHONPATH}"
fi
exec "$directory/venv/bin/python" "$directory/venv/bin/lian" mcp serve
"""
LAUNCHER_TEXT = _POSIX_LAUNCHER_TEXT


def platform_key(system: str | None = None, machine: str | None = None) -> str:
    """Return ``linux_x86_64``, ``windows_x86_64`` or ``generic`` for diagnostics."""
    system_name = (system or platform.system()).lower()
    machine_name = (machine or platform.machine()).lower()
    if system_name == "linux" and machine_name in ("x86_64", "amd64"):
        return "linux_x86_64"
    if system_name == "windows" and machine_name in ("x86_64", "amd64", "x64"):
        return "windows_x86_64"
    return "generic"


def platform_label(key: str | None = None) -> str:
    key = key or platform_key()
    if key == "linux_x86_64":
        return "Linux x86_64"
    if key == "windows_x86_64":
        return "Windows x86_64"
    return f"{platform.system()} {platform.machine()}"


def is_supported(key: str | None = None) -> bool:
    return (key or platform_key()) in SUPPORTED_PLATFORMS


def launcher_name() -> str:
    return LAUNCHER_NAME


def legacy_launcher_name() -> str:
    return LEGACY_LAUNCHER_NAME


def venv_bin(venv_dir) -> Path:
    return Path(venv_dir) / "bin"


def venv_python(venv_dir) -> Path:
    return Path(venv_dir) / "bin" / "python"


def venv_cli(venv_dir) -> Path:
    return Path(venv_dir) / "bin" / "lian"


_WHEEL_PLATFORM = re.compile(r"-py3-none-([A-Za-z0-9_.]+)\.whl$")
_WHEEL_NAME = re.compile(r"^lian_analyzer-([A-Za-z0-9_.+!]+)-py3-none-([A-Za-z0-9_.]+)\.whl$")


def wheel_version(filename: str) -> str:
    match = _WHEEL_NAME.search(Path(filename).name)
    return match.group(1) if match else ""


def wheel_platform_tag(filename: str) -> str:
    """Extract the platform tag from ``lian_analyzer-<version>-py3-none-<tag>.whl``."""
    match = _WHEEL_PLATFORM.search(Path(filename).name)
    return match.group(1) if match else ""


def preflight_wheel(path, expected_sha256=None, package: str = "lian-analyzer") -> dict:
    """Validate a local Linux x86_64 wheel before preview/install.

    Checks the checksum, zip readability, filename tag, internal WHEEL tag, the
    Linux Python parser and required package files. Returns a machine-readable
    report; the wheel is accepted only when ``ok`` is True.
    """
    wheel = Path(path)
    expected_full_tag = WHEEL_FULL_TAG
    result = {
        "ok": False, "wheel": str(wheel), "platform": PLATFORM_KEY,
        "required_tag": WHEEL_TAG, "required_full_tag": expected_full_tag,
        "required_parser": REQUIRED_PARSER, "filename_tag": "", "internal_tags": [],
        "sha256": "", "reasons": [], "detail": "", "fix": "",
    }
    if not wheel.is_file():
        result["reasons"].append("wheel_not_found")
        result["detail"] = f"wheel not found: {wheel}"
        result["fix"] = "Check the --wheel path."
        return result
    digest = hashlib.sha256()
    with wheel.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    result["sha256"] = digest.hexdigest()
    if expected_sha256 is not None:
        expected = str(expected_sha256).strip().lower()
        if digest.hexdigest().lower() != expected:
            result["reasons"].append("checksum_mismatch")
            result["detail"] = f"wheel checksum mismatch for {wheel.name}: expected {expected}, got {digest.hexdigest()}"
            result["fix"] = "Re-download the candidate wheel and compare its SHA-256 with the release checksum."
            return result
    try:
        with zipfile.ZipFile(wheel) as archive:
            names = set(archive.namelist())
            wheel_meta_name = next((name for name in names if name.endswith(".dist-info/WHEEL")), "")
            wheel_meta = archive.read(wheel_meta_name).decode("utf-8", errors="replace") if wheel_meta_name else ""
    except (zipfile.BadZipFile, OSError) as error:
        result["reasons"].append("invalid_archive")
        result["detail"] = f"not a readable wheel archive: {wheel.name} ({error})"
        result["fix"] = "Use a wheel produced by `python -m build` or the official release."
        return result
    filename_tag = wheel_platform_tag(wheel.name)
    result["filename_tag"] = filename_tag
    result["version"] = wheel_version(wheel.name)
    internal_tags = []
    for line in wheel_meta.splitlines():
        if line.strip().startswith("Tag:"):
            internal_tags.append(line.split(":", 1)[1].strip())
    result["internal_tags"] = internal_tags
    if not filename_tag:
        result["reasons"].append("invalid_filename")
    elif filename_tag != WHEEL_TAG:
        result["reasons"].append("platform_mismatch")
    if not internal_tags or expected_full_tag not in internal_tags or (
            filename_tag and not any(tag.endswith("-" + filename_tag) for tag in internal_tags)):
        result["reasons"].append("tag_mismatch")
    legacy_parser = f"lian/lib/{PLATFORM_KEY}/python{PARSER_SUFFIX}"
    if not {REQUIRED_PARSER, legacy_parser}.intersection(names):
        result["reasons"].append("parser_missing")
    current_files = {REQUIRED_PARSER, "lian_skill_runtime/entry.py",
                     "lian_skill_runtime/capabilities.json", "lian_skill_runtime/engine/src/lian/main.py"}
    legacy_files = {legacy_parser, "lian/entry.py", "lian/capabilities.json"}
    if not (current_files <= names or legacy_files <= names):
        result["reasons"].append("wheel_structure_invalid")
    if result["reasons"]:
        result["detail"] = (
            f"current platform {PLATFORM_KEY} requires {package} wheel tagged {expected_full_tag} with "
            f"{REQUIRED_PARSER}; got file {wheel.name!r} (filename tag {filename_tag or 'missing'}, "
            f"internal tags {internal_tags or 'missing'})"
        )
        if "platform_mismatch" in result["reasons"] or "invalid_filename" in result["reasons"]:
            result["fix"] = (f"Current platform is {PLATFORM_KEY}; use the {package} wheel tagged "
                             f"{expected_full_tag} (for example lian_analyzer-<version>-{expected_full_tag}.whl).")
        elif "tag_mismatch" in result["reasons"]:
            result["fix"] = "The wheel filename tag does not match its internal WHEEL metadata; rebuild the wheel."
        elif "parser_missing" in result["reasons"] or "wheel_structure_invalid" in result["reasons"]:
            result["fix"] = f"The wheel is not a complete {PLATFORM_KEY} Lian package; use a matching release wheel."
        else:
            result["fix"] = "Use a valid wheel for this platform."
        return result
    result["ok"] = True
    result["detail"] = f"wheel {wheel.name} matches {expected_full_tag} with {REQUIRED_PARSER}"
    return result


# ---------------------------------------------------------------------------
# Errors, filesystem helpers, manifest and managed runtime layout
# ---------------------------------------------------------------------------

class SetupError(Exception):
    """A setup failure with a short reason and a concrete next step."""

    def __init__(self, reason: str, fix: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.fix = fix


class FlowError(SetupError):
    """A SetupError that should be reported under a specific step name."""

    def __init__(self, step: str, reason: str, fix: str = ""):
        super().__init__(reason, fix)
        self.step = step


class RegistrationError(Exception):
    """The requested host MCP server could not be safely registered or removed."""


@contextlib.contextmanager
def install_lock(install_dir: Path):
    if fcntl is None:
        raise RuntimeError("install locking requires a POSIX platform (Linux)")
    install_dir = Path(install_dir)
    install_dir.mkdir(parents=True, exist_ok=True)
    with open(install_dir / ".install.lock", "a+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def write_text_atomic(path: Path, text: str):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    tmp.write_text(text, encoding="utf-8", newline="")
    os.replace(tmp, path)


def read_manifest(install_dir: Path) -> dict:
    path = Path(install_dir) / "manifest.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_manifest(install_dir: Path, manifest: dict):
    write_text_atomic(Path(install_dir) / "manifest.json",
                      json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")


def pointer_path(install_dir: Path) -> Path:
    return Path(install_dir) / "current-runtime"


def read_pointer(install_dir: Path) -> str:
    try:
        return pointer_path(install_dir).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def write_pointer(install_dir: Path, relative: str):
    write_text_atomic(pointer_path(install_dir), str(relative).strip() + "\n")


def runtime_rel_dir(install_dir: Path, runtime_dir: Path) -> str:
    try:
        return Path(runtime_dir).resolve().relative_to(Path(install_dir).resolve()).as_posix()
    except ValueError:
        return str(Path(runtime_dir).resolve())


def allocate_runtime_dir(install_dir: Path, version: str) -> Path:
    root = Path(install_dir) / "runtimes"
    root.mkdir(parents=True, exist_ok=True)
    token = f"{version}-{int(time.time())}-{os.getpid()}"
    candidate = root / token
    counter = 1
    while candidate.exists():
        counter += 1
        candidate = root / f"{token}-{counter}"
    candidate.mkdir(parents=True)
    return candidate


def runtime_record(install_dir: Path, runtime_dir: Path, version: str, *, spec: str = "",
                   wheel_sha256: str = "", previous: dict | None = None) -> dict:
    runtime_dir = Path(runtime_dir)
    venv = runtime_dir / "venv"
    return {
        "version": version,
        "runtime_dir": runtime_rel_dir(install_dir, runtime_dir),
        "venv_dir": runtime_rel_dir(install_dir, venv),
        "cli_path": str(venv_cli(venv)),
        "python_path": str(venv_python(venv)),
        "launcher": str(Path(install_dir) / launcher_name()),
        "spec": spec,
        "wheel_sha256": wheel_sha256,
        "previous": previous or {},
    }


def current_runtime(install_dir: Path) -> dict | None:
    """Return the validated current managed runtime record or None.

    Prefers the manifest runtime record tied to the ``current-runtime`` pointer;
    falls back to the legacy ``<install_dir>/venv`` layout when no record exists.
    """
    install_dir = Path(install_dir)
    manifest = read_manifest(install_dir)
    record = manifest.get("runtime")
    pointer = read_pointer(install_dir)
    if isinstance(record, dict) and record.get("cli_path"):
        rel = record.get("runtime_dir", "")
        if pointer and rel and pointer != rel:
            return None
        cli = Path(record["cli_path"])
        if cli.is_file():
            return record
        return None
    legacy_cli = venv_cli(install_dir / "venv")
    if legacy_cli.is_file():
        return {"version": manifest.get("engine", {}).get("version") or manifest.get("bootstrap", {}).get("version") or "",
                "runtime_dir": "venv", "venv_dir": "venv", "cli_path": str(legacy_cli),
                "python_path": str(venv_python(install_dir / "venv")),
                "launcher": str(install_dir / launcher_name()), "legacy": True}
    return None


def ensure_stable_launcher(install_dir: Path) -> Path:
    install_dir = Path(install_dir)
    target = install_dir / launcher_name()
    if target.is_symlink():
        raise ValueError(f"{target} is a symbolic link")
    if not target.is_file() or target.read_bytes() != LAUNCHER_TEXT.encode("utf-8"):
        write_text_atomic(target, LAUNCHER_TEXT)
        target.chmod(0o755)
    return target


def runtime_diagnostics(install_dir: Path) -> list[str]:
    install_dir = Path(install_dir)
    manifest = read_manifest(install_dir)
    diagnostics = []
    record = manifest.get("runtime")
    pointer = read_pointer(install_dir)
    if isinstance(record, dict) and record:
        rel = record.get("runtime_dir", "")
        if pointer and rel and pointer != rel:
            diagnostics.append(f"current-runtime pointer {pointer!r} does not match manifest runtime_dir {rel!r}")
        cli = Path(record.get("cli_path", ""))
        if not cli.is_file():
            diagnostics.append(f"manifest runtime cli_path is missing: {cli}")
    elif (install_dir / "venv").exists() and not venv_cli(install_dir / "venv").is_file():
        diagnostics.append(f"legacy runtime directory exists without working CLI: {install_dir / 'venv'}")
    return diagnostics


def prune_runtimes(install_dir: Path, keep_previous: bool = True, dry_run: bool = False) -> dict:
    install_dir = Path(install_dir)
    manifest = read_manifest(install_dir)
    record = manifest.get("runtime") or {}
    keep = {record.get("runtime_dir", "")}
    if keep_previous and isinstance(record.get("previous"), dict):
        keep.add(record["previous"].get("runtime_dir", ""))
    removed = []
    root = install_dir / "runtimes"
    if root.is_dir():
        for child in sorted(root.iterdir()):
            if child.is_symlink() or not child.is_dir():
                continue
            rel = runtime_rel_dir(install_dir, child)
            if rel in keep:
                continue
            if not dry_run:
                shutil.rmtree(child, ignore_errors=True)
            removed.append(rel)
    return {"install_dir": str(install_dir), "kept": sorted(k for k in keep if k), "removed": removed}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_hash(root: Path) -> str:
    """Hash a Skill tree (the same algorithm the installer has always used)."""
    digest = hashlib.sha256()
    if not root.is_dir():
        return ""
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root)
        if any(part in IGNORE_NAMES for part in rel.parts):
            continue
        digest.update(rel.as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def runtime_tree_hash(root: Path) -> str:
    """Fingerprint a managed runtime directory.

    Symlinks are hashed by link target, bytecode caches are ignored, so running
    the installed CLI does not change the fingerprint while any real edit does.
    """
    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        return ""
    digest = hashlib.sha256()

    def walk(directory: Path, prefix: str):
        try:
            entries = sorted(directory.iterdir(), key=lambda item: item.name)
        except OSError:
            return
        for entry in entries:
            name = entry.name
            if name in IGNORE_NAMES or name.endswith((".pyc", ".pyo")):
                continue
            rel = f"{prefix}{name}"
            try:
                mode = entry.lstat().st_mode
            except OSError:
                continue
            if stat.S_ISLNK(mode):
                digest.update(f"L:{rel}:".encode("utf-8", "surrogateescape"))
                try:
                    digest.update(os.fsencode(os.readlink(entry)))
                except OSError:
                    digest.update(b"?")
                digest.update(b"\0")
            elif stat.S_ISDIR(mode):
                digest.update(f"D:{rel}\0".encode("utf-8", "surrogateescape"))
                walk(entry, rel + "/")
            elif stat.S_ISREG(mode):
                digest.update(f"F:{rel}:".encode("utf-8", "surrogateescape"))
                try:
                    digest.update(file_sha256(entry).encode("ascii"))
                except OSError:
                    digest.update(b"?")
                digest.update(b"\0")

    walk(root, "")
    return digest.hexdigest()


def engine_fingerprint(path: Path) -> str:
    """Legacy install.py engine fingerprint (modes, symlinks and file contents)."""
    if not os.path.lexists(path):
        return ""
    digest = hashlib.sha256()

    def add(item: Path):
        mode = item.lstat().st_mode
        digest.update(f"{item.relative_to(path)}:{mode}\0".encode())
        if stat.S_ISLNK(mode):
            digest.update(os.fsencode(os.readlink(item)))
        elif stat.S_ISDIR(mode):
            for child in sorted(item.iterdir()):
                if child.name != "__pycache__":
                    add(child)
        elif stat.S_ISREG(mode):
            digest.update(file_sha256(item).encode())
        digest.update(b"\0")

    add(path)
    return digest.hexdigest()


def engine_ownership(install_dir: Path, *, include_missing: bool) -> set[str]:
    saved = read_manifest(Path(install_dir)).get("engine", {}).get("file_hashes", {})
    if not isinstance(saved, dict):
        saved = {}
    owned = set()
    for rel in ENGINE_PATHS:
        path = Path(install_dir) / rel
        if path.is_symlink() or (rel.startswith("server/") and path.parent.is_symlink()):
            continue
        if (rel in saved and engine_fingerprint(path) == saved[rel]) or (
                include_missing and not path.exists()):
            owned.add(rel)
    return owned


def skill_installations(manifest: dict) -> list[dict]:
    records = manifest.get("skill_installations")
    if isinstance(records, list):
        found = [item for item in records if isinstance(item, dict)]
        if found:
            return found
    skill = manifest.get("skill")
    return [skill] if isinstance(skill, dict) else []


def skill_key(record: dict) -> tuple:
    return tuple(record.get(key) for key in ("host", "scope", "target", "config_path"))


def build_managed_entries(records: list[dict]) -> list[dict]:
    entries = []
    for item in records:
        host_scope = {"host": item.get("host"), "scope": item.get("scope")}
        if item.get("managed"):
            entries.append({"kind": "skill", **host_scope, "path": item.get("target")})
        if item.get("mcp_managed", item.get("registered", False)):
            entries.append({"kind": "mcp", **host_scope, "name": SERVER_NAME, "command": item.get("launcher")})
    return entries


def put_skill_record(manifest: dict, record: dict) -> dict:
    records = [item for item in skill_installations(manifest) if skill_key(item) != skill_key(record)]
    records.append(record)
    manifest["skill_installations"] = records
    manifest["skill"] = record
    manifest["managed_entries"] = build_managed_entries(records)
    return manifest


def remove_skill_record(manifest: dict, record: dict) -> dict:
    records = [item for item in skill_installations(manifest) if skill_key(item) != skill_key(record)]
    if records:
        manifest["skill_installations"] = records
        manifest["skill"] = records[-1]
        manifest["managed_entries"] = build_managed_entries(records)
    else:
        manifest.pop("skill_installations", None)
        manifest.pop("skill", None)
        manifest.pop("managed_entries", None)
    return manifest


def manifest_has_records(manifest: dict) -> bool:
    for key in ("runtime", "bootstrap", "skill", "skill_installations", "engine", "managed_files", "managed_entries"):
        value = manifest.get(key)
        if value:
            return True
    return False


def is_within(path: Path, parent: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(parent).resolve())
        return True
    except (ValueError, OSError):
        return False


@dataclass
class FileState:
    kind: str = "missing"
    data: bytes = b""
    link: str = ""


def capture_file_state(path: Path) -> FileState:
    try:
        mode = path.lstat().st_mode
    except OSError:
        return FileState()
    if stat.S_ISLNK(mode):
        try:
            return FileState("symlink", link=os.readlink(path))
        except OSError:
            return FileState()
    if stat.S_ISREG(mode):
        try:
            return FileState("file", data=path.read_bytes())
        except OSError:
            return FileState()
    return FileState("other")


def restore_file_state(path: Path, state: FileState):
    if state.kind == "file":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(state.data)
    elif state.kind == "symlink":
        if os.path.lexists(path):
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink()
        os.symlink(state.link, path)
    elif state.kind == "missing":
        if os.path.lexists(path):
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink()


def install_state_paths(install_dir: Path) -> dict[str, Path]:
    return {
        "launcher": Path(install_dir) / launcher_name(),
        "pointer": pointer_path(install_dir),
        "manifest": Path(install_dir) / "manifest.json",
    }


@dataclass
class InstallSnapshot:
    install_dir: Path
    states: dict[str, FileState]


def capture_install_state(install_dir: Path) -> InstallSnapshot:
    install_dir = Path(install_dir)
    return InstallSnapshot(install_dir, {
        name: capture_file_state(path) for name, path in install_state_paths(install_dir).items()
    })


def restore_install_state(snapshot: InstallSnapshot):
    for name, path in install_state_paths(snapshot.install_dir).items():
        restore_file_state(path, snapshot.states[name])


# ---------------------------------------------------------------------------
# Host configuration and MCP registration protection
# ---------------------------------------------------------------------------

@dataclass
class Registration:
    command: Path
    created: bool


@dataclass
class RegistrationState:
    status: str
    config_path: str
    detail: str = ""
    fix: str = ""
    command: str = ""
    args: list | None = None
    entry_type: str = "stdio"
    enabled: object = None
    entry: dict | None = None


def project_dir(args) -> Path:
    return Path(args.project_dir or Path.cwd()).expanduser().resolve()


def claude_config_dir(args) -> Path | None:
    directory = args.config_dir or os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(directory).expanduser().resolve() if directory else None


def host_config_path(args) -> Path:
    if args.host == "codex":
        if args.scope == "project":
            return project_dir(args) / ".codex" / "config.toml"
        base = args.config_dir or os.environ.get("CODEX_HOME") or Path.home() / ".codex"
        return Path(base).expanduser().resolve() / "config.toml"
    if args.scope == "project":
        return project_dir(args) / ".mcp.json"
    return (claude_config_dir(args) or Path.home()) / ".claude.json"


def claude_executable() -> str:
    """Resolve ``claude`` on PATH and refuse Windows executables from WSL interop."""
    claude = shutil.which("claude")
    if not claude:
        raise RegistrationError("the claude command was not found in PATH")
    real = os.path.realpath(claude).replace("\\", "/")
    if real.lower().endswith((".exe", ".cmd", ".bat", ".ps1")) or re.match(r"^/?mnt/", real.lower()):
        raise RegistrationError(f"the claude command resolves to a Windows executable: {real}")
    return claude


def _claude(args, *command: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    config_dir = claude_config_dir(args)
    if config_dir:
        env["CLAUDE_CONFIG_DIR"] = str(config_dir)
    cwd = project_dir(args) if args.scope == "project" or args.project_dir else None
    result = subprocess.run([claude_executable(), "mcp", *command], cwd=cwd, env=env,
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip().splitlines()
        raise RegistrationError(f"claude mcp {command[0]} failed: {detail[-1] if detail else 'unknown error'}")
    return result


def _document(text: str, path: Path, host: str) -> dict:
    try:
        if host == "claude-code":
            data = json.loads(text) if text else {}
        else:
            try:
                from tomllib import loads
            except ImportError:
                from tomli import loads
            data = loads(text)
    except ImportError as error:
        raise RegistrationError("Codex configuration requires Python 3.11+ or tomli") from error
    except ValueError as error:
        raise RegistrationError(f"invalid configuration in {path}: {error}") from error
    if not isinstance(data, dict):
        raise RegistrationError(f"expected a configuration object in {path}")
    return data


def _servers(data: dict, key: str, path: Path) -> dict:
    servers = data.get(key, {})
    if not isinstance(servers, dict):
        raise RegistrationError(f"{key} must be a table or object in {path}")
    return servers


def _check_entry(entry, config: Path, launchers: tuple[Path, ...]) -> Path:
    if not isinstance(entry, dict) or entry.get("command") not in tuple(map(str, launchers)):
        raise RegistrationError(f"{config} already has '{SERVER_NAME}' from another installation")
    if entry.get("enabled", True) is not True:
        raise RegistrationError(f"'{SERVER_NAME}' is disabled in {config}; enable it explicitly and retry")
    if entry.get("args", []) != [] or entry.get("type", "stdio") != "stdio":
        raise RegistrationError(f"'{SERVER_NAME}' has a customized launch configuration in {config}")
    return Path(entry["command"])


def _replace(config: Path, previous: str, updated: str) -> None:
    config.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=config.parent, delete=False) as file:
        tmp = Path(file.name)
        file.write(updated)
    try:
        if config.exists():
            tmp.chmod(stat.S_IMODE(config.stat().st_mode))
        if (config.read_text(encoding="utf-8") if config.exists() else "") != previous:
            raise RegistrationError(f"{config} changed during registration; retry")
        os.replace(tmp, config)
    finally:
        tmp.unlink(missing_ok=True)


def inspect_registration(args, launchers: tuple[Path, ...] = ()) -> RegistrationState:
    """Read-only inspection of the exact host/scope registration entry."""
    config = host_config_path(args)
    path_text = str(config)
    if not config.exists():
        return RegistrationState("missing", path_text)
    try:
        text = config.read_text(encoding="utf-8")
        data = _document(text, config, args.host)
        key = "mcp_servers" if args.host == "codex" else "mcpServers"
        servers = _servers(data, key, config)
    except (OSError, RegistrationError) as error:
        return RegistrationState("conflict", path_text, detail=str(error),
                                 fix=f"Inspect {config} and fix the configuration before retrying.")
    if SERVER_NAME not in servers:
        return RegistrationState("missing", path_text)
    entry = servers.get(SERVER_NAME)
    if not isinstance(entry, dict):
        return RegistrationState("conflict", path_text, detail=f"'{SERVER_NAME}' entry in {config} is not an object",
                                 fix=f"Edit {config} and define '{SERVER_NAME}' as a stdio MCP entry.")
    command = entry.get("command") if isinstance(entry.get("command"), str) else ""
    args_list = entry.get("args", [])
    entry_type = entry.get("type", "stdio")
    enabled = entry.get("enabled", True)
    base = RegistrationState("enabled", path_text, command=command, args=args_list if isinstance(args_list, list) else [],
                             entry_type=entry_type if isinstance(entry_type, str) else str(entry_type),
                             enabled=enabled, entry=dict(entry))
    if enabled is not True:
        base.status = "disabled"
        base.detail = f"'{SERVER_NAME}' is disabled in {config}; runtime may exist but the host registration is disabled"
        base.fix = f"Enable '{SERVER_NAME}' in {config} (remove enabled = false or set it to true), then rerun detection."
        return base
    if entry_type != "stdio" or args_list != []:
        base.status = "conflict"
        base.detail = f"'{SERVER_NAME}' in {config} has a customized launch configuration"
        base.fix = f"Inspect '{SERVER_NAME}' in {config}; keep one stdio entry with args = [], then rerun."
        return base
    if launchers and command not in tuple(map(str, launchers)):
        base.status = "conflict"
        base.detail = f"{config} already has '{SERVER_NAME}' from another installation"
        base.fix = f"Inspect '{SERVER_NAME}' in {config} or remove/rename the conflicting entry, then rerun."
        return base
    return base


def register(args, launcher: Path, alternate: Path | None = None) -> Registration:
    config = host_config_path(args)
    launchers = (launcher, alternate) if alternate else (launcher,)
    text = config.read_text(encoding="utf-8") if config.exists() else ""
    key = "mcp_servers" if args.host == "codex" else "mcpServers"
    data = _document(text, config, args.host)
    servers = _servers(data, key, config)
    if SERVER_NAME in servers:
        return Registration(_check_entry(servers[SERVER_NAME], config, launchers), False)

    if args.host == "claude-code":
        # The effective `mcp get` can return a different scope. Verify the requested file.
        _claude(args, "add", "--transport", "stdio", "--scope", args.scope, SERVER_NAME, "--", str(launcher))
        written = _document(config.read_text(encoding="utf-8"), config, args.host)
        entry = _servers(written, key, config).get(SERVER_NAME)
        return Registration(_check_entry(entry, config, (launcher,)), True)

    section = (f"[{key}.{SERVER_NAME}]\ncommand = {json.dumps(str(launcher), ensure_ascii=False)}\n"
               "args = []\nstartup_timeout_sec = 30\ntool_timeout_sec = 600\n")
    updated = text + ("\n\n" if text else "") + section
    parsed = _document(updated, config, args.host)
    _check_entry(_servers(parsed, key, config)[SERVER_NAME], config, (launcher,))
    _replace(config, text, updated)
    return Registration(launcher, True)


def unregister(args, launcher: Path) -> bool:
    config = host_config_path(args)
    if not config.exists():
        return False
    text = config.read_text(encoding="utf-8")
    data = _document(text, config, args.host)
    key = "mcp_servers" if args.host == "codex" else "mcpServers"
    servers = _servers(data, key, config)
    if SERVER_NAME not in servers:
        return False
    _check_entry(servers[SERVER_NAME], config, (launcher,))
    if args.host == "claude-code":
        _claude(args, "remove", "--scope", args.scope, SERVER_NAME)
        return True

    # Remove only a standalone table, and verify every other setting survives.
    del servers[SERVER_NAME]
    if not servers:
        del data[key]
    headers = list(re.finditer(r"(?m)^[ \t]*\[.*\][ \t]*(?:#[^\n]*)?$", text))
    for index, header in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        updated = text[:header.start()] + text[end:]
        try:
            remaining = _document(updated, config, args.host)
        except RegistrationError:
            continue
        if remaining.get(key) == {} and key not in data:
            del remaining[key]
        if remaining == data:
            _replace(config, text, updated)
            return True
    raise RegistrationError(f"cannot remove '{SERVER_NAME}' without rewriting other settings in {config}")


# ---------------------------------------------------------------------------
# Skill validation, atomic copy and manifest ownership
# ---------------------------------------------------------------------------

@dataclass
class SkillPlan:
    source: Path
    source_hash: str
    target: Path
    config_path: str
    config_dir: str | None
    project_dir: str | None
    previous: dict
    managed: bool
    action: str  # "same" | "skip" | "copy" | "upgrade"
    current_hash: str = ""


@dataclass
class SkillChange:
    target: Path
    source_hash: str
    managed: bool
    created: bool = False
    replaced: bool = False
    backup: Path | None = None


def skill_target(args) -> Path:
    """Skill target path for the selected host/scope, matching install.py rules."""
    if args.host == "codex":
        if args.scope == "user":
            return (Path.home() / ".agents" / "skills" / SKILL_NAME).resolve()
        return (project_dir(args) / ".agents" / "skills" / SKILL_NAME).resolve()
    if args.host != "claude-code":
        raise SetupError(f"unsupported host: {args.host}", f"Supported hosts: {', '.join(SUPPORTED_HOSTS)}.")
    if args.scope == "user":
        config_dir = claude_config_dir(args) or (Path.home() / ".claude")
        return (config_dir / "skills" / SKILL_NAME).resolve()
    return (project_dir(args) / ".claude" / "skills" / SKILL_NAME).resolve()


def _frontmatter_description_complete(front: str) -> bool:
    match = re.search(r"^description:\s*(.*)$", front, re.M)
    if not match:
        return False
    value = match.group(1).strip()
    if value and value not in (">", ">-", ">+", "|", "|-", "|+"):
        return bool(value.strip("'\"").strip())
    rest = front[match.end():].splitlines()
    block = []
    for line in rest:
        if line.startswith((" ", "\t")):
            block.append(line.strip())
        elif not line.strip():
            block.append("")
        else:
            break
    return any(block)


def validate_skill_dir(skill_dir: Path):
    """Validate SKILL.md frontmatter and every relative Markdown/reference link."""
    skill_dir = Path(skill_dir)
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        raise SetupError(f"SKILL.md not found in {skill_dir}",
                         "Use the repository's skills/lian directory.")
    text = skill_md.read_text(encoding="utf-8")
    match = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not match:
        raise SetupError(f"{skill_md} has no YAML frontmatter",
                         "Add name and description between --- markers.")
    front = match.group(1)
    if not re.search(rf"^name:\s*['\"]?{re.escape(SKILL_NAME)}['\"]?\s*$", front, re.M):
        raise SetupError(f"{skill_md} frontmatter name must be '{SKILL_NAME}'",
                         f"Set the name field to {SKILL_NAME}.")
    if not _frontmatter_description_complete(front):
        raise SetupError(f"{skill_md} frontmatter has no description",
                         "Add a description that says when the Skill should be used.")
    problems = []
    for md in sorted(skill_dir.rglob("*.md")):
        content = md.read_text(encoding="utf-8")
        for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", content):
            target = target.strip().split()[0].strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            path_part = target.split("#", 1)[0]
            if path_part.startswith("/"):
                problems.append(f"{md.relative_to(skill_dir)}: absolute link {target}")
                continue
            resolved = (md.parent / path_part).resolve()
            try:
                resolved.relative_to(skill_dir.resolve())
            except ValueError:
                problems.append(f"{md.relative_to(skill_dir)}: link escapes the Skill directory: {target}")
                continue
            if not resolved.exists():
                problems.append(f"{md.relative_to(skill_dir)}: link target is missing: {target}")
        for ref in re.findall(r"`(references/[A-Za-z0-9._/-]+)`", content):
            if not (skill_dir / ref).exists():
                problems.append(f"{md.relative_to(skill_dir)}: referenced file is missing: {ref}")
    if problems:
        raise SetupError("Skill validation failed:\n  " + "\n  ".join(problems),
                         "Fix the listed links so the Skill works when copied on its own.")


def read_skill_metadata(skill_dir: Path) -> dict:
    skill_dir = Path(skill_dir).resolve()
    release_path = skill_dir / "release.json"
    release: dict = {}
    try:
        data = json.loads(release_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            release = data
    except (OSError, ValueError):
        release = {}
    requires = str(release.get("requires_lian") or "").strip()
    if not requires:
        try:
            text = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
            front = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
            if front:
                match = re.search(r"requires-lian:\s*['\"]?([^'\"\n]+)['\"]?", front.group(1))
                if match:
                    requires = match.group(1).strip()
        except OSError:
            pass
    version = str(release.get("version") or DEFAULT_VERSION)
    return {
        "skill_dir": str(skill_dir),
        "requires": requires or DEFAULT_REQUIRES,
        "default_version": version,
        "package": str(release.get("package") or DEFAULT_PACKAGE),
        "release": release,
    }


def plan_skill_copy(args, install_dir: Path) -> SkillPlan:
    """Validate Skill ownership rules without writing anything."""
    source = Path(SKILL_DIR).resolve()
    source_hash = tree_hash(source)
    target = skill_target(args)
    config_path = str(host_config_path(args))
    config_dir_value = str(claude_config_dir(args)) if args.host == "claude-code" else None
    project_value = str(project_dir(args)) if args.scope == "project" else None
    manifest = read_manifest(Path(install_dir))
    records = skill_installations(manifest)
    selection_key = (args.host, args.scope, str(target), config_path)
    previous = next((item for item in records if skill_key(item) == selection_key), {})
    managed = bool(previous.get("managed", False))
    if source == target:
        return SkillPlan(source, source_hash, target, config_path, config_dir_value,
                         project_value, previous, managed, "same")
    conflict = SetupError(f"a different Lian Skill already exists at {target}",
                          "Keep that copy and choose a different project or scope.")
    if target.is_symlink():
        raise conflict
    if target.exists():
        if not target.is_dir():
            raise conflict
        current_hash = tree_hash(target)
        if current_hash == source_hash:
            return SkillPlan(source, source_hash, target, config_path, config_dir_value,
                             project_value, previous, managed, "skip", current_hash)
        if managed and current_hash == previous.get("tree_hash"):
            return SkillPlan(source, source_hash, target, config_path, config_dir_value,
                             project_value, previous, True, "upgrade", current_hash)
        raise conflict
    return SkillPlan(source, source_hash, target, config_path, config_dir_value,
                     project_value, previous, True, "copy")


def add_skill_dry_run_step(plan: SkillPlan, add):
    if plan.action == "same":
        add("skill_files", "ok", f"source and target are the same directory; skipping copy ({plan.target})")
    elif plan.action == "skip":
        add("skill_files", "ok", f"already installed at {plan.target}")
    elif plan.action == "copy":
        add("skill_files", "dry_run", f"would copy {plan.source} -> {plan.target}")
    elif plan.action == "upgrade":
        add("skill_files", "dry_run", f"would upgrade {plan.target} to the current Skill")


def copy_tree_atomic(src: Path, dst: Path, *, keep_backup: bool = False) -> Path | None:
    """Copy ``src`` into ``dst`` via a temporary sibling and atomic renames."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    token = f"{os.getpid()}-{time.time_ns()}"
    stage = dst.parent / f".{dst.name}.new-{token}"
    backup = dst.parent / f".{dst.name}.old-{token}"
    try:
        shutil.copytree(src, stage, ignore=shutil.ignore_patterns(*IGNORE_NAMES))
    except OSError:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    moved_old = False
    try:
        if os.path.lexists(dst):
            os.rename(dst, backup)
            moved_old = True
        os.rename(stage, dst)
    except OSError:
        if moved_old and not os.path.lexists(dst) and backup.exists():
            try:
                os.rename(backup, dst)
            except OSError:
                pass
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return backup if moved_old else None


def apply_skill_change(plan: SkillPlan, add) -> SkillChange:
    """Copy/upgrade the Skill (non dry-run), returning a rollback handle."""
    target = plan.target
    if plan.action == "same":
        add("skill_files", "ok", f"source and target are the same directory; skipping copy ({target})")
        return SkillChange(target, plan.source_hash, plan.managed)
    conflict = SetupError(f"a different Lian Skill already exists at {target}",
                          "Keep that copy and choose a different project or scope.")
    if target.is_symlink():
        raise conflict
    if target.exists():
        if not target.is_dir():
            raise conflict
        current_hash = tree_hash(target)
        if current_hash == plan.source_hash:
            add("skill_files", "ok", f"already installed at {target}")
            return SkillChange(target, plan.source_hash, plan.managed)
        if not (plan.managed and current_hash == plan.previous.get("tree_hash")):
            raise conflict
        try:
            backup = copy_tree_atomic(plan.source, target, keep_backup=True)
        except OSError as error:
            raise SetupError(f"could not replace {target}: {error}", "Check permissions and retry.")
        if backup is None:
            # The old target vanished between the check and the copy: treat the new copy as ours to remove.
            add("skill_files", "ok", f"copied {plan.source} -> {target}")
            return SkillChange(target, plan.source_hash, True, created=True)
        add("skill_files", "ok", f"upgraded {target}")
        return SkillChange(target, plan.source_hash, True, created=False, replaced=True, backup=backup)
    try:
        backup = copy_tree_atomic(plan.source, target, keep_backup=True)
    except OSError as error:
        raise SetupError(f"could not copy the Skill to {target}: {error}",
                         "Check permissions on the target directory and rerun.")
    if backup is not None:
        # A target appeared between the check and the copy: keep it as the rollback backup.
        add("skill_files", "ok", f"upgraded {target}")
        return SkillChange(target, plan.source_hash, True, created=False, replaced=True, backup=backup)
    add("skill_files", "ok", f"copied {plan.source} -> {target}")
    return SkillChange(target, plan.source_hash, True, created=True)


def commit_skill_change(change: SkillChange | None):
    if change is not None and change.backup is not None and change.backup.exists():
        shutil.rmtree(change.backup, ignore_errors=True)


def restore_skill_change(change: SkillChange) -> tuple[bool, str]:
    """Undo a Skill copy/upgrade; returns (did_restore, error)."""
    try:
        if change.backup is not None and change.backup.exists():
            if os.path.lexists(change.target):
                if change.target.is_dir() and not change.target.is_symlink():
                    shutil.rmtree(change.target)
                else:
                    change.target.unlink()
            os.rename(change.backup, change.target)
            return True, ""
        if change.created and os.path.lexists(change.target):
            if change.target.is_dir() and not change.target.is_symlink():
                shutil.rmtree(change.target)
            else:
                change.target.unlink()
            return True, ""
        return False, ""
    except OSError as error:
        return False, str(error)


# ---------------------------------------------------------------------------
# Runtime detection (doctor/capabilities in an isolated workspace)
# ---------------------------------------------------------------------------

def parse_version(text: str | None) -> tuple[int, ...] | None:
    if not text:
        return None
    match = re.search(r"(\d+(?:\.\d+)*)", str(text))
    if not match:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def satisfies_requirement(version: str | None, requirement: str) -> bool:
    parsed = parse_version(version)
    if parsed is None:
        return False
    requirement = (requirement or "").strip()
    if not requirement:
        return True
    for clause in requirement.split(","):
        clause = clause.strip()
        if not clause:
            continue
        match = re.match(r"^(==|>=|<=|!=|>|<|~=)?\s*(\d+(?:\.\d+)*)$", clause)
        if not match:
            return False
        operator, wanted_text = match.group(1) or "==", match.group(2)
        wanted = parse_version(wanted_text)
        if operator in ("==", "~=") and parsed != wanted:
            return False
        if operator == "!=" and parsed == wanted:
            return False
        if operator == ">=" and parsed < wanted:
            return False
        if operator == "<=" and parsed > wanted:
            return False
        if operator == ">" and parsed <= wanted:
            return False
        if operator == "<" and parsed >= wanted:
            return False
    return True


def version_decision(engine_version: str | None, requires: str, requested: str | None = None) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    parsed = parse_version(engine_version)
    if parsed is None:
        return False, ["version_unknown"]
    if not satisfies_requirement(engine_version, requires):
        reasons.append("version_incompatible")
    if requested and parse_version(requested) is not None and parsed != parse_version(requested):
        reasons.append("explicit_version_mismatch")
    return not reasons, reasons


def _host_args(host: str, scope: str, project_dir: str | None, config_dir: str | None) -> SimpleNamespace:
    return SimpleNamespace(host=host, scope=scope, project_dir=project_dir, config_dir=config_dir)


def _cli_for_launcher(launcher: Path) -> Path | None:
    """Resolve the Lian CLI behind a registered launcher (legacy venv or current-runtime)."""
    if launcher.name == "lian":
        return launcher
    derived = launcher.parent / "venv"
    cli = venv_cli(derived)
    if cli.is_file():
        return cli
    if launcher.name in (LAUNCHER_NAME, LEGACY_LAUNCHER_NAME):
        pointer = read_pointer(launcher.parent)
        if pointer:
            relative = Path(pointer)
            if not relative.is_absolute():
                candidate = launcher.parent / relative / "venv" / "bin" / "lian"
                try:
                    if candidate.is_file() and is_within(candidate, launcher.parent):
                        return candidate
                except OSError:
                    return None
    return None


def discover_candidates(*, install_dir: Path, host: str = "claude-code", scope: str = "user",
                        project_dir: str | None = None, config_dir: str | None = None,
                        explicit_cli: str | None = None, path_env: str | None = None) -> list[dict]:
    args = _host_args(host, scope, project_dir, config_dir)
    candidates: list[dict] = []
    seen: set[str] = set()

    def add(source: str, cli_path: Path, launcher: Path | None = None, **extra):
        resolved = str(Path(cli_path).expanduser().resolve())
        if resolved in seen:
            return
        if not Path(resolved).is_file():
            return
        seen.add(resolved)
        item = {"source": source, "cli_path": resolved, "launcher": str(launcher) if launcher else "",
                "mcp_registered": False, "mcp_healthy": None, "registration_status": "missing"}
        item.update(extra)
        candidates.append(item)

    if explicit_cli:
        add("explicit", Path(explicit_cli))

    config_path = host_config_path(args)
    state = inspect_registration(args)
    command = state.command if state.status in ("enabled", "disabled") else ""
    if command:
        launcher = Path(command)
        cli = _cli_for_launcher(launcher)
        if cli is not None:
            add("mcp-registration", cli, launcher=launcher, config_path=str(config_path),
                mcp_registered=state.status == "enabled", registration_status=state.status)

    install_dir = Path(install_dir)
    managed = current_runtime(install_dir)
    if managed:
        managed_cli = Path(managed["cli_path"])
        launcher = Path(managed.get("launcher") or (install_dir / launcher_name()))
        add("managed-install", managed_cli, launcher=launcher if launcher.is_file() else None,
            install_dir=str(install_dir), runtime_dir=managed.get("runtime_dir"),
            runtime_version=managed.get("version"))

    which = shutil.which("lian", path=path_env if path_env is not None else os.environ.get("PATH"))
    if which:
        real = os.path.realpath(which).replace("\\", "/").lower()
        if real.startswith("/mnt/") or real.endswith((".exe", ".cmd", ".bat", ".ps1")):
            which = None
        if which:
            add("path", Path(which))

    # Mark candidates whose launcher matches the host registration; disabled/conflict never count as registered.
    if command:
        for item in candidates:
            if item.get("launcher") and Path(item["launcher"]).expanduser().resolve() == Path(command).expanduser().resolve():
                item["config_path"] = str(config_path)
                item["registration_status"] = state.status
                if state.status == "enabled":
                    item["mcp_registered"] = True
                else:
                    item["mcp_registered"] = False
                    item["mcp_healthy"] = None
    return candidates


def _run_json(command: list[str], timeout: int = 180) -> tuple[int, dict | None, str]:
    try:
        proc = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as error:
        return 1, None, str(error)
    text = proc.stdout or ""
    try:
        start = text.find("{")
        payload = json.loads(text[start:]) if start >= 0 else None
    except ValueError:
        payload = None
    return proc.returncode, payload, ((proc.stderr or "") + "\n" + text).strip()[-600:]


def probe_launcher(launcher: Path | str, python: Path | str | None = None) -> tuple[bool, list[str], str]:
    """Run the hidden --probe-launcher helper with the selected Python interpreter."""
    script = str(Path(__file__).resolve())
    interpreter = str(python) if python else sys.executable
    command = [interpreter, script, "--probe-launcher", str(launcher)]
    try:
        proc = subprocess.run(command, text=True, capture_output=True, timeout=90)
    except (OSError, subprocess.SubprocessError) as error:
        return False, [], str(error)
    if proc.returncode != 0:
        return False, [], ((proc.stderr or "") + " " + (proc.stdout or "")).strip()[-300:]
    try:
        text = proc.stdout or ""
        data = json.loads(text[text.index("{"):])
        return True, list(data.get("tools", [])), ""
    except (ValueError, AttributeError):
        return False, [], "probe returned invalid JSON"


def python_for_cli(cli_path: Path) -> str:
    sibling = Path(cli_path).parent / "python"
    return str(sibling) if sibling.is_file() else sys.executable


def probe_candidate(candidate: dict, *, requires: str, requested_version: str | None) -> dict:
    cli = Path(candidate["cli_path"])
    result = dict(candidate)
    result.update({
        "version": None, "platform": None, "platform_supported": False,
        "parser_available": False, "parser_verified": False,
        "missing_queries": list(REQUIRED_QUERIES), "doctor_status": None,
        "reasons": [], "fix": "", "compatible": False, "capabilities": None,
        "mcp_healthy": candidate.get("mcp_healthy"),
    })
    if not cli.is_file():
        result["reasons"] = ["cli_missing"]
        result["fix"] = "Provide a compatible Lian CLI path or install a wheel."
        return result
    with tempfile.TemporaryDirectory(prefix="lian-detect-") as scratch:
        workspace = Path(scratch) / "workspace"
        rc, doctor, raw = _run_json([str(cli), "doctor", "--json", "--workspace", str(workspace)], timeout=180)
        cap_rc, cap_payload, cap_raw = _run_json([str(cli), "capabilities", "--json"], timeout=60)
    if not isinstance(doctor, dict):
        result["reasons"].append("doctor_invalid")
        result["fix"] = f"Could not read `lian doctor --json` output from {cli}: {raw[-200:]}"
        return result
    caps = doctor.get("capabilities")
    if not isinstance(caps, dict) and isinstance(cap_payload, dict):
        caps = cap_payload.get("capabilities")
    if not isinstance(caps, dict):
        caps = {}
    version = doctor.get("version") or caps.get("version")
    platform_value = doctor.get("platform") or caps.get("platform") or platform_key()
    parse_python = (caps.get("parse") or {}).get("python") or {}
    query_python = (caps.get("query") or {}).get("python") or {}
    missing_queries = [name for name in REQUIRED_QUERIES
                       if not (isinstance(query_python.get(name), dict) and query_python[name].get("verified"))]
    result.update({
        "version": version,
        "platform": platform_value,
        "platform_supported": bool(caps.get("platform_supported")) and caps.get("platform") == platform_value,
        "parser_available": bool(parse_python.get("available")),
        "parser_verified": bool(parse_python.get("verified")),
        "missing_queries": missing_queries,
        "doctor_status": doctor.get("status"),
        "capabilities": {"parse": caps.get("parse", {}), "query": caps.get("query", {}),
                         "platform": caps.get("platform", platform_value),
                         "platform_supported": caps.get("platform_supported", False)},
    })
    reasons = result["reasons"]
    fixes = []
    if rc != 0 or doctor.get("status") != "ok":
        reasons.append("doctor_failed")
        fixes.append(doctor.get("fix") or next((item.get("fix") for item in doctor.get("checks", [])
                                                if item.get("status") == "failed" and item.get("fix")), ""))
    if not result["platform_supported"]:
        reasons.append("unsupported_platform")
        fixes.append("Install a Lian wheel built for this platform.")
    if not result["parser_available"]:
        reasons.append("parser_missing")
        fixes.append("Install a Lian wheel that includes the Python parser for this platform.")
    elif not result["parser_verified"]:
        reasons.append("parser_unverified")
        fixes.append("The Python parser is present but did not pass verification.")
    if missing_queries:
        reasons.append("missing_queries")
        fixes.append("Missing verified semantic queries: " + ", ".join(missing_queries) + ".")
    ok_version, version_reasons = version_decision(version, requires, requested_version)
    reasons.extend(version_reasons)
    if "version_incompatible" in version_reasons:
        fixes.append(f"Installed Lian {version} does not satisfy Skill requirement {requires}.")
    if "explicit_version_mismatch" in version_reasons:
        fixes.append(f"Installed Lian {version} does not match requested version {requested_version}.")
    if "version_unknown" in version_reasons:
        fixes.append("Could not determine the installed Lian version.")
    result["reasons"] = list(dict.fromkeys(reasons))
    result["fix"] = next((item for item in fixes if item), "")
    result["compatible"] = not result["reasons"]
    if result.get("mcp_registered") and result.get("launcher"):
        ok, tools, error = probe_launcher(result["launcher"], python_for_cli(cli))
        result["mcp_healthy"] = ok
        result["mcp_tools"] = tools
        if not ok:
            result["mcp_error"] = error
    return result


def detect_runtime(*, skill_dir: Path, install_dir: Path, host: str = "claude-code", scope: str = "user",
                   project_dir: str | None = None, config_dir: str | None = None,
                   explicit_cli: str | None = None, requested_version: str | None = None,
                   path_env: str | None = None) -> dict:
    metadata = read_skill_metadata(skill_dir)
    host_args = _host_args(host, scope, project_dir, config_dir)
    registration_state = inspect_registration(host_args)
    candidates = discover_candidates(install_dir=Path(install_dir), host=host, scope=scope,
                                     project_dir=project_dir, config_dir=config_dir,
                                     explicit_cli=explicit_cli, path_env=path_env)
    probed = [probe_candidate(item, requires=metadata["requires"], requested_version=requested_version)
              for item in candidates]
    compatible = [item for item in probed if item["compatible"]]
    selected = None
    for item in compatible:
        if item.get("mcp_registered") and item.get("mcp_healthy"):
            selected = item
            break
    if selected is None and compatible:
        selected = compatible[0]
    registration = {
        "status": registration_state.status,
        "config_path": registration_state.config_path,
        "command": registration_state.command,
        "detail": registration_state.detail,
        "fix": registration_state.fix,
    }
    if registration_state.status == "enabled":
        matched = next((item for item in probed if item.get("registration_status") == "enabled"
                        and item.get("launcher") == registration_state.command), None)
        if matched is not None and not matched.get("mcp_healthy"):
            registration["status"] = "probe_failed"
            registration["detail"] = (f"'{SERVER_NAME}' is enabled in {registration_state.config_path} "
                                      f"but the MCP probe failed")
            registration["fix"] = ("Check the registered launcher and rerun the probe; "
                                   "re-enable after fixing it or register a verified runtime.")
    if selected:
        runtime_status = "compatible"
        needs_registration = not (selected.get("mcp_registered") and selected.get("mcp_healthy")
                                  and registration["status"] == "enabled")
        reason = ""
        fix = ""
    else:
        runtime_status = "incompatible" if probed else "missing"
        needs_registration = True
        if probed:
            reason = "no_compatible_runtime"
            fix = next((item["fix"] for item in probed if item.get("fix")), "") or \
                "Install a compatible Lian wheel built for this platform."
        else:
            reason = "no_runtime_found"
            fix = "Install a compatible Lian wheel built for this platform (or pass --wheel / --cli)."
    selected_summary = None
    if selected:
        selected_summary = {key: selected.get(key) for key in (
            "source", "cli_path", "version", "platform", "launcher", "config_path", "install_dir",
            "mcp_registered", "mcp_healthy", "mcp_tools", "registration_status") if selected.get(key) is not None}
        if registration_state.status in ("disabled", "conflict"):
            selected_summary["mcp_registration_status"] = registration_state.status
        elif selected.get("registration_status") == "enabled":
            selected_summary["mcp_registration_status"] = "enabled" if registration["status"] == "enabled" else registration["status"]
    here = platform_key()
    return {
        "schema_version": 1,
        "command": "runtime-detect",
        "status": runtime_status,
        "runtime": runtime_status,
        "required_version": metadata["requires"],
        "requested_version": requested_version,
        "default_version": metadata["default_version"],
        "package": metadata["package"],
        "platform": here,
        "platform_supported": is_supported(here),
        "selected": selected_summary,
        "registration": registration,
        "runtime_diagnostics": runtime_diagnostics(install_dir),
        "needs_registration": needs_registration,
        "reason": reason,
        "fix": fix,
        "candidates": probed,
    }


def write_launcher(install_dir: Path, cli_path: Path) -> Path:
    """Create a launcher for an externally installed compatible CLI."""
    install_dir = Path(install_dir)
    install_dir.mkdir(parents=True, exist_ok=True)
    target = install_dir / launcher_name()
    if target.is_symlink():
        raise ValueError(f"{target} is a symbolic link")
    if (install_dir / "lian-src").is_file() and (install_dir / "venv").is_dir():
        text = LAUNCHER_TEXT
    else:
        text = ("#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                f"export LIAN_WORKSPACE=\"${{LIAN_WORKSPACE:-{install_dir / 'workspace'}}}\"\n"
                f"exec \"{cli_path}\" mcp serve \"$@\"\n")
    write_text_atomic(target, text)
    target.chmod(0o755)
    return target


def legacy_managed_launcher(install_dir: Path, manifest: dict) -> Path | None:
    legacy = Path(install_dir) / LEGACY_LAUNCHER_NAME
    bootstrap = manifest.get("bootstrap") if isinstance(manifest.get("bootstrap"), dict) else {}
    if bootstrap.get("launcher") == str(legacy) and legacy.is_file():
        return legacy
    return None


# ---------------------------------------------------------------------------
# Hidden --probe-launcher helper (imports anyio/mcp only when actually run)
# ---------------------------------------------------------------------------

REQUIRED_MCP_TOOLS = {"run_lian", "current_run", "use_run", "trace_value", "call_path"}


def run_probe_mode(launcher: str) -> int:
    """Start ``launcher`` over stdio, list tools and call current_run with a 60s budget."""
    try:
        import anyio
        from mcp.client.session import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
    except Exception as error:  # noqa: BLE001 - report every probe failure to the installer
        print(f"MCP probe failed: {error}", file=sys.stderr)
        return 1

    async def probe() -> dict:
        params = StdioServerParameters(command=launcher, args=[], env=dict(os.environ))
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = sorted(tool.name for tool in (await session.list_tools()).tools)
                missing = sorted(REQUIRED_MCP_TOOLS - set(tools))
                if missing:
                    raise RuntimeError(f"MCP server is missing required tools: {', '.join(missing)}")
                result = await session.call_tool("current_run", {})
                text = result.content[0].text if result.content else ""
                if getattr(result, "is_error", getattr(result, "isError", False)):
                    raise RuntimeError(f"current_run failed: {text}")
                payload = json.loads(text)  # the tool must return valid JSON
                return {"tools": tools, "current_run": payload}

    async def probe_with_timeout() -> dict:
        with anyio.fail_after(60):
            return await probe()

    try:
        summary = anyio.run(probe_with_timeout)
    except Exception as error:  # noqa: BLE001 - report every probe failure to the installer
        print(f"MCP probe failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# Bootstrap orchestration: install / reuse / rollback
# ---------------------------------------------------------------------------

def run_mcp_probe(python: Path | str, launcher: Path | str, timeout: int = 90) -> tuple[bool, str]:
    """Invoke [python, setup.py, --probe-launcher, launcher] and summarise failures."""
    script = str(Path(__file__).resolve())
    try:
        proc = subprocess.run([str(python), script, "--probe-launcher", str(launcher)],
                              text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f"{launcher}: MCP probe timed out after {timeout} seconds"
    except (OSError, subprocess.SubprocessError) as error:
        return False, f"{launcher}: {error}"
    if proc.returncode:
        lines = ((proc.stderr or "") + " " + (proc.stdout or "")).strip().splitlines()
        return False, f"{launcher}: {lines[-1] if lines else 'probe failed'}"
    return True, ""


class Bootstrap:
    def __init__(self, args, metadata: dict, install_dir: Path, steps: list[dict]):
        self.args = args
        self.metadata = metadata
        self.install_dir = install_dir
        self.steps = steps

    # -- reporting ---------------------------------------------------------------------
    def add(self, name: str, status: str, detail: str = "", fix: str = ""):
        entry = {"name": name, "status": status, "detail": detail}
        if fix:
            entry["fix"] = fix
        self.steps.append(entry)
        if not self.args.json:
            print(f"[{status}] {name}" + (f": {detail}" if detail else ""))
            if fix:
                print(f"       fix: {fix}")

    def finish(self, status: str, detection: dict | None = None, extra: dict | None = None) -> int:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "command": "skill-bootstrap",
            "status": status,
            "host": self.args.host,
            "scope": self.args.scope,
            "steps": self.steps,
        }
        if detection is not None:
            payload["detection"] = self.detection_summary(detection)
        if extra:
            payload.update(extra)
        failed = next((step for step in reversed(self.steps) if step["status"] == "failed"), None)
        if failed:
            payload["error"] = failed["detail"]
            if failed.get("fix"):
                payload["fix"] = failed["fix"]
        if self.args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Lian installer: {status}")
        return 1 if status == "failed" else 0

    @staticmethod
    def detection_summary(detection: dict) -> dict:
        return {key: detection.get(key) for key in (
            "runtime", "required_version", "requested_version", "default_version", "platform",
            "platform_supported", "selected", "needs_registration", "reason", "fix")}

    # -- manifest helpers --------------------------------------------------------------
    def make_bootstrap_record(self, *, launcher, cli_path, version, source: str = "", spec: str = "",
                              mcp_registered: bool = False, python_path: str = "", runtime_dir: str = "",
                              wheel_sha256: str = "", launcher_managed: bool = False,
                              launcher_sha256: str = "") -> dict:
        record = {
            "host": self.args.host, "scope": self.args.scope, "launcher": str(launcher),
            "cli_path": str(cli_path), "version": str(version),
            "config_path": str(host_config_path(self.args)), "source": source, "spec": spec,
            "mcp_registered": bool(mcp_registered),
        }
        if python_path:
            record["python_path"] = str(python_path)
        if runtime_dir:
            record["runtime_dir"] = str(runtime_dir)
        if wheel_sha256:
            record["wheel_sha256"] = wheel_sha256
        if launcher_sha256:
            record["launcher_sha256"] = launcher_sha256
        if launcher_managed:
            record["launcher_managed"] = True
        return record

    def make_skill_record(self, plan: SkillPlan, *, launcher="", registered: bool = False,
                          created: bool = False, managed: bool | None = None, cli_path="",
                          version: str = "", legacy_mcp_managed: bool = False) -> dict:
        previous = plan.previous if isinstance(plan.previous, dict) else {}
        if "mcp_managed" in previous:
            inherited_mcp_managed = bool(previous.get("mcp_managed"))
        elif previous:
            inherited_mcp_managed = bool(previous.get("registered", False))
        else:
            # Older manifests only had a bootstrap record; inherit its MCP ownership.
            inherited_mcp_managed = bool(legacy_mcp_managed)
        return {
            "host": self.args.host,
            "scope": self.args.scope,
            "target": str(plan.target),
            "source": str(plan.source),
            "tree_hash": plan.source_hash,
            "config_path": plan.config_path,
            "config_dir": plan.config_dir,
            "project_dir": plan.project_dir,
            "launcher": str(launcher) if launcher else "",
            "managed": bool(plan.managed if managed is None else managed),
            "registered": bool(registered),
            "mcp_managed": bool(created or inherited_mcp_managed),
            "cli_path": str(cli_path) if cli_path else "",
            "version": str(version) if version else "",
        }

    def legacy_bootstrap_mcp_managed(self, manifest: dict, launcher) -> bool:
        """Whether an older bootstrap record shows the MCP entry is installer-managed."""
        bootstrap = manifest.get("bootstrap") if isinstance(manifest.get("bootstrap"), dict) else {}
        if not bootstrap.get("mcp_registered"):
            return False
        if bootstrap.get("host") != self.args.host or bootstrap.get("scope") != self.args.scope:
            return False
        recorded = bootstrap.get("launcher")
        if not isinstance(recorded, str) or not recorded or launcher is None:
            return False
        try:
            return Path(recorded).expanduser().resolve() == Path(launcher).expanduser().resolve()
        except OSError:
            return False

    def persist_manifest(self, manifest: dict, *, bootstrap_record: dict | None = None,
                         skill_record: dict | None = None, runtime_record_value: dict | None = None) -> dict:
        if not isinstance(manifest, dict):
            manifest = {}
        manifest["schema_version"] = SCHEMA_VERSION
        manifest["installer_version"] = INSTALLER_VERSION
        manifest["install_dir"] = str(self.install_dir)
        if runtime_record_value is not None:
            manifest["runtime"] = runtime_record_value
        if bootstrap_record is not None:
            manifest["bootstrap"] = bootstrap_record
        if skill_record is not None:
            put_skill_record(manifest, skill_record)
        write_manifest(self.install_dir, manifest)
        return manifest

    # -- rollback ----------------------------------------------------------------------
    def rollback(self, *, snapshot: InstallSnapshot, registration: Registration | None = None,
                 change: SkillChange | None = None, runtime_dir: Path | None = None):
        if registration is not None and registration.created:
            try:
                unregister(self.args, registration.command)
                self.add("mcp_rollback", "ok",
                         f"removed the registration created in {host_config_path(self.args)}")
            except (RegistrationError, OSError, ValueError, subprocess.SubprocessError) as error:
                self.add("mcp_rollback", "failed", str(error),
                         f"Inspect the new '{SERVER_NAME}' entry in {host_config_path(self.args)} before retrying.")
        if change is not None:
            restored, error = restore_skill_change(change)
            if restored:
                self.add("skill_rollback", "ok", f"restored the previous Skill state at {change.target}")
            elif error:
                self.add("skill_rollback", "failed", error,
                         "Inspect the Skill target directory and restore it manually.")
        try:
            restore_install_state(snapshot)
        except OSError as error:
            self.add("runtime_rollback", "failed", str(error),
                     "Inspect the install directory and restore the launcher/pointer/manifest manually.")
        if runtime_dir is not None and os.path.lexists(runtime_dir):
            shutil.rmtree(runtime_dir, ignore_errors=True)

    # -- detect mode -------------------------------------------------------------------
    def detect_only(self, requested_version: str | None) -> int:
        args = self.args
        here = platform_key()
        if not is_supported(here):
            fix = ("Use a supported platform (Linux x86_64, including WSL 2 Ubuntu x86_64) "
                   "with a matching wheel.")
            payload = {
                "schema_version": 1, "command": "runtime-detect", "status": "failed",
                "runtime": "unsupported",
                "required_version": self.metadata["requires"],
                "requested_version": requested_version,
                "default_version": self.metadata["default_version"],
                "package": self.metadata["package"],
                "platform": here, "platform_supported": False, "selected": None,
                "registration": {"status": "skipped", "config_path": "", "command": "",
                                 "detail": "unsupported platform; host configuration was not inspected",
                                 "fix": fix},
                "runtime_diagnostics": [], "needs_registration": True,
                "reason": "unsupported_platform", "fix": fix,
                "error": f"unsupported platform: {platform_label(here)}", "candidates": [],
            }
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 1
        detection = detect_runtime(skill_dir=SKILL_DIR, install_dir=self.install_dir, host=args.host,
                                   scope=args.scope, project_dir=args.project_dir, config_dir=args.config_dir,
                                   explicit_cli=args.cli, requested_version=requested_version)
        print(json.dumps(detection, ensure_ascii=False, indent=2))
        return 0

    # -- top-level flow ----------------------------------------------------------------
    def run(self) -> int:
        args = self.args
        requested_version = args.version
        effective_version = requested_version or self.metadata["default_version"]
        if args.detect:
            return self.detect_only(requested_version)
        here = platform_key()
        if not is_supported(here):
            fix = ("Use a supported platform (Linux x86_64, including WSL 2 Ubuntu x86_64) "
                   "with a matching wheel.")
            self.add("platform", "failed", f"unsupported platform: {platform_label(here)}", fix)
            return self.finish("failed")
        self.add("platform", "ok", platform_label(here))
        if args.uninstall:
            return self.uninstall()
        if args.prune_runtimes:
            try:
                pruned = prune_runtimes(self.install_dir, dry_run=args.dry_run)
            except OSError as error:
                self.add("prune_runtimes", "failed", str(error),
                         "Check permissions on the install directory and retry.")
                return self.finish("failed")
            if args.dry_run:
                self.add("prune_runtimes", "dry_run",
                         f"would keep {pruned['kept']}; would remove {pruned['removed']}")
                return self.finish("dry_run", None, {"pruned": pruned})
            self.add("prune_runtimes", "ok", f"kept {pruned['kept']}; removed {pruned['removed']}")
            return self.finish("ok", None, {"pruned": pruned})

        wheel = None
        wheel_sha = ""
        if args.wheel:
            wheel = Path(args.wheel).expanduser().resolve()
            if not wheel.is_file():
                self.add("wheel_checksum", "failed", f"wheel not found: {wheel}", "Check the --wheel path.")
                return self.finish("failed")
            report = preflight_wheel(wheel, expected_sha256=args.wheel_sha256)
            wheel_sha = report["sha256"]
            if not report["ok"]:
                step = "wheel_checksum" if report["reasons"] == ["checksum_mismatch"] else "wheel_preflight"
                self.add(step, "failed", report["detail"], report["fix"])
                return self.finish("failed")
            if args.wheel_sha256:
                self.add("wheel_checksum", "ok", f"sha256 {wheel_sha}")
            self.add("wheel_preflight", "ok", report["detail"])
            if not requested_version and report.get("version"):
                requested_version = report["version"]
                effective_version = requested_version
        elif args.wheel_sha256:
            self.add("wheel_checksum", "failed", "--wheel-sha256 requires --wheel")
            return self.finish("failed")

        try:
            validate_skill_dir(SKILL_DIR)
        except SetupError as error:
            self.add("skill_validation", "failed", error.reason, error.fix)
            return self.finish("failed")
        self.add("skill_validation", "ok", f"{SKILL_DIR} passes frontmatter and relative-link checks")
        try:
            plan = plan_skill_copy(args, self.install_dir)
        except SetupError as error:
            self.add("skill_files", "failed", error.reason, error.fix)
            return self.finish("failed")

        detection = detect_runtime(skill_dir=SKILL_DIR, install_dir=self.install_dir, host=args.host,
                                   scope=args.scope, project_dir=args.project_dir, config_dir=args.config_dir,
                                   explicit_cli=args.cli, requested_version=requested_version)
        runtime = detection["runtime"]
        if runtime == "compatible" and detection.get("selected"):
            selected = detection["selected"]
            self.add("runtime_detection", "ok",
                     f"{selected['version']} at {selected['cli_path']} ({selected['source']})")
        else:
            reasons = "; ".join(f"{item['source']}: {', '.join(item['reasons'])}"
                                for item in detection.get("candidates", []) if item.get("reasons")) or detection.get("reason", "")
            self.add("runtime_detection", "info", f"{runtime} ({reasons})")

        registration = detection.get("registration") or {}
        registration_status = registration.get("status", "missing")
        if registration_status in ("disabled", "conflict"):
            self.add("mcp_registration", registration_status,
                     registration.get("detail") or f"existing '{SERVER_NAME}' registration is {registration_status}",
                     registration.get("fix") or "Fix the host configuration and rerun detection.")
            return self.finish("incomplete", detection, {
                "version": (detection.get("selected") or {}).get("version") or effective_version,
                "cli_path": (detection.get("selected") or {}).get("cli_path", ""),
                "launcher": "", "mcp_registered": False, "requires_new_session": False})

        if runtime == "compatible" and detection.get("selected"):
            return self.reuse_runtime(detection, plan, requested_version, effective_version, wheel, wheel_sha)
        return self.install_runtime(detection, plan, requested_version, effective_version, wheel, wheel_sha)

    # -- compatible runtime: reuse/repair registration only ----------------------------
    def reuse_runtime(self, detection: dict, plan: SkillPlan, requested_version, effective_version,
                      wheel, wheel_sha) -> int:
        args = self.args
        selected = detection["selected"]
        cli_path = Path(selected["cli_path"])
        launcher = Path(selected["launcher"]) if selected.get("launcher") else None
        registration_state = detection.get("registration") or {}
        registration_status = registration_state.get("status", "missing")
        manifest_now = read_manifest(self.install_dir)
        managed = current_runtime(self.install_dir)
        managed_launcher = self.install_dir / LAUNCHER_NAME
        legacy = legacy_managed_launcher(self.install_dir, manifest_now)
        already_healthy = bool(selected.get("mcp_registered") and selected.get("mcp_healthy")
                               and registration_status == "enabled")
        if (managed and not managed.get("legacy") and managed.get("cli_path") == str(cli_path)
                and launcher in (None, managed_launcher)):
            launcher = managed_launcher
            needs_launcher_update = (not launcher.is_file()
                                     or launcher.read_bytes() != LAUNCHER_TEXT.encode("utf-8"))
        else:
            needs_launcher_update = False

        if args.dry_run:
            self.add("runtime", "dry_run",
                     f"would reuse Lian {selected['version']} at {cli_path} ({selected['source']})")
            add_skill_dry_run_step(plan, self.add)
            if already_healthy:
                self.add("mcp_registration", "dry_run",
                         f"'{SERVER_NAME}' already registered and healthy -> {launcher or host_config_path(args)}")
            else:
                target = launcher or (self.install_dir / launcher_name())
                self.add("mcp_registration", "dry_run",
                         f"would register '{SERVER_NAME}' in {host_config_path(args)} -> {target} (reusing runtime)")
            skill_record = self.make_skill_record(plan, launcher=launcher or "", registered=already_healthy,
                                                  created=False, cli_path=cli_path, version=selected["version"])
            extra = {"version": selected["version"], "cli_path": str(cli_path),
                     "launcher": str(launcher) if launcher else "",
                     "mcp_registered": bool(selected.get("mcp_registered")),
                     "requires_new_session": False, "skill": skill_record}
            if managed and managed.get("runtime_dir"):
                extra["runtime_dir"] = managed["runtime_dir"]
            return self.finish("dry_run", detection, extra)

        if args.host == "claude-code":
            try:
                claude_executable()
            except RegistrationError as error:
                self.add("claude_cli", "failed", str(error),
                         "Install native Claude Code inside WSL and make it available on PATH.")
                return self.finish("failed", detection, {
                    "version": selected["version"], "cli_path": str(cli_path),
                    "launcher": str(launcher) if launcher else "", "mcp_registered": False})

        self.add("runtime", "ok", f"reusing Lian {selected['version']} at {cli_path} ({selected['source']})")
        snapshot = capture_install_state(self.install_dir)
        change: SkillChange | None = None
        registration: Registration | None = None
        created = False
        registered = False
        launcher_managed = False
        launcher_sha = ""
        try:
            try:
                change = apply_skill_change(plan, self.add)
            except SetupError as error:
                raise FlowError("skill_files", error.reason, error.fix) from error
            if needs_launcher_update:
                with install_lock(self.install_dir):
                    launcher = ensure_stable_launcher(self.install_dir)
                already_healthy = False
                launcher_managed = True
                launcher_sha = hashlib.sha256(LAUNCHER_TEXT.encode("utf-8")).hexdigest()
            if already_healthy and launcher is not None:
                self.add("mcp_probe", "ok", f"MCP tools answer through {launcher}")
                self.add("mcp_registration", "ok",
                         f"'{SERVER_NAME}' already registered and healthy in {host_config_path(args)} -> {launcher}")
                registered = True
            else:
                if launcher is None or not launcher.is_file():
                    if selected.get("source") == "managed-install" and current_runtime(self.install_dir):
                        with install_lock(self.install_dir):
                            launcher = ensure_stable_launcher(self.install_dir)
                        launcher_managed = True
                        launcher_sha = hashlib.sha256(LAUNCHER_TEXT.encode("utf-8")).hexdigest()
                    else:
                        launcher = write_launcher(self.install_dir, cli_path)
                        launcher_managed = True
                        launcher_sha = file_sha256(launcher)
                if not launcher.is_file():
                    raise FlowError("launcher", f"launcher missing: {launcher}", "Check the install directory.")
                python = python_for_cli(cli_path)
                ok, detail = run_mcp_probe(python, launcher)
                if not ok:
                    raise FlowError("mcp_probe", detail,
                                    "Inspect the existing runtime/MCP launcher and rerun after fixing it.")
                legacy_alt = legacy if (legacy is not None and legacy.is_file() and legacy != launcher) else None
                try:
                    registration = register(args, launcher, legacy_alt)
                except RegistrationError as error:
                    raise FlowError("mcp_registration", str(error),
                                    "Check the host configuration or PATH, then rerun the same command.") from error
                launcher = registration.command
                created = registration.created
                registered = True
                action = "registered" if created else "already registered"
                self.add("mcp_probe", "ok", f"MCP tools answer through {launcher}")
                self.add("mcp_registration", "ok",
                         f"'{SERVER_NAME}' {action} in {host_config_path(args)} -> {launcher}")
            if (not launcher_managed and launcher == managed_launcher and launcher.is_file()
                    and launcher.read_bytes() == LAUNCHER_TEXT.encode("utf-8")):
                launcher_managed = True
                launcher_sha = hashlib.sha256(LAUNCHER_TEXT.encode("utf-8")).hexdigest()
            manifest = read_manifest(self.install_dir)
            python_value = python_for_cli(cli_path)
            legacy_mcp = self.legacy_bootstrap_mcp_managed(manifest_now, launcher)
            runtime_to_write = None
            if managed and not managed.get("legacy"):
                updated = dict(managed)
                changed = False
                if not updated.get("tree_hash"):
                    managed_path = safe_managed_path(self.install_dir, updated.get("runtime_dir"))
                    if managed_path is not None and managed_path.is_dir() and not managed_path.is_symlink():
                        updated["tree_hash"] = runtime_tree_hash(managed_path)
                        changed = True
                if launcher_managed:
                    if not updated.get("launcher_managed"):
                        updated["launcher_managed"] = True
                        changed = True
                    if launcher_sha and not updated.get("launcher_sha256"):
                        updated["launcher_sha256"] = launcher_sha
                        changed = True
                if changed:
                    # Backfill fingerprints for a runtime recorded by an older setup.py.
                    runtime_to_write = updated
            bootstrap_record = self.make_bootstrap_record(
                launcher=launcher, cli_path=cli_path, version=selected["version"],
                source=selected["source"], spec=f"reused {selected['source']} runtime",
                mcp_registered=registered, python_path=python_value,
                runtime_dir=(managed or {}).get("runtime_dir", ""),
                launcher_managed=launcher_managed, launcher_sha256=launcher_sha)
            skill_record = self.make_skill_record(
                plan, launcher=launcher, registered=registered, created=created,
                managed=(change.managed if change else plan.managed),
                cli_path=cli_path, version=selected["version"],
                legacy_mcp_managed=legacy_mcp)
            self.persist_manifest(manifest, bootstrap_record=bootstrap_record,
                                  skill_record=skill_record, runtime_record_value=runtime_to_write)
            self.add("manifest", "ok", f"recorded installation in {self.install_dir / 'manifest.json'}")
            commit_skill_change(change)
            requires_new_session = bool(created or needs_launcher_update)
            result = {"version": selected["version"], "cli_path": str(cli_path), "launcher": str(launcher),
                      "host": args.host, "scope": args.scope, "mcp_registered": registered,
                      "requires_new_session": requires_new_session, "skill": skill_record}
            if managed and managed.get("runtime_dir"):
                result["runtime_dir"] = managed["runtime_dir"]
            if not args.json:
                print("\nRuntime ready." + (
                    " Open a new host session to pick up the registered MCP server."
                    if requires_new_session else ""))
            return self.finish("ok", detection, result)
        except Exception as error:  # noqa: BLE001 - every failure must roll back this run
            self.rollback(snapshot=snapshot, registration=registration, change=change, runtime_dir=None)
            if isinstance(error, FlowError):
                self.add(error.step, "failed", error.reason, error.fix)
            elif isinstance(error, SetupError):
                self.add("skill_files", "failed", error.reason, error.fix)
            elif isinstance(error, (RegistrationError, OSError, ValueError, subprocess.SubprocessError)):
                self.add("mcp_registration", "failed", str(error),
                         "Check the host configuration or PATH, then rerun the same command.")
            else:
                self.add("bootstrap", "failed", str(error),
                         "Check the rollback steps and the target host configuration, then retry.")
            return self.finish("failed", detection, {
                "version": selected["version"], "cli_path": str(cli_path),
                "launcher": str(launcher) if launcher else "", "mcp_registered": False})

    # -- missing/incompatible runtime: install into runtimes/<version>-<ts>-<pid>/venv ---
    def install_runtime(self, detection: dict, plan: SkillPlan, requested_version, effective_version,
                        wheel, wheel_sha) -> int:
        args = self.args
        label = f"wheel {wheel.name}" if wheel else f"PyPI package {args.package}[mcp]=={effective_version}"
        if args.dry_run:
            self.add("runtime", "dry_run", f"would install {label} into {self.install_dir}")
            add_skill_dry_run_step(plan, self.add)
            self.add("mcp_registration", "dry_run",
                     f"would register '{SERVER_NAME}' in {host_config_path(args)} -> "
                     f"{self.install_dir / launcher_name()}")
            skill_record = self.make_skill_record(plan, launcher="", registered=False, created=False,
                                                  cli_path="", version=effective_version)
            return self.finish("dry_run", detection, {
                "version": effective_version, "cli_path": "", "launcher": "",
                "mcp_registered": False, "requires_new_session": False, "skill": skill_record})

        if args.host == "claude-code":
            try:
                claude_executable()
            except RegistrationError as error:
                self.add("claude_cli", "failed", str(error),
                         "Install native Claude Code inside WSL and make it available on PATH.")
                return self.finish("failed", detection)

        spec = [str(wheel), "mcp>=2"] if wheel else [f"{args.package}[mcp]=={effective_version}"]
        stream = sys.stderr if args.json else sys.stdout
        snapshot = capture_install_state(self.install_dir)
        checked = {"version": effective_version}
        registration: Registration | None = None
        change: SkillChange | None = None
        runtime_dir: Path | None = None
        try:
            with install_lock(self.install_dir):
                if self.install_dir.is_symlink():
                    raise RegistrationError(f"install directory is a symbolic link: {self.install_dir}")
                old_manifest_data = read_manifest(self.install_dir)
                old_record = old_manifest_data.get("runtime") if isinstance(old_manifest_data.get("runtime"), dict) else {}
                previous = {key: old_record.get(key) for key in (
                    "version", "runtime_dir", "venv_dir", "cli_path", "launcher") if old_record.get(key)}
                if not previous:
                    legacy = current_runtime(self.install_dir)
                    if legacy and legacy.get("legacy"):
                        previous = {key: legacy.get(key) for key in (
                            "version", "runtime_dir", "cli_path", "launcher") if legacy.get(key)}
                runtime_dir = allocate_runtime_dir(self.install_dir, effective_version)
                venv = runtime_dir / "venv"
                created = subprocess.run([sys.executable, "-m", "venv", str(venv)],
                                         stdout=stream, stderr=stream, timeout=120)
                if created.returncode:
                    self.add("venv", "failed", "could not create the virtual environment",
                             "Install python3-venv support and make sure the install directory is writable.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return self.finish("failed", detection)
                self.add("venv", "ok", f"created {runtime_dir}")
                python = venv_python(venv)
                install = subprocess.run(
                    [str(python), "-m", "pip", "install", "--disable-pip-version-check", *spec],
                    stdout=stream, stderr=stream, timeout=1800)
                if install.returncode:
                    self.add("dependencies", "failed", f"pip could not install {label}",
                             "Check the package source, network access or wheel compatibility, then rerun; "
                             "the previous installation was left unchanged.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return self.finish("failed", detection)
                self.add("dependencies", "ok", f"installed {label}")
                candidate_cli = venv_cli(venv)
                if not candidate_cli.is_file():
                    self.add("engine", "failed", f"installed package did not provide {candidate_cli}",
                             "Check that the wheel matches this Python and platform.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return self.finish("failed", detection)
                checked = probe_candidate({"source": "installed", "cli_path": str(candidate_cli)},
                                          requires=self.metadata["requires"],
                                          requested_version=effective_version)
                if not checked["compatible"]:
                    self.add("engine", "failed",
                             f"installed Lian {checked.get('version')} failed verification: "
                             f"{', '.join(checked['reasons'])}",
                             checked.get("fix") or "Use a compatible wheel and retry.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return self.finish("failed", detection)
                self.add("engine", "ok", f"Lian {checked['version']} verified ({candidate_cli})")
                runtime_launcher = runtime_dir / "launch-mcp.sh"
                write_text_atomic(
                    runtime_launcher,
                    f'#!/usr/bin/env bash\nset -euo pipefail\nexec "{candidate_cli}" mcp serve "$@"\n')
                runtime_launcher.chmod(0o755)
                ok, detail = run_mcp_probe(python, runtime_launcher)
                if not ok:
                    self.add("mcp_probe", "failed", detail,
                             "Inspect the new runtime/MCP error and retry; the previous installation is unchanged.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return self.finish("failed", detection)
                self.add("mcp_probe", "ok", f"new runtime answers through {runtime_launcher}")
                try:
                    cli_check = subprocess.run([str(candidate_cli), "--version"],
                                               text=True, capture_output=True, timeout=60)
                except (OSError, subprocess.SubprocessError) as error:
                    cli_check = SimpleNamespace(returncode=1, stdout="", stderr=str(error))
                if cli_check.returncode or checked["version"] not in (cli_check.stdout or ""):
                    self.add("engine", "failed",
                             f"installed CLI did not answer --version from {candidate_cli}",
                             "Check the runtime directory and retry; the previous installation is unchanged.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return self.finish("failed", detection)

                # Copy the Skill before switching/registering so a later failure restores the old copy.
                try:
                    change = apply_skill_change(plan, self.add)
                except SetupError as error:
                    self.add("skill_files", "failed", error.reason, error.fix)
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return self.finish("failed", detection)

                record = runtime_record(self.install_dir, runtime_dir, checked["version"],
                                        spec=label, wheel_sha256=wheel_sha if wheel else "",
                                        previous=previous)
                launcher_hash = hashlib.sha256(LAUNCHER_TEXT.encode("utf-8")).hexdigest()
                record["tree_hash"] = runtime_tree_hash(runtime_dir)
                record["launcher_managed"] = True
                record["launcher_sha256"] = launcher_hash
                launcher = ensure_stable_launcher(self.install_dir)
                write_pointer(self.install_dir, runtime_rel_dir(self.install_dir, runtime_dir))
                manifest = read_manifest(self.install_dir)
                manifest["runtime"] = record
                bootstrap_record = self.make_bootstrap_record(
                    launcher=launcher, cli_path=candidate_cli, version=checked["version"],
                    source="installed", spec=label, mcp_registered=False, python_path=python,
                    runtime_dir=record["runtime_dir"], wheel_sha256=wheel_sha if wheel else "",
                    launcher_managed=True, launcher_sha256=launcher_hash)
                manifest["bootstrap"] = bootstrap_record
                write_manifest(self.install_dir, manifest)
                stable_python = venv_python(venv)
                ok, detail = run_mcp_probe(stable_python, launcher)
                if not ok:
                    raise FlowError("mcp_probe", detail,
                                    "Inspect the new runtime/MCP error and retry; the previous installation is unchanged.")
                try:
                    registration = register(args, launcher, None)
                except RegistrationError as error:
                    raise FlowError("mcp_registration", str(error),
                                    "Check the host configuration or PATH, then rerun the same command.") from error
                launcher = registration.command
                self.add("mcp_probe", "ok", f"MCP tools answer through {launcher}")
                self.add("mcp_registration", "ok",
                         f"'{SERVER_NAME}' {'registered' if registration.created else 'already registered'} "
                         f"in {host_config_path(args)} -> {launcher}")
                manifest = read_manifest(self.install_dir)
                manifest["bootstrap"]["mcp_registered"] = True
                manifest["bootstrap"]["launcher"] = str(launcher)
                previous_skill = plan.previous if isinstance(plan.previous, dict) else {}
                legacy_mcp = bool(not previous_skill and self.legacy_bootstrap_mcp_managed(old_manifest_data, launcher))
                skill_record = self.make_skill_record(
                    plan, launcher=launcher, registered=True, created=registration.created,
                    managed=(change.managed if change else plan.managed),
                    cli_path=candidate_cli, version=checked["version"],
                    legacy_mcp_managed=legacy_mcp)
                self.persist_manifest(manifest, bootstrap_record=manifest["bootstrap"],
                                      skill_record=skill_record, runtime_record_value=record)
                ok, detail = run_mcp_probe(stable_python, launcher)
                if not ok:
                    raise FlowError("mcp_probe", detail,
                                    "Inspect the new runtime/MCP error and retry; the previous installation is unchanged.")
                record_now = read_manifest(self.install_dir).get("runtime") or {}
                if record_now.get("cli_path") != str(candidate_cli) or not Path(record_now["cli_path"]).is_file():
                    raise FlowError("bootstrap", "post-switch manifest/CLI recheck failed",
                                    "Check the rollback steps and the target host configuration, then retry.")
                self.add("manifest", "ok", f"recorded installation in {self.install_dir / 'manifest.json'}")
                cli_path = candidate_cli
        except FlowError as error:
            self.rollback(snapshot=snapshot, registration=registration, change=change, runtime_dir=runtime_dir)
            self.add(error.step, "failed", error.reason, error.fix)
            return self.finish("failed", detection)
        except SetupError as error:
            self.rollback(snapshot=snapshot, registration=registration, change=change, runtime_dir=runtime_dir)
            self.add("skill_files", "failed", error.reason, error.fix)
            return self.finish("failed", detection)
        except Exception as error:  # noqa: BLE001 - roll back runtime, launcher, pointer, manifest and Skill
            self.rollback(snapshot=snapshot, registration=registration, change=change, runtime_dir=runtime_dir)
            if isinstance(error, (RegistrationError, OSError, ValueError, subprocess.SubprocessError)):
                self.add("bootstrap", "failed", str(error),
                         "Check the rollback steps and the target host configuration, then retry.")
            else:
                self.add("bootstrap", "failed", str(error),
                         "Check the rollback steps and the target host configuration, then retry.")
            return self.finish("failed", detection)

        commit_skill_change(change)
        result = {
            "version": checked["version"], "cli_path": str(cli_path), "launcher": str(launcher),
            "host": args.host, "scope": args.scope, "mcp_registered": True,
            "requires_new_session": True,
            "runtime_dir": record.get("runtime_dir", ""),
            "skill": skill_record,
        }
        if not args.json:
            print("\nOpen a new host session to pick up the registered MCP server.")
        return self.finish("ok", detection, result)

    # -- uninstall: only managed, fingerprint-unchanged content ------------------------
    def uninstall(self) -> int:
        args = self.args
        install_dir = self.install_dir
        manifest = read_manifest(install_dir)
        if not manifest:
            self.add("uninstall", "failed", f"no installer-managed installation found in {install_dir}",
                     "Nothing was removed. Only installations recorded in manifest.json can be uninstalled.")
            return self.finish("failed")
        records = skill_installations(manifest)
        selection = {"host": args.host, "scope": args.scope,
                     "target": str(skill_target(args)), "config_path": str(host_config_path(args))}
        selected = next((item for item in records if skill_key(item) == skill_key(selection)), None)
        if selected is None and len(records) == 1:
            selected = records[0]
        if selected is None and records:
            self.add("uninstall", "failed", "no matching Skill installation record",
                     "Pass the original --host, --scope and --project-dir/--config-dir.")
            return self.finish("failed")
        bootstrap = manifest.get("bootstrap") if isinstance(manifest.get("bootstrap"), dict) else {}
        runtime = manifest.get("runtime") if isinstance(manifest.get("runtime"), dict) else {}
        engine = manifest.get("engine") if isinstance(manifest.get("engine"), dict) else {}
        if selected is None and not bootstrap and not runtime and not engine:
            self.add("uninstall", "failed", "no matching Skill installation record",
                     "Pass the original --host, --scope and --project-dir/--config-dir.")
            return self.finish("failed")

        # 1. Validate the managed Skill copy before mutating anything.
        skill_action = "none"  # remove | absent | preserve_unmanaged | none
        skill_target_path: Path | None = None
        if selected is not None:
            raw_target = selected.get("target")
            if not isinstance(raw_target, str) or not raw_target:
                self.add("uninstall", "failed", "manifest Skill record has no target",
                         "Inspect manifest.json before uninstalling.")
                return self.finish("failed")
            skill_target_path = Path(raw_target)
            if not skill_target_path.is_absolute():
                self.add("uninstall", "failed", "manifest Skill target is not an absolute path; refusing to delete it",
                         "Inspect manifest.json before uninstalling.")
                return self.finish("failed")
            if selected.get("managed"):
                problem = ""
                if os.path.lexists(skill_target_path):
                    if skill_target_path.is_symlink() or not skill_target_path.is_dir():
                        problem = f"Skill target {skill_target_path} is not a regular directory; refusing to delete it"
                    elif tree_hash(skill_target_path) != selected.get("tree_hash"):
                        problem = f"{skill_target_path} was changed after installation; refusing to delete it"
                if problem:
                    self.add("uninstall", "failed", problem, "Inspect that copy before uninstalling.")
                    return self.finish("failed")
                skill_action = "remove" if skill_target_path.exists() else "absent"
            else:
                skill_action = "preserve_unmanaged"

        remaining_records = [item for item in records
                             if selected is None or skill_key(item) != skill_key(selected)]

        # 2. Locate the recorded MCP registration (read-only).
        mcp_managed = False
        registered_args: SimpleNamespace | None = None
        launcher_path: Path | None = None
        config_path: Path | None = None
        if selected is not None:
            launcher_text = selected.get("launcher", "")
            if isinstance(launcher_text, str) and launcher_text:
                launcher_path = Path(launcher_text)
            config_text = selected.get("config_path", "")
            if isinstance(config_text, str) and config_text:
                config_path = Path(config_text)
            mcp_managed = bool(selected.get("mcp_managed", selected.get("registered", False)))
            if mcp_managed:
                host = selected.get("host", args.host)
                scope = selected.get("scope", args.scope)
                if not isinstance(config_text, str) or not config_text or config_path is None or launcher_path is None:
                    self.add("uninstall", "failed", "manifest Skill record has no MCP registration details",
                             "Inspect manifest.json and remove the recorded registration manually before retrying.")
                    return self.finish("failed")
                config_dir_value = selected.get("config_dir")
                if "config_dir" not in selected and scope == "user":
                    config_dir_value = str(config_path.parent)
                project_value = selected.get("project_dir")
                if not project_value and scope == "project":
                    project_value = str(config_path.parent.parent if host == "codex" else config_path.parent)
                registered_args = SimpleNamespace(
                    host=host, scope=scope, project_dir=project_value,
                    config_dir=str(config_path.parent) if host == "codex" else config_dir_value)
                try:
                    expected_config = host_config_path(registered_args)
                except Exception as error:  # noqa: BLE001 - malformed manifest details
                    self.add("uninstall", "failed",
                             f"could not resolve the recorded registration location: {error}",
                             "Inspect manifest.json before uninstalling.")
                    return self.finish("failed")
                if expected_config != config_path:
                    self.add("uninstall", "failed", f"registration location changed from {config_path}",
                             "Review the recorded configuration before retrying.")
                    return self.finish("failed")
        elif bootstrap:
            host = bootstrap.get("host")
            scope = bootstrap.get("scope")
            config_text = bootstrap.get("config_path")
            launcher_text = bootstrap.get("launcher")
            if isinstance(config_text, str) and config_text:
                config_path = Path(config_text)
            if isinstance(launcher_text, str) and launcher_text:
                launcher_path = Path(launcher_text)
            mcp_managed = bool(bootstrap.get("mcp_registered", False))
            if mcp_managed:
                if (not isinstance(host, str) or not isinstance(scope, str)
                        or config_path is None or launcher_path is None):
                    self.add("uninstall", "failed", "legacy manifest has no complete MCP registration record",
                             "Inspect manifest.json and remove the recorded registration manually before retrying.")
                    return self.finish("failed")
                if host == "codex":
                    project_value = str(config_path.parent.parent) if scope == "project" else None
                    config_dir_value = None if scope == "project" else str(config_path.parent)
                else:
                    project_value = str(config_path.parent) if scope == "project" else None
                    config_dir_value = None if scope == "project" else str(config_path.parent)
                registered_args = SimpleNamespace(host=host, scope=scope, project_dir=project_value,
                                                  config_dir=config_dir_value)
                if host_config_path(registered_args) != config_path:
                    self.add("uninstall", "failed", f"registration location changed from {config_path}",
                             "Review the recorded configuration before retrying.")
                    return self.finish("failed")

        # 3. Plan preservation and fingerprint checks before any deletion.
        preserve_reasons: list[str] = []
        if remaining_records:
            preserve_reasons.append(f"{len(remaining_records)} other recorded Skill installation(s) remain")
        if (selected is not None and not mcp_managed and selected.get("registered")
                and launcher_path is not None and config_path is not None
                and is_within(launcher_path, install_dir)):
            preserve_reasons.append("an MCP registration not managed by this installer still references the launcher")

        runtime_path: Path | None = None
        runtime_state = "none"
        if runtime:
            runtime_path = safe_managed_path(install_dir, runtime.get("runtime_dir"))
            if runtime_path is None:
                runtime_state = "unsafe"
            elif not os.path.lexists(runtime_path):
                runtime_state = "absent"
            elif runtime_path.is_symlink() or not runtime_path.is_dir():
                runtime_state = "unsafe"
            else:
                stored = runtime.get("tree_hash")
                if not stored:
                    runtime_state = "unverifiable"
                elif runtime_tree_hash(runtime_path) != stored:
                    runtime_state = "changed"
                else:
                    runtime_state = "remove"
            if preserve_reasons:
                runtime_state = "shared"
        runtime_preserved = runtime_state in ("shared", "changed", "unverifiable", "unsafe")
        legacy_unverified = bool(not runtime and not engine and (install_dir / "venv").exists())

        engine_remove_paths: list[Path] = []
        engine_skipped: list[str] = []
        if engine:
            managed_files = manifest.get("managed_files") if isinstance(manifest.get("managed_files"), dict) else {}
            managed_raw = managed_files.get("engine")
            managed_set = set(managed_raw) if isinstance(managed_raw, list) else set()
            owned = engine_ownership(install_dir, include_missing=False)
            engine_remove_paths = [install_dir / rel for rel in ENGINE_PATHS
                                   if rel in managed_set and rel in owned]
            for rel in sorted(managed_set - owned):
                path = install_dir / rel
                if rel not in ENGINE_PATHS or os.path.lexists(path):
                    engine_skipped.append(rel)
        engine_handles_launcher = bool(engine and not runtime
                                       and not bootstrap.get("launcher_managed")
                                       and not bootstrap.get("launcher_sha256"))

        launcher_candidate: Path | None = None
        launcher_owned = False
        launcher_sha = ""
        runtime_launcher_text = runtime.get("launcher") if isinstance(runtime.get("launcher"), str) else ""
        bootstrap_launcher_text = bootstrap.get("launcher") if isinstance(bootstrap.get("launcher"), str) else ""
        if runtime_launcher_text:
            candidate = Path(runtime_launcher_text)
            if (runtime.get("launcher_managed", True) and is_within(candidate, install_dir)
                    and candidate.name in (LAUNCHER_NAME, LEGACY_LAUNCHER_NAME)):
                launcher_candidate = candidate
                launcher_owned = True
                launcher_sha = str(runtime.get("launcher_sha256") or "")
        elif bootstrap_launcher_text:
            candidate = Path(bootstrap_launcher_text)
            launcher_candidate = candidate
            if bootstrap.get("launcher_managed"):
                if is_within(candidate, install_dir) and candidate.name in (LAUNCHER_NAME, LEGACY_LAUNCHER_NAME):
                    launcher_owned = True
                    launcher_sha = str(bootstrap.get("launcher_sha256") or "")
            elif candidate == install_dir / LAUNCHER_NAME and not engine_handles_launcher:
                launcher_owned = True
        if launcher_candidate is None:
            launcher_candidate = install_dir / LAUNCHER_NAME
        launcher_exists = os.path.lexists(launcher_candidate)
        if engine_handles_launcher:
            launcher_state = "engine"
        elif not launcher_owned:
            launcher_state = "not_managed"
        elif runtime_preserved:
            launcher_state = "preserved_runtime"
        elif not launcher_exists:
            launcher_state = "absent"
        elif launcher_candidate.is_symlink() or not launcher_candidate.is_file():
            launcher_state = "unsafe"
        else:
            content_ok = False
            try:
                if (launcher_candidate.name == LAUNCHER_NAME
                        and launcher_candidate.read_bytes() == LAUNCHER_TEXT.encode("utf-8")):
                    content_ok = True
                elif launcher_sha and file_sha256(launcher_candidate) == launcher_sha:
                    content_ok = True
            except OSError:
                content_ok = False
            launcher_state = "remove" if content_ok else "changed"

        pointer_file = pointer_path(install_dir)
        pointer_state = "none"
        if runtime:
            if runtime_preserved:
                pointer_state = "preserved_runtime" if os.path.lexists(pointer_file) else "absent"
            elif os.path.lexists(pointer_file):
                if pointer_file.is_symlink() or not pointer_file.is_file():
                    pointer_state = "unsafe"
                elif str(runtime.get("runtime_dir", "")) and read_pointer(install_dir) == str(runtime.get("runtime_dir", "")):
                    pointer_state = "remove"
                else:
                    pointer_state = "changed"
            else:
                pointer_state = "absent"

        manifest_after = json.loads(json.dumps(manifest))
        if selected is not None:
            remove_skill_record(manifest_after, selected)
        if not preserve_reasons:
            for key in ("runtime", "engine", "managed_files", "bootstrap", "managed_entries"):
                manifest_after.pop(key, None)
        manifest_will_remove = not manifest_has_records(manifest_after)

        # 4. Dry-run: report the exact plan without touching the host or disk.
        if args.dry_run:
            if mcp_managed and config_path is not None and not config_path.exists():
                self.add("mcp_remove", "skipped", f"configuration file is already absent: {config_path}")
            elif mcp_managed:
                self.add("mcp_remove", "dry_run", f"would remove '{SERVER_NAME}' from {config_path}")
            elif selected is not None and selected.get("registered") and config_path is not None:
                self.add("mcp_remove", "skipped",
                         f"the '{SERVER_NAME}' registration in {config_path} was not created by this installer; leaving it in place")
            else:
                self.add("mcp_remove", "skipped",
                         "no installer-managed MCP registration recorded; leaving any existing entry in place")
            if skill_action == "remove":
                self.add("skill_files", "dry_run", f"would remove Skill at {skill_target_path}")
            elif skill_action == "absent":
                self.add("skill_files", "skipped", f"Skill at {skill_target_path} is already absent")
            elif skill_action == "preserve_unmanaged":
                self.add("skill_files", "skipped",
                         f"Skill at {skill_target_path} is not marked as managed by this installer; leaving it in place")
            else:
                self.add("skill_files", "skipped",
                         "no managed Skill installation record; leaving any Skill copy in place")
            if runtime:
                if runtime_state == "shared":
                    self.add("runtime", "skipped", f"preserving managed runtime: {'; '.join(preserve_reasons)}")
                elif runtime_state == "remove":
                    self.add("runtime", "dry_run", f"would remove managed runtime {runtime_path}")
                elif runtime_state == "absent":
                    self.add("runtime", "skipped", f"managed runtime directory is already absent: {runtime_path}")
                elif runtime_state == "changed":
                    self.add("runtime", "skipped",
                             f"preserved {runtime_path}; it changed after installation (tree hash mismatch)")
                elif runtime_state == "unverifiable":
                    self.add("runtime", "skipped",
                             f"preserved {runtime_path}; manifest has no recorded runtime tree_hash")
                else:
                    self.add("runtime", "skipped",
                             f"preserved runtime path {runtime.get('runtime_dir')!r}; "
                             f"it is not a safe managed directory inside {install_dir}")
            elif engine and preserve_reasons:
                self.add("runtime", "skipped", f"preserving legacy runtime: {'; '.join(preserve_reasons)}")
            elif legacy_unverified:
                self.add("runtime", "skipped",
                         f"preserved legacy runtime at {install_dir / 'venv'}; ownership or integrity could not be verified")
            if launcher_state == "remove":
                self.add("launcher", "dry_run", f"would remove managed launcher {launcher_candidate}")
            elif launcher_state == "absent":
                self.add("launcher", "skipped", f"managed launcher is already absent: {launcher_candidate}")
            elif launcher_state == "changed":
                self.add("launcher", "skipped",
                         f"preserved {launcher_candidate}; content changed or has no recorded fingerprint")
            elif launcher_state == "unsafe":
                self.add("launcher", "skipped",
                         f"preserved launcher {launcher_candidate}; it is not a regular file")
            elif launcher_state == "preserved_runtime":
                self.add("launcher", "skipped",
                         f"preserved launcher {launcher_candidate} together with the managed runtime")
            elif launcher_state == "not_managed" and (launcher_candidate.exists() or launcher_candidate.is_symlink()):
                self.add("launcher", "skipped",
                         f"launcher {launcher_candidate} is not managed by this installer; leaving it in place")
            if pointer_state == "remove":
                self.add("pointer", "dry_run", f"would remove current-runtime pointer {pointer_file}")
            elif pointer_state == "absent" and runtime:
                self.add("pointer", "skipped", f"current-runtime pointer is already absent: {pointer_file}")
            elif pointer_state == "changed":
                self.add("pointer", "skipped",
                         f"preserved {pointer_file}; it does not match the recorded runtime_dir")
            elif pointer_state == "unsafe":
                self.add("pointer", "skipped", f"preserved pointer {pointer_file}; it is not a regular file")
            elif pointer_state == "preserved_runtime":
                self.add("pointer", "skipped",
                         f"preserved pointer {pointer_file} together with the managed runtime")
            if engine:
                if preserve_reasons:
                    self.add("uninstall", "skipped",
                             f"preserved legacy install files: {'; '.join(preserve_reasons)}")
                else:
                    for rel in engine_skipped:
                        self.add("uninstall", "skipped",
                                 f"preserved {rel}; ownership or integrity could not be verified")
                    for path in engine_remove_paths:
                        if (runtime_preserved and launcher_candidate is not None
                                and path == launcher_candidate):
                            self.add("uninstall", "skipped",
                                     f"preserved {path}; it belongs to the preserved managed runtime")
                        else:
                            self.add("uninstall", "dry_run", f"would remove {path}")
                    if not engine_remove_paths and not engine_skipped:
                        self.add("uninstall", "skipped",
                                 "preserved engine files; manifest has no managed file list")
            if manifest_will_remove:
                self.add("manifest", "dry_run", f"would remove {install_dir / 'manifest.json'}")
            else:
                self.add("manifest", "dry_run", f"would update {install_dir / 'manifest.json'}")
            self.add("uninstall", "dry_run",
                     f"would remove installer-managed entries for {args.host}/{args.scope} from {install_dir}")
            dry_extra = {
                "version": (selected or {}).get("version") or runtime.get("version", "") or bootstrap.get("version", ""),
                "cli_path": (selected or {}).get("cli_path") or runtime.get("cli_path", "") or bootstrap.get("cli_path", ""),
                "launcher": (selected or {}).get("launcher") or bootstrap.get("launcher", "") or runtime.get("launcher", ""),
                "mcp_registered": False,
                "requires_new_session": False,
                "uninstalled": {
                    "dry_run": True,
                    "skill_target": str(skill_target_path) if skill_target_path else "",
                    "skill_removed": False, "mcp_unregistered": False, "runtime_removed": False,
                    "runtime_dir": str(runtime.get("runtime_dir", "")) if runtime else "",
                    "launcher_removed": False, "pointer_removed": False, "manifest_removed": False,
                },
            }
            if selected is not None:
                dry_extra["skill"] = selected
            return self.finish("dry_run", None, dry_extra)

        # 5. Execute: unregister managed MCP first, then remove verified Skill/runtime files.
        mcp_unregistered = False
        if mcp_managed and registered_args is not None and launcher_path is not None and config_path is not None:
            if not config_path.exists():
                self.add("mcp_remove", "skipped", f"configuration file is already absent: {config_path}")
            else:
                try:
                    removed = unregister(registered_args, launcher_path)
                except (RegistrationError, OSError, ValueError, subprocess.SubprocessError) as error:
                    self.add("mcp_remove", "failed", str(error), "Review the recorded configuration before retrying.")
                    return self.finish("failed")
                if removed:
                    mcp_unregistered = True
                    self.add("mcp_remove", "ok", f"removed '{SERVER_NAME}' from {config_path}")
                else:
                    self.add("mcp_remove", "skipped", f"'{SERVER_NAME}' was not present in {config_path}")
        elif selected is not None and selected.get("registered") and config_path is not None:
            self.add("mcp_remove", "skipped",
                     f"the '{SERVER_NAME}' registration in {config_path} was not created by this installer; leaving it in place")
        else:
            self.add("mcp_remove", "skipped",
                     "no installer-managed MCP registration recorded; leaving any existing entry in place")

        skill_removed = False
        if skill_action == "remove" and skill_target_path is not None:
            try:
                shutil.rmtree(skill_target_path)
            except OSError as error:
                self.add("skill_files", "failed", f"could not remove Skill at {skill_target_path}: {error}",
                         "Check permissions on the Skill directory and retry.")
                return self.finish("failed", None, {"requires_new_session": mcp_unregistered})
            skill_removed = True
            self.add("skill_files", "ok", f"removed Skill at {skill_target_path}")
        elif skill_action == "absent":
            self.add("skill_files", "skipped", f"Skill at {skill_target_path} is already absent")
        elif skill_action == "preserve_unmanaged":
            self.add("skill_files", "skipped",
                     f"Skill at {skill_target_path} is not marked as managed by this installer; leaving it in place")
        else:
            self.add("skill_files", "skipped",
                     "no managed Skill installation record; leaving any Skill copy in place")

        runtime_removed = False
        if runtime:
            if runtime_state == "shared":
                self.add("runtime", "skipped", f"preserving managed runtime: {'; '.join(preserve_reasons)}")
            elif runtime_state == "remove" and runtime_path is not None:
                try:
                    shutil.rmtree(runtime_path)
                    if runtime_path.parent == install_dir / "runtimes":
                        try:
                            runtime_path.parent.rmdir()
                        except OSError:
                            pass
                except OSError as error:
                    self.add("runtime", "failed", f"could not remove managed runtime {runtime_path}: {error}",
                             "Check permissions on the install directory and retry.")
                    return self.finish("failed", None, {"requires_new_session": mcp_unregistered})
                runtime_removed = True
                self.add("runtime", "ok", f"removed managed runtime {runtime_path}")
            elif runtime_state == "absent":
                self.add("runtime", "skipped", f"managed runtime directory is already absent: {runtime_path}")
            elif runtime_state == "changed":
                self.add("runtime", "skipped",
                         f"preserved {runtime_path}; it changed after installation (tree hash mismatch)")
            elif runtime_state == "unverifiable":
                self.add("runtime", "skipped",
                         f"preserved {runtime_path}; manifest has no recorded runtime tree_hash")
            else:
                self.add("runtime", "skipped",
                         f"preserved runtime path {runtime.get('runtime_dir')!r}; "
                         f"it is not a safe managed directory inside {install_dir}")
        elif engine and preserve_reasons:
            self.add("runtime", "skipped", f"preserving legacy runtime: {'; '.join(preserve_reasons)}")
        elif legacy_unverified:
            self.add("runtime", "skipped",
                     f"preserved legacy runtime at {install_dir / 'venv'}; ownership or integrity could not be verified")

        launcher_removed = False
        if launcher_state == "remove":
            try:
                launcher_candidate.unlink()
            except OSError as error:
                self.add("launcher", "failed", f"could not remove managed launcher {launcher_candidate}: {error}",
                         "Check permissions on the install directory and retry.")
                return self.finish("failed", None, {"requires_new_session": mcp_unregistered})
            launcher_removed = True
            self.add("launcher", "ok", f"removed managed launcher {launcher_candidate}")
        elif launcher_state == "absent":
            self.add("launcher", "skipped", f"managed launcher is already absent: {launcher_candidate}")
        elif launcher_state == "changed":
            self.add("launcher", "skipped",
                     f"preserved {launcher_candidate}; content changed or has no recorded fingerprint")
        elif launcher_state == "unsafe":
            self.add("launcher", "skipped",
                     f"preserved launcher {launcher_candidate}; it is not a regular file")
        elif launcher_state == "preserved_runtime":
            self.add("launcher", "skipped",
                     f"preserved launcher {launcher_candidate} together with the managed runtime")
        elif launcher_state == "not_managed" and (launcher_candidate.exists() or launcher_candidate.is_symlink()):
            self.add("launcher", "skipped",
                     f"launcher {launcher_candidate} is not managed by this installer; leaving it in place")

        pointer_removed = False
        if pointer_state == "remove":
            try:
                pointer_file.unlink()
            except OSError as error:
                self.add("pointer", "failed", f"could not remove current-runtime pointer {pointer_file}: {error}",
                         "Check permissions on the install directory and retry.")
                return self.finish("failed", None, {"requires_new_session": mcp_unregistered})
            pointer_removed = True
            self.add("pointer", "ok", f"removed current-runtime pointer {pointer_file}")
        elif pointer_state == "absent" and runtime:
            self.add("pointer", "skipped", f"current-runtime pointer is already absent: {pointer_file}")
        elif pointer_state == "changed":
            self.add("pointer", "skipped",
                     f"preserved {pointer_file}; it does not match the recorded runtime_dir")
        elif pointer_state == "unsafe":
            self.add("pointer", "skipped", f"preserved pointer {pointer_file}; it is not a regular file")
        elif pointer_state == "preserved_runtime":
            self.add("pointer", "skipped",
                     f"preserved pointer {pointer_file} together with the managed runtime")

        if engine:
            if preserve_reasons:
                self.add("uninstall", "skipped", f"preserved legacy install files: {'; '.join(preserve_reasons)}")
            else:
                for rel in engine_skipped:
                    self.add("uninstall", "skipped",
                             f"preserved {rel}; ownership or integrity could not be verified")
                if not engine_remove_paths and not engine_skipped:
                    self.add("uninstall", "skipped", "preserved engine files; manifest has no managed file list")
                removed_engine_path = False
                for path in engine_remove_paths:
                    if (runtime_preserved and launcher_candidate is not None
                            and path == launcher_candidate):
                        self.add("uninstall", "skipped",
                                 f"preserved {path}; it belongs to the preserved managed runtime")
                        continue
                    if not os.path.lexists(path):
                        continue
                    try:
                        if path.is_dir() and not path.is_symlink():
                            shutil.rmtree(path)
                        else:
                            path.unlink()
                        removed_engine_path = True
                    except OSError as error:
                        self.add("uninstall", "failed", f"could not remove {path}: {error}",
                                 "Check permissions on the install directory and retry.")
                        return self.finish("failed", None, {"requires_new_session": mcp_unregistered})
                if removed_engine_path:
                    self.add("uninstall", "ok", f"removed engine files from {install_dir}")

        manifest_file = install_dir / "manifest.json"
        manifest_removed = False
        try:
            if selected is not None:
                remove_skill_record(manifest, selected)
            if preserve_reasons:
                write_manifest(install_dir, manifest)
                self.add("manifest", "ok", f"updated {manifest_file}")
            else:
                for key in ("runtime", "engine", "managed_files", "bootstrap", "managed_entries"):
                    manifest.pop(key, None)
                if manifest_has_records(manifest):
                    write_manifest(install_dir, manifest)
                    self.add("manifest", "ok", f"updated {manifest_file}")
                else:
                    if manifest_file.exists():
                        manifest_file.unlink()
                        manifest_removed = True
                    self.add("manifest", "ok", f"removed {manifest_file}")
        except OSError as error:
            self.add("manifest", "failed", str(error), f"Inspect {manifest_file} before retrying.")
            return self.finish("failed", None, {"requires_new_session": mcp_unregistered})

        self.add("uninstall", "ok",
                 f"removed installer-managed entries for {args.host}/{args.scope} from {install_dir}")
        if not args.json and mcp_unregistered:
            print("\nOpen a new host session so it forgets the removed MCP server.")
        extra = {
            "version": (selected or {}).get("version") or runtime.get("version", "") or bootstrap.get("version", ""),
            "cli_path": (selected or {}).get("cli_path") or runtime.get("cli_path", "") or bootstrap.get("cli_path", ""),
            "launcher": (selected or {}).get("launcher") or bootstrap.get("launcher", "") or runtime.get("launcher", ""),
            "mcp_registered": False,
            "requires_new_session": bool(mcp_unregistered),
            "uninstalled": {
                "dry_run": False,
                "skill_target": str(skill_target_path) if skill_target_path else "",
                "skill_removed": skill_removed, "mcp_unregistered": mcp_unregistered,
                "runtime_removed": runtime_removed,
                "runtime_dir": str(runtime.get("runtime_dir", "")) if runtime else "",
                "launcher_removed": launcher_removed, "pointer_removed": pointer_removed,
                "manifest_removed": manifest_removed,
            },
        }
        if selected is not None:
            extra["skill"] = selected
        return self.finish("ok", None, extra)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def safe_managed_path(install_dir: Path, relative) -> Path | None:
    """Return ``install_dir/relative`` only if it resolves strictly inside install_dir."""
    if not isinstance(relative, str) or not relative.strip():
        return None
    rel = Path(relative)
    if rel.is_absolute():
        return None
    candidate = Path(install_dir) / rel
    try:
        resolved = candidate.resolve()
        root = Path(install_dir).resolve()
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    if resolved == Path(install_dir).resolve():
        return None
    return candidate


def build_parser(metadata: dict | None = None) -> argparse.ArgumentParser:
    metadata = metadata or {}
    default_version = metadata.get("default_version") or DEFAULT_VERSION
    default_package = metadata.get("package") or DEFAULT_PACKAGE
    parser = argparse.ArgumentParser(
        prog="setup.py",
        description=("Install the Lian runtime, copy the Lian Skill and register the lian-skill MCP "
                     "server. Supports Linux x86_64 only, including WSL 2 Ubuntu x86_64."),
    )
    parser.add_argument("--wheel", help="install from this local lian-analyzer Linux wheel instead of PyPI")
    parser.add_argument("--wheel-sha256", help="expected SHA-256 of --wheel; refuse to install on mismatch")
    parser.add_argument("--version", default=None,
                        help=f"install this exact package version (default from release.json: {default_version})")
    parser.add_argument("--package", default=default_package, help=f"PyPI package name (default: {default_package})")
    parser.add_argument("--install-dir", help="default: $LIAN_INSTALL_DIR or ~/.local/share/lian-to-skill")
    parser.add_argument("--host", default="claude-code", choices=list(SUPPORTED_HOSTS))
    parser.add_argument("--scope", choices=["user", "project"], default="user")
    parser.add_argument("--project-dir", help="project root for --scope project (default: current directory)")
    parser.add_argument("--config-dir",
                        help="Claude config dir (default: $CLAUDE_CONFIG_DIR or ~/.claude); "
                             "for Codex: config home (default: $CODEX_HOME or ~/.codex)")
    parser.add_argument("--cli", help="explicit path to an existing lian CLI to prefer during detection")
    parser.add_argument("--detect", action="store_true",
                        help="only report detected runtimes as JSON (read-only; takes precedence over --uninstall)")
    parser.add_argument("--uninstall", action="store_true",
                        help="remove the managed MCP registration, unchanged Skill copy and managed runtime for --host/--scope")
    parser.add_argument("--prune-runtimes", action="store_true",
                        help="remove old managed runtimes except current/previous (never touches host config or venvs)")
    parser.add_argument("--dry-run", action="store_true", help="report planned actions without writing anything")
    parser.add_argument("--json", action="store_true", help="print one machine-readable JSON object on stdout")
    parser.add_argument("--probe-launcher", metavar="PATH", default=None, help=argparse.SUPPRESS)
    return parser


def main(argv=None) -> int:
    metadata = read_skill_metadata(SKILL_DIR)
    args = build_parser(metadata).parse_args(argv)
    if args.probe_launcher:
        return run_probe_mode(args.probe_launcher)
    base = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")).expanduser()
    install_dir = Path(args.install_dir or os.environ.get("LIAN_INSTALL_DIR")
                       or base / "lian-to-skill").expanduser().resolve()
    steps: list[dict] = []
    return Bootstrap(args, metadata, install_dir, steps).run()


if __name__ == "__main__":
    sys.exit(main())
