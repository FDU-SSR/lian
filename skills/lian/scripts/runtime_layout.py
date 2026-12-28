"""Managed runtime layout, stable launcher pointer and install-directory lock.

New runtimes are created directly in their final location
``<install_dir>/runtimes/<version>-<unique>/venv`` so console scripts always point at a
valid interpreter. The legacy ``<install_dir>/venv`` layout remains readable. The stable
launcher (``start-mcp.sh`` / ``start-mcp.cmd``) reads ``current-runtime`` and never moves.
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

from host_registration import LAUNCHER_TEXT, launcher_name
from platform_rules import platform_key, venv_cli, venv_python

if os.name == "nt":
    import msvcrt
else:
    import fcntl


@contextlib.contextmanager
def install_lock(install_dir: Path):
    install_dir = Path(install_dir)
    install_dir.mkdir(parents=True, exist_ok=True)
    with open(install_dir / ".install.lock", "a+b") as handle:
        if os.name == "nt":
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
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
    write_text_atomic(Path(install_dir) / "manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")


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

    Prefers the manifest runtime record tied to the current-runtime pointer; falls back
    to the legacy ``<install_dir>/venv`` layout when no pointer exists.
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
        if platform_key() != "windows_x86_64":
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


def prune_runtimes(install_dir: Path, keep_previous: bool = True) -> dict:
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
            if not child.is_dir():
                continue
            rel = runtime_rel_dir(install_dir, child)
            if rel in keep:
                continue
            shutil.rmtree(child, ignore_errors=True)
            removed.append(rel)
    return {"install_dir": str(install_dir), "kept": sorted(k for k in keep if k), "removed": removed}
