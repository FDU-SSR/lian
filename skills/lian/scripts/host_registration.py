"""Register the same stdio launcher from the repository or the standalone Skill."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import platform_rules
from platform_rules import (
    is_supported,
    launcher_name,
    legacy_launcher_name,
    parser_filename,
    parser_path,
    platform_key,
    platform_label,
    preflight_wheel,
    venv_bin,
    venv_cli,
    venv_python,
    wheel_tag,
)

SERVER_NAME = "lian-skill"
LAUNCHER_NAME = launcher_name()
LEGACY_LAUNCHER_NAME = legacy_launcher_name()
_POSIX_LAUNCHER_TEXT = """#!/usr/bin/env bash
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
export LIAN_WORKSPACE="${LIAN_WORKSPACE:-$directory/workspace}"
if [[ -f "$directory/current-runtime" ]]; then
    IFS= read -r relative < "$directory/current-runtime"
    [[ -n "$relative" ]] || { echo "Lian current-runtime is empty" >&2; exit 1; }
    exec "$directory/$relative/venv/bin/python" -I -m lian.entry mcp serve
fi
if [[ -f "$directory/lian-src" ]]; then
    IFS= read -r LIAN_SRC < "$directory/lian-src"
    export PYTHONPATH="$LIAN_SRC${PYTHONPATH:+:$PYTHONPATH}"
fi
exec "$directory/venv/bin/python" -m lian.entry mcp serve
"""
_WINDOWS_LAUNCHER_TEXT = (
    "@echo off\r\n"
    "setlocal DisableDelayedExpansion\r\n"
    "set \"directory=%~dp0\"\r\n"
    "if \"%LIAN_WORKSPACE%\"==\"\" set \"LIAN_WORKSPACE=%directory%workspace\"\r\n"
    "if not exist \"%directory%current-runtime\" goto legacy\r\n"
    "set \"relative=\"\r\n"
    "set /p relative=<\"%directory%current-runtime\"\r\n"
    "if not defined relative exit /b 1\r\n"
    "\"%directory%%relative%\\venv\\Scripts\\python.exe\" -I -m lian.entry mcp serve %*\r\n"
    "exit /b %errorlevel%\r\n"
    ":legacy\r\n"
    "if not exist \"%directory%lian-src\" goto legacy_launch\r\n"
    "set /p LIAN_SRC=<\"%directory%lian-src\"\r\n"
    "set \"PYTHONPATH=%LIAN_SRC%;%PYTHONPATH%\"\r\n"
    ":legacy_launch\r\n"
    "\"%directory%venv\\Scripts\\python.exe\" -m lian.entry mcp serve %*\r\n"
)
LAUNCHER_TEXT = _WINDOWS_LAUNCHER_TEXT if platform_rules.platform_key() == "windows_x86_64" else _POSIX_LAUNCHER_TEXT


class RegistrationError(Exception):
    """The requested server could not be safely registered or removed."""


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
    claude = shutil.which("claude")
    if not claude:
        raise RegistrationError("the claude command was not found in PATH")
    real = os.path.realpath(claude).replace("\\", "/")
    if platform_rules.platform_key() != "windows_x86_64":
        # WSL/Linux must not drive a Windows claude.exe through /mnt/c interop.
        if real.lower().endswith((".exe", ".cmd", ".bat", ".ps1")) or re.match(r"^/?mnt/[a-z]/", real.lower()):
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
    """Read-only inspection of the exact host/scope registration entry (never rewrites config)."""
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
