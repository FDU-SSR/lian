#!/usr/bin/env python3
"""Standalone installer and runtime manager for the Lian Skill (Linux x86_64 only).

Standard-library only at import time; ``anyio`` and ``mcp`` are imported lazily
inside the hidden ``--probe-launcher PATH`` mode run from the target venv.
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

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX hosts are rejected in main()
    fcntl = None

SKILL_DIR = Path(__file__).resolve().parent
SKILL_NAME = "lian"
SERVER_NAME = "lian-skill"
SCHEMA_VERSION = 1
INSTALLER_VERSION = "0.1.0"

PLATFORM_KEY = "linux_x86_64"
SUPPORTED_PLATFORMS = ("linux_x86_64",)
LAUNCHER_NAME = "start-mcp.sh"
WHEEL_TAG = "linux_x86_64"
WHEEL_FULL_TAG = "py3-none-linux_x86_64"
REQUIRED_PARSER = f"lian_skill_runtime/engine/lib/{PLATFORM_KEY}/python.so"
REQUIRED_QUERIES = ("call_graph", "value_trace", "flows_from", "flows_to", "taint_flows")
REQUIRED_MCP_TOOLS = {"run_lian", "current_run", "use_run", "trace_value", "call_path"}

DEFAULT_VERSION = "0.1.0"
DEFAULT_REQUIRES = ">=0.1.0"
DEFAULT_PACKAGE = "lian-analyzer"
SUPPORTED_HOSTS = ("claude-code", "codex")
IGNORE_NAMES = {"__pycache__", ".DS_Store", ".git"}

LAUNCHER_TEXT = """#!/usr/bin/env bash
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
export LIAN_WORKSPACE="${LIAN_WORKSPACE:-$directory/workspace}"
if [[ -f "$directory/current-runtime" ]]; then
    IFS= read -r relative < "$directory/current-runtime"
    [[ -n "$relative" ]] || { echo "Lian current-runtime is empty" >&2; exit 1; }
    exec "$directory/$relative/venv/bin/python" -I "$directory/$relative/venv/bin/lian" mcp serve
fi
echo "Lian current-runtime pointer not found in $directory" >&2
exit 1
"""

_WHEEL_PLATFORM = re.compile(r"-py3-none-([A-Za-z0-9_.]+)\.whl$")
_WHEEL_NAME = re.compile(r"^lian_analyzer-([A-Za-z0-9_.+!]+)-py3-none-([A-Za-z0-9_.]+)\.whl$")


# ---------------------------------------------------------------------------
# Platform and wheel checks
# ---------------------------------------------------------------------------

def platform_key(system: str | None = None, machine: str | None = None) -> str:
    sys_name = (system or platform.system()).lower()
    mach = (machine or platform.machine()).lower()
    if sys_name == "linux" and mach in ("x86_64", "amd64"):
        return "linux_x86_64"
    if sys_name == "windows" and mach in ("x86_64", "amd64", "x64"):
        return "windows_x86_64"
    return "generic"


def platform_label(key: str | None = None) -> str:
    key = key or platform_key()
    return {"linux_x86_64": "Linux x86_64", "windows_x86_64": "Windows x86_64"}.get(
        key, f"{platform.system()} {platform.machine()}"
    )


def is_supported(key: str | None = None) -> bool:
    return (key or platform_key()) in SUPPORTED_PLATFORMS


def venv_python(venv_dir: Path | str) -> Path:
    return Path(venv_dir) / "bin" / "python"


def venv_cli(venv_dir: Path | str) -> Path:
    return Path(venv_dir) / "bin" / "lian"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def preflight_wheel(path, expected_sha256=None, package: str = DEFAULT_PACKAGE) -> dict:
    """Validate checksum, zip readability, tags, parser binary and package layout."""
    wheel = Path(path)
    result = {
        "ok": False, "wheel": str(wheel), "platform": PLATFORM_KEY,
        "required_tag": WHEEL_TAG, "required_full_tag": WHEEL_FULL_TAG,
        "required_parser": REQUIRED_PARSER, "filename_tag": "", "internal_tags": [],
        "sha256": "", "reasons": [], "detail": "", "fix": "",
    }
    if not wheel.is_file():
        result.update(reasons=["wheel_not_found"], detail=f"wheel not found: {wheel}",
                      fix="Check the --wheel path.")
        return result
    sha = file_sha256(wheel)
    result["sha256"] = sha
    if expected_sha256 is not None and sha.lower() != str(expected_sha256).strip().lower():
        result.update(
            reasons=["checksum_mismatch"],
            detail=f"wheel checksum mismatch for {wheel.name}: expected {expected_sha256}, got {sha}",
            fix="Re-download the wheel and verify its SHA-256 checksum.",
        )
        return result
    try:
        with zipfile.ZipFile(wheel) as archive:
            names = set(archive.namelist())
            meta_name = next((n for n in names if n.endswith(".dist-info/WHEEL")), "")
            meta_text = archive.read(meta_name).decode("utf-8", errors="replace") if meta_name else ""
    except (zipfile.BadZipFile, OSError) as exc:
        result.update(reasons=["invalid_archive"], detail=f"not a readable wheel: {wheel.name} ({exc})",
                      fix="Use a wheel produced by `python -m build` or the official release.")
        return result

    name_match = _WHEEL_NAME.search(wheel.name)
    tag_match = _WHEEL_PLATFORM.search(wheel.name)
    filename_tag = tag_match.group(1) if tag_match else ""
    internal_tags = [line.split(":", 1)[1].strip() for line in meta_text.splitlines() if line.strip().startswith("Tag:")]
    result.update(filename_tag=filename_tag, version=name_match.group(1) if name_match else "",
                  internal_tags=internal_tags)

    reasons = result["reasons"]
    if not filename_tag:
        reasons.append("invalid_filename")
    elif filename_tag != WHEEL_TAG:
        reasons.append("platform_mismatch")
    if not internal_tags or WHEEL_FULL_TAG not in internal_tags or (
            filename_tag and not any(t.endswith("-" + filename_tag) for t in internal_tags)):
        reasons.append("tag_mismatch")
    if REQUIRED_PARSER not in names:
        reasons.append("parser_missing")
    required = {REQUIRED_PARSER, "lian_skill_runtime/entry.py",
                "lian_skill_runtime/capabilities.json", "lian_skill_runtime/engine/src/lian/main.py"}
    if not (required <= names):
        reasons.append("wheel_structure_invalid")
    if reasons:
        result["detail"] = (
            f"{PLATFORM_KEY} requires {package} tagged {WHEEL_FULL_TAG} with {REQUIRED_PARSER}; "
            f"got {wheel.name!r} (filename tag {filename_tag or 'missing'}, internal tags {internal_tags or 'missing'})"
        )
        if "platform_mismatch" in reasons or "invalid_filename" in reasons:
            result["fix"] = f"Use the {package} wheel tagged {WHEEL_FULL_TAG}."
        elif "tag_mismatch" in reasons:
            result["fix"] = "The wheel filename tag does not match its internal WHEEL metadata; rebuild it."
        else:
            result["fix"] = f"The wheel is missing required {PLATFORM_KEY} runtime files; use a matching release wheel."
        return result
    result.update(ok=True, detail=f"wheel {wheel.name} matches {WHEEL_FULL_TAG} with {REQUIRED_PARSER}")
    return result


# ---------------------------------------------------------------------------
# Errors, files, manifest and runtime layout
# ---------------------------------------------------------------------------

class SetupError(Exception):
    def __init__(self, reason: str, fix: str = "", step: str = "skill_files"):
        super().__init__(reason)
        self.reason = reason
        self.fix = fix
        self.step = step


class RegistrationError(Exception):
    pass


@contextlib.contextmanager
def install_lock(install_dir: Path):
    if fcntl is None:
        raise RuntimeError("install locking requires Linux")
    install_dir.mkdir(parents=True, exist_ok=True)
    with open(install_dir / ".install.lock", "a+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}")
    tmp.write_text(text, encoding="utf-8", newline="")
    os.replace(tmp, path)


def read_manifest(install_dir: Path) -> dict:
    try:
        data = json.loads((Path(install_dir) / "manifest.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_manifest(install_dir: Path, manifest: dict) -> None:
    write_text_atomic(Path(install_dir) / "manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")


def pointer_path(install_dir: Path) -> Path:
    return Path(install_dir) / "current-runtime"


def read_pointer(install_dir: Path) -> str:
    try:
        return pointer_path(install_dir).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def write_pointer(install_dir: Path, relative: str) -> None:
    write_text_atomic(pointer_path(install_dir), relative.strip() + "\n")


def runtime_rel_dir(install_dir: Path, runtime_dir: Path) -> str:
    try:
        return runtime_dir.resolve().relative_to(install_dir.resolve()).as_posix()
    except ValueError:
        return str(runtime_dir.resolve())


def is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def safe_managed_path(base_dir: Path, relative) -> Path | None:
    """Return ``base_dir/relative`` only if it resolves strictly inside ``base_dir``."""
    if not isinstance(relative, str) or not relative.strip():
        return None
    rel = Path(relative)
    if rel.is_absolute():
        return None
    candidate = base_dir / rel
    try:
        resolved = candidate.resolve()
        root = base_dir.resolve()
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    return candidate if resolved != root else None


def allocate_runtime_dir(install_dir: Path, version: str) -> Path:
    root = install_dir / "runtimes"
    root.mkdir(parents=True, exist_ok=True)
    token = f"{version}-{int(time.time())}-{os.getpid()}"
    candidate = root / token
    counter = 1
    while candidate.exists():
        counter += 1
        candidate = root / f"{token}-{counter}"
    candidate.mkdir(parents=True)
    return candidate


def current_runtime(install_dir: Path) -> dict | None:
    record = read_manifest(install_dir).get("runtime")
    pointer = read_pointer(install_dir)
    if isinstance(record, dict) and record.get("cli_path"):
        rel = record.get("runtime_dir", "")
        if pointer and rel and pointer != rel:
            return None
        if Path(record["cli_path"]).is_file():
            return record
    return None


def runtime_diagnostics(install_dir: Path) -> list[str]:
    diagnostics = []
    record = read_manifest(install_dir).get("runtime")
    pointer = read_pointer(install_dir)
    if isinstance(record, dict) and record:
        rel = record.get("runtime_dir", "")
        if pointer and rel and pointer != rel:
            diagnostics.append(f"current-runtime pointer {pointer!r} does not match manifest runtime_dir {rel!r}")
        cli = Path(record.get("cli_path", ""))
        if not cli.is_file():
            diagnostics.append(f"manifest runtime cli_path is missing: {cli}")
    return diagnostics


def ensure_stable_launcher(install_dir: Path) -> Path:
    target = install_dir / LAUNCHER_NAME
    if target.is_symlink():
        raise ValueError(f"{target} is a symbolic link")
    if not target.is_file() or target.read_bytes() != LAUNCHER_TEXT.encode("utf-8"):
        write_text_atomic(target, LAUNCHER_TEXT)
        target.chmod(0o755)
    return target


def write_launcher(install_dir: Path, cli_path: Path) -> Path:
    target = install_dir / LAUNCHER_NAME
    if target.is_symlink():
        raise ValueError(f"{target} is a symbolic link")
    text = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'export LIAN_WORKSPACE="${{LIAN_WORKSPACE:-{install_dir / "workspace"}}}"\n'
        f'exec "{cli_path}" mcp serve "$@"\n'
    )
    write_text_atomic(target, text)
    target.chmod(0o755)
    return target


def prune_runtimes(install_dir: Path, keep_previous: bool = True, dry_run: bool = False) -> dict:
    install_dir = Path(install_dir)
    record = read_manifest(install_dir).get("runtime") or {}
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


def tree_hash(root: Path) -> str:
    digest = hashlib.sha256()
    if not root.is_dir():
        return ""
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root)
        if any(part in IGNORE_NAMES for part in rel.parts):
            continue
        digest.update(rel.as_posix().encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def skill_installations(manifest: dict) -> list[dict]:
    records = manifest.get("skill_installations")
    if isinstance(records, list):
        found = [item for item in records if isinstance(item, dict)]
        if found:
            return found
    skill = manifest.get("skill")
    return [skill] if isinstance(skill, dict) else []


def skill_key(record: dict) -> tuple:
    return tuple(record.get(k) for k in ("host", "scope", "target", "config_path"))


def put_skill_record(manifest: dict, record: dict) -> None:
    records = [item for item in skill_installations(manifest) if skill_key(item) != skill_key(record)]
    records.append(record)
    manifest["skill_installations"] = records
    manifest["skill"] = record


def remove_skill_record(manifest: dict, record: dict) -> None:
    records = [item for item in skill_installations(manifest) if skill_key(item) != skill_key(record)]
    if records:
        manifest["skill_installations"] = records
        manifest["skill"] = records[-1]
    else:
        manifest.pop("skill_installations", None)
        manifest.pop("skill", None)


def _snapshot_files(install_dir: Path) -> dict[Path, tuple[str, bytes | str]]:
    snap: dict[Path, tuple[str, bytes | str]] = {}
    for path in (install_dir / LAUNCHER_NAME, pointer_path(install_dir), install_dir / "manifest.json"):
        try:
            mode = path.lstat().st_mode
        except OSError:
            snap[path] = ("missing", b"")
            continue
        if stat.S_ISLNK(mode):
            snap[path] = ("symlink", os.readlink(path))
        elif stat.S_ISREG(mode):
            snap[path] = ("file", path.read_bytes())
        else:
            snap[path] = ("other", b"")
    return snap


def _restore_files(snap: dict[Path, tuple[str, bytes | str]]) -> None:
    for path, (kind, data) in snap.items():
        if kind == "file":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)  # type: ignore[arg-type]
        elif kind == "symlink":
            if os.path.lexists(path):
                shutil.rmtree(path, ignore_errors=True) if path.is_dir() and not path.is_symlink() else path.unlink()
            os.symlink(str(data), path)
        elif kind == "missing" and os.path.lexists(path):
            shutil.rmtree(path, ignore_errors=True) if path.is_dir() and not path.is_symlink() else path.unlink()


# ---------------------------------------------------------------------------
# Host configuration and MCP registration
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
    real = os.path.realpath(claude).replace("\\", "/").lower()
    if real.endswith((".exe", ".cmd", ".bat", ".ps1")) or real.startswith("/mnt/"):
        raise RegistrationError(f"the claude command resolves to a Windows executable: {real}")
    return claude


def _claude(args, *command: str) -> None:
    env = os.environ.copy()
    cfg = claude_config_dir(args)
    if cfg:
        env["CLAUDE_CONFIG_DIR"] = str(cfg)
    cwd = project_dir(args) if args.scope == "project" or args.project_dir else None
    result = subprocess.run([claude_executable(), "mcp", *command], cwd=cwd, env=env,
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise RegistrationError(f"claude mcp {command[0]} failed: {lines[-1] if lines else 'unknown error'}")


def _parse_config(text: str, path: Path, host: str) -> dict:
    try:
        if host == "claude-code":
            data = json.loads(text) if text else {}
        else:
            try:
                from tomllib import loads
            except ImportError:
                from tomli import loads  # type: ignore[no-redef]
            data = loads(text)
    except ImportError as exc:
        raise RegistrationError("Codex configuration requires Python 3.11+ or tomli") from exc
    except ValueError as exc:
        raise RegistrationError(f"invalid configuration in {path}: {exc}") from exc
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


def _replace_config(config: Path, previous: str, updated: str) -> None:
    config.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=config.parent, delete=False) as handle:
        tmp = Path(handle.name)
        handle.write(updated)
    try:
        if config.exists():
            tmp.chmod(stat.S_IMODE(config.stat().st_mode))
        if (config.read_text(encoding="utf-8") if config.exists() else "") != previous:
            raise RegistrationError(f"{config} changed during update; retry")
        os.replace(tmp, config)
    finally:
        tmp.unlink(missing_ok=True)


def inspect_registration(args, launchers: tuple[Path, ...] = ()) -> RegistrationState:
    config = host_config_path(args)
    if not config.exists():
        return RegistrationState("missing", str(config))
    try:
        key = "mcp_servers" if args.host == "codex" else "mcpServers"
        servers = _servers(_parse_config(config.read_text(encoding="utf-8"), config, args.host), key, config)
    except (OSError, RegistrationError) as exc:
        return RegistrationState("conflict", str(config), detail=str(exc),
                                 fix=f"Inspect {config} and fix it before retrying.")
    if SERVER_NAME not in servers:
        return RegistrationState("missing", str(config))
    entry = servers[SERVER_NAME]
    if not isinstance(entry, dict):
        return RegistrationState("conflict", str(config), detail=f"'{SERVER_NAME}' entry in {config} is not an object",
                                 fix=f"Define '{SERVER_NAME}' as a stdio MCP entry in {config}.")
    command = entry.get("command") if isinstance(entry.get("command"), str) else ""
    if entry.get("enabled", True) is not True:
        return RegistrationState("disabled", str(config), command=command,
                                 detail=f"'{SERVER_NAME}' is disabled in {config}",
                                 fix=f"Enable '{SERVER_NAME}' in {config}, then rerun.")
    if entry.get("type", "stdio") != "stdio" or entry.get("args", []) != []:
        return RegistrationState("conflict", str(config), command=command,
                                 detail=f"'{SERVER_NAME}' in {config} has a customized launch configuration",
                                 fix=f"Keep one stdio entry with args = [] in {config}, then rerun.")
    if launchers and command not in tuple(map(str, launchers)):
        return RegistrationState("conflict", str(config), command=command,
                                 detail=f"{config} already has '{SERVER_NAME}' from another installation",
                                 fix=f"Remove or rename the conflicting '{SERVER_NAME}' entry in {config}.")
    return RegistrationState("enabled", str(config), command=command)


def register(args, launcher: Path, alternate: Path | None = None) -> Registration:
    config = host_config_path(args)
    launchers = (launcher, alternate) if alternate else (launcher,)
    text = config.read_text(encoding="utf-8") if config.exists() else ""
    key = "mcp_servers" if args.host == "codex" else "mcpServers"
    servers = _servers(_parse_config(text, config, args.host), key, config)
    if SERVER_NAME in servers:
        return Registration(_check_entry(servers[SERVER_NAME], config, launchers), False)
    if args.host == "claude-code":
        _claude(args, "add", "--transport", "stdio", "--scope", args.scope, SERVER_NAME, "--", str(launcher))
        written = _parse_config(config.read_text(encoding="utf-8"), config, args.host)
        return Registration(_check_entry(_servers(written, key, config).get(SERVER_NAME), config, (launcher,)), True)

    section = (f"[{key}.{SERVER_NAME}]\ncommand = {json.dumps(str(launcher), ensure_ascii=False)}\n"
               "args = []\nstartup_timeout_sec = 30\ntool_timeout_sec = 600\n")
    updated = text + ("\n\n" if text else "") + section
    parsed = _parse_config(updated, config, args.host)
    _check_entry(_servers(parsed, key, config)[SERVER_NAME], config, (launcher,))
    _replace_config(config, text, updated)
    return Registration(launcher, True)


def unregister(args, launcher: Path) -> bool:
    config = host_config_path(args)
    if not config.exists():
        return False
    text = config.read_text(encoding="utf-8")
    data = _parse_config(text, config, args.host)
    key = "mcp_servers" if args.host == "codex" else "mcpServers"
    servers = _servers(data, key, config)
    if SERVER_NAME not in servers:
        return False
    _check_entry(servers[SERVER_NAME], config, (launcher,))
    if args.host == "claude-code":
        _claude(args, "remove", "--scope", args.scope, SERVER_NAME)
        return True

    del servers[SERVER_NAME]
    if not servers:
        del data[key]
    headers = list(re.finditer(r"(?m)^[ \t]*\[.*\][ \t]*(?:#[^\n]*)?$", text))
    for index, header in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        updated = text[:header.start()] + text[end:]
        try:
            remaining = _parse_config(updated, config, args.host)
        except RegistrationError:
            continue
        if remaining.get(key) == {} and key not in data:
            del remaining[key]
        if remaining == data:
            _replace_config(config, text, updated)
            return True
    raise RegistrationError(f"cannot remove '{SERVER_NAME}' without rewriting other settings in {config}")


# ---------------------------------------------------------------------------
# Skill validation and atomic copy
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


@dataclass
class SkillChange:
    target: Path
    managed: bool
    created: bool = False
    backup: Path | None = None


def skill_target(args) -> Path:
    if args.host == "codex":
        base = Path.home() if args.scope == "user" else project_dir(args)
        return (base / ".agents" / "skills" / SKILL_NAME).resolve()
    if args.host == "claude-code":
        base = (claude_config_dir(args) or Path.home() / ".claude") if args.scope == "user" else project_dir(args) / ".claude"
        return (base / "skills" / SKILL_NAME).resolve()
    raise SetupError(f"unsupported host: {args.host}", f"Supported hosts: {', '.join(SUPPORTED_HOSTS)}.")


def _has_description(front: str) -> bool:
    match = re.search(r"^description:\s*(.*)$", front, re.M)
    if not match:
        return False
    value = match.group(1).strip()
    if value and value not in (">", ">-", ">+", "|", "|-", "|+"):
        return bool(value.strip("'\"").strip())
    for line in front[match.end():].splitlines():
        if line.startswith((" ", "\t")) and line.strip():
            return True
        if line.strip() and not line.startswith((" ", "\t")):
            break
    return False


def validate_skill_dir(skill_dir: Path) -> None:
    skill_dir = Path(skill_dir)
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        raise SetupError(f"SKILL.md not found in {skill_dir}", "Use the repository's skills/lian directory.", "skill_validation")
    match = re.match(r"^---\s*\n(.*?)\n---\s*\n", skill_md.read_text(encoding="utf-8"), re.S)
    if not match:
        raise SetupError(f"{skill_md} has no YAML frontmatter", "Add name and description between --- markers.", "skill_validation")
    front = match.group(1)
    if not re.search(rf"^name:\s*['\"]?{re.escape(SKILL_NAME)}['\"]?\s*$", front, re.M):
        raise SetupError(f"{skill_md} frontmatter name must be '{SKILL_NAME}'", f"Set name to {SKILL_NAME}.", "skill_validation")
    if not _has_description(front):
        raise SetupError(f"{skill_md} frontmatter has no description", "Add a description.", "skill_validation")
    problems = []
    for md in sorted(skill_dir.rglob("*.md")):
        content = md.read_text(encoding="utf-8")
        for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", content):
            target = target.strip().split()[0].strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            part = target.split("#", 1)[0]
            if part.startswith("/"):
                problems.append(f"{md.relative_to(skill_dir)}: absolute link {target}")
                continue
            resolved = (md.parent / part).resolve()
            if not is_within(resolved, skill_dir):
                problems.append(f"{md.relative_to(skill_dir)}: link escapes Skill directory: {target}")
            elif not resolved.exists():
                problems.append(f"{md.relative_to(skill_dir)}: missing link target: {target}")
        for ref in re.findall(r"`(references/[A-Za-z0-9._/-]+)`", content):
            if not (skill_dir / ref).exists():
                problems.append(f"{md.relative_to(skill_dir)}: missing reference file: {ref}")
    if problems:
        raise SetupError("Skill validation failed:\n  " + "\n  ".join(problems),
                         "Fix the listed links so the Skill works standalone.", "skill_validation")


def read_skill_metadata(skill_dir: Path) -> dict:
    skill_dir = Path(skill_dir).resolve()
    release: dict = {}
    try:
        data = json.loads((skill_dir / "release.json").read_text(encoding="utf-8"))
        if isinstance(data, dict):
            release = data
    except (OSError, ValueError):
        pass
    requires = str(release.get("requires_lian") or "").strip()
    if not requires:
        try:
            text = (skill_dir / "SKILL.md").read_text(encoding="utf-8")
            front = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
            if front and (m := re.search(r"requires-lian:\s*['\"]?([^'\"\n]+)['\"]?", front.group(1))):
                requires = m.group(1).strip()
        except OSError:
            pass
    return {
        "skill_dir": str(skill_dir),
        "requires": requires or DEFAULT_REQUIRES,
        "default_version": str(release.get("version") or DEFAULT_VERSION),
        "package": str(release.get("package") or DEFAULT_PACKAGE),
    }


def plan_skill_copy(args, install_dir: Path) -> SkillPlan:
    source = SKILL_DIR.resolve()
    source_hash = tree_hash(source)
    target = skill_target(args)
    cfg_path = str(host_config_path(args))
    cfg_dir = str(claude_config_dir(args)) if args.host == "claude-code" else None
    proj_dir = str(project_dir(args)) if args.scope == "project" else None
    records = skill_installations(read_manifest(install_dir))
    key = (args.host, args.scope, str(target), cfg_path)
    previous = next((item for item in records if skill_key(item) == key), {})
    managed = bool(previous.get("managed", False))
    if source == target:
        return SkillPlan(source, source_hash, target, cfg_path, cfg_dir, proj_dir, previous, managed, "same")
    conflict = SetupError(f"a different Lian Skill already exists at {target}",
                          "Keep that copy and choose a different project or scope.")
    if target.is_symlink():
        raise conflict
    if target.exists():
        if not target.is_dir():
            raise conflict
        current_hash = tree_hash(target)
        if current_hash == source_hash:
            return SkillPlan(source, source_hash, target, cfg_path, cfg_dir, proj_dir, previous, managed, "skip")
        if managed and current_hash == previous.get("tree_hash"):
            return SkillPlan(source, source_hash, target, cfg_path, cfg_dir, proj_dir, previous, True, "upgrade")
        raise conflict
    return SkillPlan(source, source_hash, target, cfg_path, cfg_dir, proj_dir, previous, True, "copy")


def _apply_skill_change(plan: SkillPlan, add) -> SkillChange:
    target = plan.target
    if plan.action == "same":
        add("skill_files", "ok", f"source and target are the same directory ({target})")
        return SkillChange(target, plan.managed)
    if plan.action == "skip":
        add("skill_files", "ok", f"already installed at {target}")
        return SkillChange(target, plan.managed)

    target.parent.mkdir(parents=True, exist_ok=True)
    token = f"{os.getpid()}-{time.time_ns()}"
    stage = target.parent / f".{target.name}.new-{token}"
    backup = target.parent / f".{target.name}.old-{token}"
    try:
        shutil.copytree(plan.source, stage, ignore=shutil.ignore_patterns(*IGNORE_NAMES))
        moved = False
        if os.path.lexists(target):
            os.rename(target, backup)
            moved = True
        os.rename(stage, target)
    except OSError as exc:
        shutil.rmtree(stage, ignore_errors=True)
        if backup.exists() and not os.path.lexists(target):
            with contextlib.suppress(OSError):
                os.rename(backup, target)
        raise SetupError(f"could not copy Skill to {target}: {exc}", "Check permissions and retry.") from exc
    add("skill_files", "ok", f"{'upgraded' if moved else 'copied'} {target}")
    return SkillChange(target, True, created=not moved, backup=backup if moved else None)


def _restore_skill_change(change: SkillChange) -> None:
    if change.backup is not None and change.backup.exists():
        if os.path.lexists(change.target):
            shutil.rmtree(change.target) if change.target.is_dir() and not change.target.is_symlink() else change.target.unlink()
        os.rename(change.backup, change.target)
    elif change.created and os.path.lexists(change.target):
        shutil.rmtree(change.target) if change.target.is_dir() and not change.target.is_symlink() else change.target.unlink()


# ---------------------------------------------------------------------------
# Runtime detection and MCP probe
# ---------------------------------------------------------------------------

def parse_version(text: str | None) -> tuple[int, ...] | None:
    match = re.search(r"(\d+(?:\.\d+)*)", str(text)) if text else None
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def satisfies_requirement(version: str | None, requirement: str) -> bool:
    parsed = parse_version(version)
    if parsed is None:
        return False
    for clause in (requirement or "").split(","):
        clause = clause.strip()
        if not clause:
            continue
        match = re.match(r"^(==|>=|<=|!=|>|<|~=)?\s*(\d+(?:\.\d+)*)$", clause)
        if not match:
            return False
        op, wanted = match.group(1) or "==", parse_version(match.group(2))
        checks = {
            "==": parsed == wanted, "~=": parsed == wanted, "!=": parsed != wanted,
            ">=": parsed >= wanted, "<=": parsed <= wanted, ">": parsed > wanted, "<": parsed < wanted,
        }
        if not checks[op]:
            return False
    return True


def python_for_cli(cli_path: Path) -> str:
    sibling = cli_path.parent / "python"
    return str(sibling) if sibling.is_file() else sys.executable


def _run_json(command: list[str], timeout: int = 180) -> tuple[int, dict | None, str]:
    try:
        proc = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, None, str(exc)
    text = proc.stdout or ""
    start = text.find("{")
    try:
        payload = json.loads(text[start:]) if start >= 0 else None
    except ValueError:
        payload = None
    return proc.returncode, payload, ((proc.stderr or "") + "\n" + text).strip()[-600:]


def run_probe_mode(launcher: str) -> int:
    """Hidden helper: start ``launcher`` over stdio, verify required tools and current_run JSON."""
    try:
        import anyio
        from mcp.client.session import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
    except Exception as exc:  # noqa: BLE001
        print(f"MCP probe failed: {exc}", file=sys.stderr)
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
                return {"tools": tools, "current_run": json.loads(text)}

    async def probe_with_timeout() -> dict:
        with anyio.fail_after(60):
            return await probe()

    try:
        print(json.dumps(anyio.run(probe_with_timeout), ensure_ascii=False))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"MCP probe failed: {exc}", file=sys.stderr)
        return 1


def probe_mcp(launcher: Path | str, python: Path | str | None = None, timeout: int = 90) -> tuple[bool, list[str], str]:
    interpreter = str(python) if python else sys.executable
    try:
        proc = subprocess.run([interpreter, str(Path(__file__).resolve()), "--probe-launcher", str(launcher)],
                              text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, [], f"{launcher}: MCP probe timed out after {timeout} seconds"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, [], f"{launcher}: {exc}"
    if proc.returncode:
        lines = ((proc.stderr or "") + " " + (proc.stdout or "")).strip().splitlines()
        return False, [], f"{launcher}: {lines[-1] if lines else 'probe failed'}"
    try:
        text = proc.stdout or ""
        data = json.loads(text[text.index("{"):])
        return True, list(data.get("tools", [])), ""
    except (ValueError, AttributeError):
        return False, [], f"{launcher}: probe returned invalid JSON"


def _cli_for_launcher(launcher: Path) -> Path | None:
    if launcher.name == "lian":
        return launcher
    if launcher.name == LAUNCHER_NAME:
        pointer = read_pointer(launcher.parent)
        if pointer and not Path(pointer).is_absolute():
            candidate = launcher.parent / pointer / "venv" / "bin" / "lian"
            if candidate.is_file() and is_within(candidate, launcher.parent):
                return candidate
    return None


def _host_args(host: str, scope: str, project_dir_val: str | None, config_dir_val: str | None) -> SimpleNamespace:
    return SimpleNamespace(host=host, scope=scope, project_dir=project_dir_val, config_dir=config_dir_val)


def discover_candidates(*, install_dir: Path, host: str = "claude-code", scope: str = "user",
                        project_dir_val: str | None = None, config_dir_val: str | None = None,
                        explicit_cli: str | None = None) -> list[dict]:
    args = _host_args(host, scope, project_dir_val, config_dir_val)
    candidates: list[dict] = []
    seen: set[str] = set()

    def add(source: str, cli_path: Path, launcher: Path | None = None, **extra):
        resolved = str(cli_path.expanduser().resolve())
        if resolved in seen or not Path(resolved).is_file():
            return
        seen.add(resolved)
        candidates.append({"source": source, "cli_path": resolved, "launcher": str(launcher) if launcher else "",
                           "mcp_registered": False, "mcp_healthy": None, "registration_status": "missing", **extra})

    if explicit_cli:
        add("explicit", Path(explicit_cli))
    config_path = host_config_path(args)
    state = inspect_registration(args)
    command = state.command if state.status in ("enabled", "disabled") else ""
    if command and (cli := _cli_for_launcher(Path(command))) is not None:
        add("mcp-registration", cli, launcher=Path(command), config_path=str(config_path),
            mcp_registered=state.status == "enabled", registration_status=state.status)
    if managed := current_runtime(install_dir):
        launcher = Path(managed.get("launcher") or (install_dir / LAUNCHER_NAME))
        add("managed-install", Path(managed["cli_path"]), launcher=launcher if launcher.is_file() else None,
            install_dir=str(install_dir), runtime_dir=managed.get("runtime_dir"), runtime_version=managed.get("version"))
    if which := shutil.which("lian"):
        real = os.path.realpath(which).replace("\\", "/").lower()
        if not (real.startswith("/mnt/") or real.endswith((".exe", ".cmd", ".bat", ".ps1"))):
            add("path", Path(which))
    if command:
        cmd_resolved = Path(command).expanduser().resolve()
        for item in candidates:
            if item.get("launcher") and Path(item["launcher"]).expanduser().resolve() == cmd_resolved:
                item["config_path"] = str(config_path)
                item["registration_status"] = state.status
                item["mcp_registered"] = state.status == "enabled"
                if state.status != "enabled":
                    item["mcp_healthy"] = None
    return candidates


def probe_candidate(candidate: dict, *, requires: str, requested_version: str | None) -> dict:
    cli = Path(candidate["cli_path"])
    result = {**candidate, "version": None, "platform": None, "platform_supported": False,
              "parser_available": False, "parser_verified": False, "missing_queries": list(REQUIRED_QUERIES),
              "doctor_status": None, "reasons": [], "fix": "", "compatible": False, "capabilities": None}
    if not cli.is_file():
        result.update(reasons=["cli_missing"], fix="Provide a compatible Lian CLI path or install a wheel.")
        return result
    with tempfile.TemporaryDirectory(prefix="lian-detect-") as scratch:
        rc, doctor, raw = _run_json([str(cli), "doctor", "--json", "--workspace", str(Path(scratch) / "workspace")])
        _, cap_payload, _ = _run_json([str(cli), "capabilities", "--json"], timeout=60)
    if not isinstance(doctor, dict):
        result.update(reasons=["doctor_invalid"], fix=f"Could not read `lian doctor --json` from {cli}: {raw[-200:]}")
        return result
    caps = doctor.get("capabilities")
    if not isinstance(caps, dict) and isinstance(cap_payload, dict):
        caps = cap_payload.get("capabilities")
    caps = caps if isinstance(caps, dict) else {}
    version = doctor.get("version") or caps.get("version")
    plat = doctor.get("platform") or caps.get("platform") or platform_key()
    parse_py = (caps.get("parse") or {}).get("python") or {}
    query_py = (caps.get("query") or {}).get("python") or {}
    missing_queries = [q for q in REQUIRED_QUERIES if not (isinstance(query_py.get(q), dict) and query_py[q].get("verified"))]
    result.update(
        version=version, platform=plat,
        platform_supported=bool(caps.get("platform_supported")) and caps.get("platform") == plat,
        parser_available=bool(parse_py.get("available")), parser_verified=bool(parse_py.get("verified")),
        missing_queries=missing_queries, doctor_status=doctor.get("status"),
        capabilities={"parse": caps.get("parse", {}), "query": caps.get("query", {}),
                      "platform": caps.get("platform", plat), "platform_supported": caps.get("platform_supported", False)},
    )
    reasons, fixes = result["reasons"], []
    if rc != 0 or doctor.get("status") != "ok":
        reasons.append("doctor_failed")
        fixes.append(doctor.get("fix") or next((c.get("fix") for c in doctor.get("checks", [])
                                                if c.get("status") == "failed" and c.get("fix")), ""))
    if not result["platform_supported"]:
        reasons.append("unsupported_platform")
        fixes.append("Install a Lian wheel built for this platform.")
    if not result["parser_available"]:
        reasons.append("parser_missing")
        fixes.append("Install a Lian wheel that includes the Python parser for this platform.")
    elif not result["parser_verified"]:
        reasons.append("parser_unverified")
        fixes.append("The Python parser is present but failed verification.")
    if missing_queries:
        reasons.append("missing_queries")
        fixes.append("Missing verified semantic queries: " + ", ".join(missing_queries) + ".")
    parsed = parse_version(version)
    if parsed is None:
        reasons.append("version_unknown")
        fixes.append("Could not determine the installed Lian version.")
    else:
        if not satisfies_requirement(version, requires):
            reasons.append("version_incompatible")
            fixes.append(f"Installed Lian {version} does not satisfy {requires}.")
        if requested_version and parse_version(requested_version) is not None and parsed != parse_version(requested_version):
            reasons.append("explicit_version_mismatch")
            fixes.append(f"Installed Lian {version} does not match requested {requested_version}.")
    result["reasons"] = list(dict.fromkeys(reasons))
    result["fix"] = next((f for f in fixes if f), "")
    result["compatible"] = not result["reasons"]
    if result.get("mcp_registered") and result.get("launcher"):
        ok, tools, err = probe_mcp(result["launcher"], python_for_cli(cli))
        result.update(mcp_healthy=ok, mcp_tools=tools)
        if not ok:
            result["mcp_error"] = err
    return result


def detect_runtime(*, skill_dir: Path, install_dir: Path, host: str = "claude-code", scope: str = "user",
                   project_dir: str | None = None, config_dir: str | None = None,
                   explicit_cli: str | None = None, requested_version: str | None = None) -> dict:
    metadata = read_skill_metadata(skill_dir)
    reg_state = inspect_registration(_host_args(host, scope, project_dir, config_dir))
    candidates = discover_candidates(install_dir=install_dir, host=host, scope=scope,
                                     project_dir_val=project_dir, config_dir_val=config_dir,
                                     explicit_cli=explicit_cli)
    probed = [probe_candidate(c, requires=metadata["requires"], requested_version=requested_version) for c in candidates]
    compatible = [c for c in probed if c["compatible"]]
    selected = next((c for c in compatible if c.get("mcp_registered") and c.get("mcp_healthy")),
                    compatible[0] if compatible else None)
    registration = {"status": reg_state.status, "config_path": reg_state.config_path,
                    "command": reg_state.command, "detail": reg_state.detail, "fix": reg_state.fix}
    if reg_state.status == "enabled":
        matched = next((c for c in probed if c.get("registration_status") == "enabled"
                        and c.get("launcher") == reg_state.command), None)
        if matched is not None and not matched.get("mcp_healthy"):
            registration.update(
                status="probe_failed",
                detail=f"'{SERVER_NAME}' is enabled in {reg_state.config_path} but the MCP probe failed",
                fix="Check the registered launcher and rerun the probe.",
            )
    if selected:
        runtime_status, reason, fix = "compatible", "", ""
        needs_registration = not (selected.get("mcp_registered") and selected.get("mcp_healthy")
                                  and registration["status"] == "enabled")
        summary = {k: selected[k] for k in (
            "source", "cli_path", "version", "platform", "launcher", "config_path", "install_dir",
            "mcp_registered", "mcp_healthy", "mcp_tools", "registration_status") if selected.get(k) is not None}
    else:
        runtime_status = "incompatible" if probed else "missing"
        needs_registration = True
        reason = "no_compatible_runtime" if probed else "no_runtime_found"
        fix = next((c["fix"] for c in probed if c.get("fix")), "") or \
            "Install a compatible Lian wheel built for this platform (or pass --wheel / --cli)."
        summary = None
    here = platform_key()
    return {
        "schema_version": SCHEMA_VERSION, "command": "runtime-detect", "status": runtime_status,
        "runtime": runtime_status, "required_version": metadata["requires"],
        "requested_version": requested_version, "default_version": metadata["default_version"],
        "package": metadata["package"], "platform": here, "platform_supported": is_supported(here),
        "selected": summary, "registration": registration,
        "runtime_diagnostics": runtime_diagnostics(install_dir),
        "needs_registration": needs_registration, "reason": reason, "fix": fix, "candidates": probed,
    }


# ---------------------------------------------------------------------------
# Bootstrap actions
# ---------------------------------------------------------------------------

class Bootstrap:
    def __init__(self, args, metadata: dict, install_dir: Path):
        self.args = args
        self.metadata = metadata
        self.install_dir = install_dir
        self.steps: list[dict] = []

    def add(self, name: str, status: str, detail: str = "", fix: str = "") -> None:
        entry = {"name": name, "status": status, "detail": detail}
        if fix:
            entry["fix"] = fix
        self.steps.append(entry)
        if not self.args.json:
            print(f"[{status}] {name}" + (f": {detail}" if detail else ""))
            if fix:
                print(f"       fix: {fix}")

    def finish(self, status: str, detection: dict | None = None, extra: dict | None = None) -> int:
        payload: dict = {
            "schema_version": SCHEMA_VERSION, "command": "skill-bootstrap", "status": status,
            "host": self.args.host, "scope": self.args.scope, "steps": self.steps,
        }
        if detection is not None:
            payload["detection"] = {k: detection.get(k) for k in (
                "runtime", "required_version", "requested_version", "default_version", "platform",
                "platform_supported", "selected", "needs_registration", "reason", "fix")}
        if extra:
            payload.update(extra)
        if failed := next((s for s in reversed(self.steps) if s["status"] == "failed"), None):
            payload["error"] = failed["detail"]
            if failed.get("fix"):
                payload["fix"] = failed["fix"]
        if self.args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Lian installer: {status}")
        return 1 if status == "failed" else 0

    def _skill_record(self, plan: SkillPlan, *, launcher="", registered=False, created=False,
                      managed: bool | None = None, cli_path="", version="") -> dict:
        prev = plan.previous
        mcp_managed = bool(created or prev.get("mcp_managed", prev.get("registered", False)))
        return {
            "host": self.args.host, "scope": self.args.scope, "target": str(plan.target),
            "source": str(plan.source), "tree_hash": plan.source_hash,
            "config_path": plan.config_path, "config_dir": plan.config_dir, "project_dir": plan.project_dir,
            "launcher": str(launcher) if launcher else "",
            "managed": bool(plan.managed if managed is None else managed),
            "registered": bool(registered), "mcp_managed": mcp_managed,
            "cli_path": str(cli_path) if cli_path else "", "version": str(version) if version else "",
        }

    def _save_manifest(self, *, runtime_rec=None, bootstrap_rec=None, skill_rec=None) -> None:
        manifest = read_manifest(self.install_dir)
        manifest.update(schema_version=SCHEMA_VERSION, installer_version=INSTALLER_VERSION,
                        install_dir=str(self.install_dir))
        if runtime_rec is not None:
            manifest["runtime"] = runtime_rec
        if bootstrap_rec is not None:
            manifest["bootstrap"] = bootstrap_rec
        if skill_rec is not None:
            put_skill_record(manifest, skill_rec)
        write_manifest(self.install_dir, manifest)

    def _rollback(self, snap, registration: Registration | None, change: SkillChange | None,
                  runtime_dir: Path | None) -> None:
        if registration is not None and registration.created:
            try:
                unregister(self.args, registration.command)
                self.add("mcp_rollback", "ok", f"removed registration from {host_config_path(self.args)}")
            except (RegistrationError, OSError, ValueError, subprocess.SubprocessError) as exc:
                self.add("mcp_rollback", "failed", str(exc))
        if change is not None:
            with contextlib.suppress(OSError):
                _restore_skill_change(change)
                self.add("skill_rollback", "ok", f"restored Skill state at {change.target}")
        with contextlib.suppress(OSError):
            _restore_files(snap)
        if runtime_dir is not None and os.path.lexists(runtime_dir):
            shutil.rmtree(runtime_dir, ignore_errors=True)

    def _check_claude(self, detection: dict) -> bool:
        if self.args.host != "claude-code":
            return True
        try:
            claude_executable()
            return True
        except RegistrationError as exc:
            self.add("claude_cli", "failed", str(exc),
                     "Install native Claude Code on Linux/WSL and make it available on PATH.")
            return False

    def run(self) -> int:
        args = self.args
        requested_version = args.version
        effective_version = requested_version or self.metadata["default_version"]
        here = platform_key()
        if args.detect:
            if not is_supported(here):
                fix = "Use Linux x86_64 (including WSL 2 Ubuntu x86_64) with a matching wheel."
                print(json.dumps({
                    "schema_version": SCHEMA_VERSION, "command": "runtime-detect", "status": "failed",
                    "runtime": "unsupported", "required_version": self.metadata["requires"],
                    "requested_version": requested_version, "default_version": self.metadata["default_version"],
                    "package": self.metadata["package"], "platform": here, "platform_supported": False,
                    "selected": None, "registration": {"status": "skipped", "config_path": "", "command": "",
                                                       "detail": "unsupported platform", "fix": fix},
                    "runtime_diagnostics": [], "needs_registration": True,
                    "reason": "unsupported_platform", "fix": fix,
                    "error": f"unsupported platform: {platform_label(here)}", "candidates": [],
                }, ensure_ascii=False, indent=2))
                return 1
            print(json.dumps(detect_runtime(
                skill_dir=SKILL_DIR, install_dir=self.install_dir, host=args.host, scope=args.scope,
                project_dir=args.project_dir, config_dir=args.config_dir,
                explicit_cli=args.cli, requested_version=requested_version,
            ), ensure_ascii=False, indent=2))
            return 0

        if not is_supported(here):
            self.add("platform", "failed", f"unsupported platform: {platform_label(here)}",
                     "Use Linux x86_64 (including WSL 2 Ubuntu x86_64).")
            return self.finish("failed")
        self.add("platform", "ok", platform_label(here))

        if args.uninstall:
            return self.uninstall()
        if args.prune_runtimes:
            try:
                pruned = prune_runtimes(self.install_dir, dry_run=args.dry_run)
            except OSError as exc:
                self.add("prune_runtimes", "failed", str(exc))
                return self.finish("failed")
            status = "dry_run" if args.dry_run else "ok"
            prefix = "would keep" if args.dry_run else "kept"
            self.add("prune_runtimes", status, f"{prefix} {pruned['kept']}; removed {pruned['removed']}")
            return self.finish(status, None, {"pruned": pruned})

        wheel = None
        wheel_sha = ""
        if args.wheel:
            wheel = Path(args.wheel).expanduser().resolve()
            report = preflight_wheel(wheel, expected_sha256=args.wheel_sha256, package=args.package)
            wheel_sha = report["sha256"]
            if not report["ok"]:
                step = "wheel_checksum" if report["reasons"] == ["checksum_mismatch"] else "wheel_preflight"
                self.add(step, "failed", report["detail"], report["fix"])
                return self.finish("failed")
            if args.wheel_sha256:
                self.add("wheel_checksum", "ok", f"sha256 {wheel_sha}")
            self.add("wheel_preflight", "ok", report["detail"])
            if not requested_version and report.get("version"):
                requested_version = effective_version = report["version"]
        elif args.wheel_sha256:
            self.add("wheel_checksum", "failed", "--wheel-sha256 requires --wheel")
            return self.finish("failed")

        try:
            validate_skill_dir(SKILL_DIR)
            self.add("skill_validation", "ok", f"{SKILL_DIR} passes frontmatter and link checks")
            plan = plan_skill_copy(args, self.install_dir)
        except SetupError as exc:
            self.add(exc.step, "failed", exc.reason, exc.fix)
            return self.finish("failed")

        detection = detect_runtime(
            skill_dir=SKILL_DIR, install_dir=self.install_dir, host=args.host, scope=args.scope,
            project_dir=args.project_dir, config_dir=args.config_dir,
            explicit_cli=args.cli, requested_version=requested_version,
        )
        selected = detection.get("selected")
        if detection["runtime"] == "compatible" and selected:
            self.add("runtime_detection", "ok", f"{selected['version']} at {selected['cli_path']} ({selected['source']})")
        else:
            reasons = "; ".join(f"{c['source']}: {', '.join(c['reasons'])}"
                                for c in detection.get("candidates", []) if c.get("reasons")) or detection["reason"]
            self.add("runtime_detection", "info", f"{detection['runtime']} ({reasons})")

        reg = detection.get("registration") or {}
        if reg.get("status") in ("disabled", "conflict"):
            self.add("mcp_registration", reg["status"], reg.get("detail", ""), reg.get("fix", ""))
            return self.finish("incomplete", detection, {
                "version": (selected or {}).get("version") or effective_version,
                "cli_path": (selected or {}).get("cli_path", ""),
                "launcher": "", "mcp_registered": False, "requires_new_session": False,
            })

        if detection["runtime"] == "compatible" and selected:
            return self.reuse_runtime(detection, plan)
        return self.install_runtime(detection, plan, effective_version, wheel, wheel_sha)

    def _add_skill_dry_run(self, plan: SkillPlan) -> None:
        messages = {
            "same": ("ok", f"source and target are the same directory ({plan.target})"),
            "skip": ("ok", f"already installed at {plan.target}"),
            "copy": ("dry_run", f"would copy {plan.source} -> {plan.target}"),
            "upgrade": ("dry_run", f"would upgrade {plan.target}"),
        }
        status, detail = messages[plan.action]
        self.add("skill_files", status, detail)

    def reuse_runtime(self, detection: dict, plan: SkillPlan) -> int:
        args = self.args
        selected = detection["selected"]
        cli_path = Path(selected["cli_path"])
        launcher = Path(selected["launcher"]) if selected.get("launcher") else None
        managed = current_runtime(self.install_dir)
        managed_launcher = self.install_dir / LAUNCHER_NAME
        already_healthy = bool(selected.get("mcp_registered") and selected.get("mcp_healthy")
                               and (detection.get("registration") or {}).get("status") == "enabled")
        needs_launcher_update = bool(
            managed and managed.get("cli_path") == str(cli_path) and launcher in (None, managed_launcher)
            and (not managed_launcher.is_file() or managed_launcher.read_bytes() != LAUNCHER_TEXT.encode("utf-8"))
        )
        if managed and managed.get("cli_path") == str(cli_path) and launcher in (None, managed_launcher):
            launcher = managed_launcher

        if args.dry_run:
            self.add("runtime", "dry_run", f"would reuse Lian {selected['version']} at {cli_path}")
            self._add_skill_dry_run(plan)
            target = launcher or managed_launcher
            self.add("mcp_registration", "dry_run",
                     f"'{SERVER_NAME}' already registered -> {target}" if already_healthy
                     else f"would register '{SERVER_NAME}' in {host_config_path(args)} -> {target}")
            extra = {"version": selected["version"], "cli_path": str(cli_path),
                     "launcher": str(launcher or ""), "mcp_registered": bool(selected.get("mcp_registered")),
                     "requires_new_session": False,
                     "skill": self._skill_record(plan, launcher=launcher or "", registered=already_healthy,
                                                 cli_path=cli_path, version=selected["version"])}
            if managed and managed.get("runtime_dir"):
                extra["runtime_dir"] = managed["runtime_dir"]
            return self.finish("dry_run", detection, extra)

        if not self._check_claude(detection):
            return self.finish("failed", detection)

        self.add("runtime", "ok", f"reusing Lian {selected['version']} at {cli_path}")
        snap = _snapshot_files(self.install_dir)
        change: SkillChange | None = None
        registration: Registration | None = None
        created = False
        launcher_managed = False
        launcher_sha = ""
        try:
            change = _apply_skill_change(plan, self.add)
            if needs_launcher_update:
                with install_lock(self.install_dir):
                    launcher = ensure_stable_launcher(self.install_dir)
                already_healthy = False
                launcher_managed, launcher_sha = True, hashlib.sha256(LAUNCHER_TEXT.encode("utf-8")).hexdigest()
            if already_healthy and launcher is not None:
                self.add("mcp_probe", "ok", f"MCP tools answer through {launcher}")
                self.add("mcp_registration", "ok", f"'{SERVER_NAME}' already registered in {host_config_path(args)}")
            else:
                if launcher is None or not launcher.is_file():
                    with install_lock(self.install_dir):
                        launcher = (ensure_stable_launcher(self.install_dir)
                                    if selected.get("source") == "managed-install" and managed
                                    else write_launcher(self.install_dir, cli_path))
                    launcher_managed, launcher_sha = True, file_sha256(launcher)
                ok, _, detail = probe_mcp(launcher, python_for_cli(cli_path))
                if not ok:
                    raise SetupError(detail, "Inspect the existing runtime/MCP launcher and retry.", "mcp_probe")
                registration = register(args, launcher)
                launcher, created = registration.command, registration.created
                self.add("mcp_probe", "ok", f"MCP tools answer through {launcher}")
                self.add("mcp_registration", "ok",
                         f"'{SERVER_NAME}' {'registered' if created else 'already registered'} in {host_config_path(args)}")
            if not launcher_managed and launcher == managed_launcher and launcher.is_file() \
                    and launcher.read_bytes() == LAUNCHER_TEXT.encode("utf-8"):
                launcher_managed, launcher_sha = True, hashlib.sha256(LAUNCHER_TEXT.encode("utf-8")).hexdigest()
            bootstrap_rec = {
                "host": args.host, "scope": args.scope, "launcher": str(launcher), "cli_path": str(cli_path),
                "version": selected["version"], "config_path": str(host_config_path(args)),
                "source": selected["source"], "spec": f"reused {selected['source']} runtime",
                "mcp_registered": True, "python_path": python_for_cli(cli_path),
                "runtime_dir": (managed or {}).get("runtime_dir", ""),
                "launcher_managed": launcher_managed, "launcher_sha256": launcher_sha,
            }
            skill_rec = self._skill_record(plan, launcher=launcher, registered=True, created=created,
                                           managed=change.managed, cli_path=cli_path, version=selected["version"])
            self._save_manifest(bootstrap_rec=bootstrap_rec, skill_rec=skill_rec)
            self.add("manifest", "ok", f"recorded installation in {self.install_dir / 'manifest.json'}")
            if change.backup is not None and change.backup.exists():
                shutil.rmtree(change.backup, ignore_errors=True)
            needs_restart = bool(created or needs_launcher_update)
            extra = {"version": selected["version"], "cli_path": str(cli_path), "launcher": str(launcher),
                     "mcp_registered": True, "requires_new_session": needs_restart, "skill": skill_rec}
            if managed and managed.get("runtime_dir"):
                extra["runtime_dir"] = managed["runtime_dir"]
            if not args.json and needs_restart:
                print("\nOpen a new host session to pick up the registered MCP server.")
            return self.finish("ok", detection, extra)
        except Exception as exc:  # noqa: BLE001 - roll back every partial change
            self._rollback(snap, registration, change, None)
            step = exc.step if isinstance(exc, SetupError) else "mcp_registration"
            detail = exc.reason if isinstance(exc, SetupError) else str(exc)
            fix = exc.fix if isinstance(exc, SetupError) else "Check the host configuration and retry."
            self.add(step, "failed", detail, fix)
            return self.finish("failed", detection, {"version": selected["version"], "cli_path": str(cli_path),
                                                     "launcher": str(launcher or ""), "mcp_registered": False})

    def install_runtime(self, detection: dict, plan: SkillPlan, effective_version: str,
                        wheel: Path | None, wheel_sha: str) -> int:
        args = self.args
        label = f"wheel {wheel.name}" if wheel else f"{args.package}[mcp]=={effective_version}"
        if args.dry_run:
            self.add("runtime", "dry_run", f"would install {label} into {self.install_dir}")
            self._add_skill_dry_run(plan)
            self.add("mcp_registration", "dry_run",
                     f"would register '{SERVER_NAME}' in {host_config_path(args)} -> {self.install_dir / LAUNCHER_NAME}")
            return self.finish("dry_run", detection, {
                "version": effective_version, "cli_path": "", "launcher": "", "mcp_registered": False,
                "requires_new_session": False, "skill": self._skill_record(plan, version=effective_version),
            })

        if not self._check_claude(detection):
            return self.finish("failed", detection)

        spec = [str(wheel), "mcp>=1.2"] if wheel else [f"{args.package}[mcp]=={effective_version}"]
        stream = sys.stderr if args.json else sys.stdout
        snap = _snapshot_files(self.install_dir)
        registration: Registration | None = None
        change: SkillChange | None = None
        runtime_dir: Path | None = None
        try:
            with install_lock(self.install_dir):
                if self.install_dir.is_symlink():
                    raise SetupError(f"install directory is a symlink: {self.install_dir}", step="runtime")
                old_rec = read_manifest(self.install_dir).get("runtime")
                old_rec = old_rec if isinstance(old_rec, dict) else {}
                previous = {k: old_rec[k] for k in ("version", "runtime_dir", "venv_dir", "cli_path", "launcher")
                            if old_rec.get(k)}
                runtime_dir = allocate_runtime_dir(self.install_dir, effective_version)
                venv = runtime_dir / "venv"
                if subprocess.run([sys.executable, "-m", "venv", str(venv)],
                                  stdout=stream, stderr=stream, timeout=120).returncode:
                    raise SetupError("could not create virtual environment",
                                     "Install python3-venv and check directory permissions.", "venv")
                self.add("venv", "ok", f"created {runtime_dir}")
                python = venv_python(venv)
                if subprocess.run([str(python), "-m", "pip", "install", "--disable-pip-version-check", *spec],
                                  stdout=stream, stderr=stream, timeout=1800).returncode:
                    raise SetupError(f"pip failed to install {label}",
                                     "Check network access, package source or wheel compatibility.", "dependencies")
                self.add("dependencies", "ok", f"installed {label}")
                cli_path = venv_cli(venv)
                if not cli_path.is_file():
                    raise SetupError(f"installed package did not provide {cli_path}", step="engine")
                checked = probe_candidate({"source": "installed", "cli_path": str(cli_path)},
                                          requires=self.metadata["requires"], requested_version=effective_version)
                if not checked["compatible"]:
                    raise SetupError(f"installed Lian failed verification: {', '.join(checked['reasons'])}",
                                     checked.get("fix") or "Use a compatible wheel and retry.", "engine")
                self.add("engine", "ok", f"Lian {checked['version']} verified ({cli_path})")

                runtime_launcher = runtime_dir / "launch-mcp.sh"
                write_text_atomic(runtime_launcher,
                                  f'#!/usr/bin/env bash\nset -euo pipefail\nexec "{cli_path}" mcp serve "$@"\n')
                runtime_launcher.chmod(0o755)
                ok, _, detail = probe_mcp(runtime_launcher, python)
                if not ok:
                    raise SetupError(detail, "Inspect the MCP server error and retry.", "mcp_probe")
                self.add("mcp_probe", "ok", f"new runtime answers through {runtime_launcher}")

                change = _apply_skill_change(plan, self.add)

                rel = runtime_rel_dir(self.install_dir, runtime_dir)
                launcher = ensure_stable_launcher(self.install_dir)
                write_pointer(self.install_dir, rel)
                launcher_sha = hashlib.sha256(LAUNCHER_TEXT.encode("utf-8")).hexdigest()
                runtime_rec = {
                    "version": checked["version"], "runtime_dir": rel,
                    "venv_dir": runtime_rel_dir(self.install_dir, venv),
                    "cli_path": str(cli_path), "python_path": str(python), "launcher": str(launcher),
                    "spec": label, "wheel_sha256": wheel_sha if wheel else "",
                    "launcher_managed": True, "launcher_sha256": launcher_sha, "previous": previous,
                }
                bootstrap_rec = {
                    "host": args.host, "scope": args.scope, "launcher": str(launcher), "cli_path": str(cli_path),
                    "version": checked["version"], "config_path": str(host_config_path(args)),
                    "source": "installed", "spec": label, "mcp_registered": False, "python_path": str(python),
                    "runtime_dir": rel, "wheel_sha256": wheel_sha if wheel else "",
                    "launcher_managed": True, "launcher_sha256": launcher_sha,
                }
                self._save_manifest(runtime_rec=runtime_rec, bootstrap_rec=bootstrap_rec)

                ok, _, detail = probe_mcp(launcher, python)
                if not ok:
                    raise SetupError(detail, "Inspect the launcher error and retry.", "mcp_probe")
                registration = register(args, launcher)
                launcher = registration.command
                self.add("mcp_registration", "ok",
                         f"'{SERVER_NAME}' {'registered' if registration.created else 'already registered'} "
                         f"in {host_config_path(args)}")
                bootstrap_rec.update(mcp_registered=True, launcher=str(launcher))
                skill_rec = self._skill_record(plan, launcher=launcher, registered=True,
                                               created=registration.created, managed=change.managed,
                                               cli_path=cli_path, version=checked["version"])
                self._save_manifest(runtime_rec=runtime_rec, bootstrap_rec=bootstrap_rec, skill_rec=skill_rec)
                self.add("manifest", "ok", f"recorded installation in {self.install_dir / 'manifest.json'}")
                if change.backup is not None and change.backup.exists():
                    shutil.rmtree(change.backup, ignore_errors=True)
        except Exception as exc:  # noqa: BLE001 - roll back runtime, launcher, pointer, manifest and Skill
            self._rollback(snap, registration, change, runtime_dir)
            step = exc.step if isinstance(exc, SetupError) else "bootstrap"
            detail = exc.reason if isinstance(exc, SetupError) else str(exc)
            fix = exc.fix if isinstance(exc, SetupError) else "Check the error and retry."
            self.add(step, "failed", detail, fix)
            return self.finish("failed", detection)

        if not args.json:
            print("\nOpen a new host session to pick up the registered MCP server.")
        return self.finish("ok", detection, {
            "version": checked["version"], "cli_path": str(cli_path), "launcher": str(launcher),
            "mcp_registered": True, "requires_new_session": True, "runtime_dir": rel, "skill": skill_rec,
        })

    def uninstall(self) -> int:
        args = self.args
        install_dir = self.install_dir
        manifest = read_manifest(install_dir)
        if not manifest:
            self.add("uninstall", "failed", f"no installer-managed installation found in {install_dir}",
                     "Only installations recorded in manifest.json can be uninstalled.")
            return self.finish("failed")

        records = skill_installations(manifest)
        selection = {"host": args.host, "scope": args.scope,
                     "target": str(skill_target(args)), "config_path": str(host_config_path(args))}
        selected = next((r for r in records if skill_key(r) == skill_key(selection)), None)
        if selected is None and len(records) == 1:
            selected = records[0]
        bootstrap = manifest.get("bootstrap") if isinstance(manifest.get("bootstrap"), dict) else {}
        runtime = manifest.get("runtime") if isinstance(manifest.get("runtime"), dict) else {}
        if selected is None and (records or not (bootstrap or runtime)):
            self.add("uninstall", "failed", "no matching Skill installation record",
                     "Pass the original --host, --scope and --project-dir/--config-dir.")
            return self.finish("failed")

        # Validate the Skill directory before changing anything.
        skill_path: Path | None = None
        skill_action = "none"
        if selected is not None:
            raw_target = selected.get("target")
            if not isinstance(raw_target, str) or not Path(raw_target).is_absolute():
                self.add("uninstall", "failed", "manifest Skill target is missing or not absolute")
                return self.finish("failed")
            skill_path = Path(raw_target)
            if selected.get("managed"):
                if os.path.lexists(skill_path):
                    if skill_path.is_symlink() or not skill_path.is_dir():
                        self.add("uninstall", "failed", f"{skill_path} is not a regular directory; refusing to delete it")
                        return self.finish("failed")
                    if tree_hash(skill_path) != selected.get("tree_hash"):
                        self.add("uninstall", "failed", f"{skill_path} was modified after installation; refusing to delete it",
                                 "Back up or remove your changes manually before uninstalling.")
                        return self.finish("failed")
                    skill_action = "remove"
                else:
                    skill_action = "absent"
            else:
                skill_action = "preserve_unmanaged"

        # Locate the managed MCP registration.
        rec = selected if selected is not None else bootstrap
        mcp_managed = bool(rec.get("mcp_managed", rec.get("registered", False)) if selected is not None
                           else rec.get("mcp_registered", False))
        cfg_path = Path(rec["config_path"]) if isinstance(rec.get("config_path"), str) and rec.get("config_path") else None
        launcher_path = Path(rec["launcher"]) if isinstance(rec.get("launcher"), str) and rec.get("launcher") else None
        reg_args: SimpleNamespace | None = None
        if mcp_managed:
            host = rec.get("host", args.host)
            scope = rec.get("scope", args.scope)
            if not cfg_path or not launcher_path:
                self.add("uninstall", "failed", "manifest has incomplete MCP registration details")
                return self.finish("failed")
            cfg_dir = str(cfg_path.parent) if host == "codex" else (rec.get("config_dir") or (str(cfg_path.parent) if scope == "user" else None))
            proj_dir = rec.get("project_dir") or (str(cfg_path.parent.parent if host == "codex" else cfg_path.parent) if scope == "project" else None)
            reg_args = _host_args(host, scope, proj_dir, cfg_dir)
            if host_config_path(reg_args) != cfg_path:
                self.add("uninstall", "failed", f"registration location changed from {cfg_path}")
                return self.finish("failed")

        # Decide whether runtime/launcher/pointer can be removed.
        remaining = [r for r in records if selected is None or skill_key(r) != skill_key(selected)]
        preserve_reasons = []
        if remaining:
            preserve_reasons.append(f"{len(remaining)} other Skill installation(s) remain")
        if selected is not None and not mcp_managed and selected.get("registered") and launcher_path and is_within(launcher_path, install_dir):
            preserve_reasons.append("an unmanaged MCP registration still references the launcher")

        runtimes_root = install_dir / "runtimes"
        rt_rel = runtime.get("runtime_dir", "")
        rt_path = safe_managed_path(runtimes_root, Path(rt_rel).name if rt_rel.startswith("runtimes/") else rt_rel) if rt_rel else None
        if runtime:
            if preserve_reasons:
                rt_action = "shared"
            elif rt_path is None or rt_path.parent != runtimes_root:
                rt_action = "unsafe"
            elif not os.path.lexists(rt_path):
                rt_action = "absent"
            elif rt_path.is_symlink() or not rt_path.is_dir():
                rt_action = "unsafe"
            else:
                rt_action = "remove"
        else:
            rt_action = "none"

        managed_launcher = install_dir / LAUNCHER_NAME
        launcher_rec = runtime.get("launcher") or bootstrap.get("launcher") or ""
        launcher_owned = bool(launcher_rec) and Path(launcher_rec) == managed_launcher and (
            runtime.get("launcher_managed", True) if runtime else bootstrap.get("launcher_managed", False)
        )
        expected_sha = str(runtime.get("launcher_sha256") or bootstrap.get("launcher_sha256") or "")
        if not launcher_owned:
            launcher_action = "skip"
        elif rt_action in ("shared", "unsafe"):
            launcher_action = "preserved"
        elif not os.path.lexists(managed_launcher):
            launcher_action = "absent"
        elif managed_launcher.is_symlink() or not managed_launcher.is_file():
            launcher_action = "unsafe"
        elif expected_sha and file_sha256(managed_launcher) != expected_sha:
            launcher_action = "changed"
        else:
            launcher_action = "remove"

        ptr = pointer_path(install_dir)
        if not runtime:
            ptr_action = "none"
        elif rt_action in ("shared", "unsafe"):
            ptr_action = "preserved"
        elif not os.path.lexists(ptr):
            ptr_action = "absent"
        elif ptr.is_symlink() or not ptr.is_file():
            ptr_action = "unsafe"
        elif read_pointer(install_dir) != rt_rel:
            ptr_action = "changed"
        else:
            ptr_action = "remove"

        manifest_after = dict(manifest)
        if selected is not None:
            remove_skill_record(manifest_after, selected)
        if not preserve_reasons:
            manifest_after.pop("runtime", None)
            manifest_after.pop("bootstrap", None)
        manifest_will_remove = not any(manifest_after.get(k) for k in ("runtime", "bootstrap", "skill", "skill_installations"))

        dry = args.dry_run
        verb = "would remove" if dry else "removed"
        status_act = "dry_run" if dry else "ok"

        mcp_removed = False
        if mcp_managed and reg_args and launcher_path and cfg_path:
            if not cfg_path.exists():
                self.add("mcp_remove", "skipped", f"config file already absent: {cfg_path}")
            elif dry:
                self.add("mcp_remove", "dry_run", f"would remove '{SERVER_NAME}' from {cfg_path}")
            else:
                try:
                    mcp_removed = unregister(reg_args, launcher_path)
                except (RegistrationError, OSError, ValueError, subprocess.SubprocessError) as exc:
                    self.add("mcp_remove", "failed", str(exc))
                    return self.finish("failed")
                self.add("mcp_remove", "ok" if mcp_removed else "skipped",
                         f"removed '{SERVER_NAME}' from {cfg_path}" if mcp_removed
                         else f"'{SERVER_NAME}' was not present in {cfg_path}")
        else:
            self.add("mcp_remove", "skipped", "no installer-managed MCP registration recorded")

        skill_removed = False
        if skill_action == "remove" and skill_path is not None:
            if not dry:
                try:
                    shutil.rmtree(skill_path)
                    skill_removed = True
                except OSError as exc:
                    self.add("skill_files", "failed", str(exc))
                    return self.finish("failed", None, {"requires_new_session": mcp_removed})
            self.add("skill_files", status_act, f"{verb} Skill at {skill_path}")
        elif skill_action == "absent":
            self.add("skill_files", "skipped", f"Skill already absent: {skill_path}")
        elif skill_action == "preserve_unmanaged":
            self.add("skill_files", "skipped", f"Skill at {skill_path} is not managed; leaving it")
        else:
            self.add("skill_files", "skipped", "no managed Skill record")

        runtime_removed = False
        if rt_action == "remove" and rt_path is not None:
            if not dry:
                try:
                    shutil.rmtree(rt_path)
                    with contextlib.suppress(OSError):
                        runtimes_root.rmdir()
                    runtime_removed = True
                except OSError as exc:
                    self.add("runtime", "failed", str(exc))
                    return self.finish("failed", None, {"requires_new_session": mcp_removed})
            self.add("runtime", status_act, f"{verb} managed runtime {rt_path}")
        elif rt_action == "shared":
            self.add("runtime", "skipped", f"preserving runtime: {'; '.join(preserve_reasons)}")
        elif rt_action in ("absent", "unsafe"):
            self.add("runtime", "skipped", f"runtime {rt_action}: {rt_rel}")

        launcher_removed = False
        if launcher_action == "remove":
            if not dry:
                managed_launcher.unlink()
                launcher_removed = True
            self.add("launcher", status_act, f"{verb} launcher {managed_launcher}")
        elif launcher_action != "skip":
            self.add("launcher", "skipped", f"launcher {launcher_action}: {managed_launcher}")

        ptr_removed = False
        if ptr_action == "remove":
            if not dry:
                ptr.unlink()
                ptr_removed = True
            self.add("pointer", status_act, f"{verb} pointer {ptr}")
        elif ptr_action != "none":
            self.add("pointer", "skipped", f"pointer {ptr_action}: {ptr}")

        manifest_file = install_dir / "manifest.json"
        manifest_removed = False
        if dry:
            self.add("manifest", "dry_run", f"{'would remove' if manifest_will_remove else 'would update'} {manifest_file}")
        else:
            try:
                if manifest_will_remove:
                    if manifest_file.exists():
                        manifest_file.unlink()
                        manifest_removed = True
                    self.add("manifest", "ok", f"removed {manifest_file}")
                else:
                    write_manifest(install_dir, manifest_after)
                    self.add("manifest", "ok", f"updated {manifest_file}")
            except OSError as exc:
                self.add("manifest", "failed", str(exc))
                return self.finish("failed", None, {"requires_new_session": mcp_removed})

        self.add("uninstall", status_act, f"{verb} managed entries for {args.host}/{args.scope} from {install_dir}")
        if not args.json and not dry and mcp_removed:
            print("\nOpen a new host session so it forgets the removed MCP server.")
        extra = {
            "version": (selected or {}).get("version") or runtime.get("version", "") or bootstrap.get("version", ""),
            "cli_path": (selected or {}).get("cli_path") or runtime.get("cli_path", "") or bootstrap.get("cli_path", ""),
            "launcher": (selected or {}).get("launcher") or bootstrap.get("launcher", "") or runtime.get("launcher", ""),
            "mcp_registered": False, "requires_new_session": bool(mcp_removed),
            "uninstalled": {
                "dry_run": dry, "skill_target": str(skill_path) if skill_path else "",
                "skill_removed": skill_removed, "mcp_unregistered": mcp_removed,
                "runtime_removed": runtime_removed, "runtime_dir": rt_rel,
                "launcher_removed": launcher_removed, "pointer_removed": ptr_removed,
                "manifest_removed": manifest_removed,
            },
        }
        if selected is not None:
            extra["skill"] = selected
        return self.finish("dry_run" if dry else "ok", None, extra)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def build_parser(metadata: dict | None = None) -> argparse.ArgumentParser:
    metadata = metadata or {}
    default_version = metadata.get("default_version") or DEFAULT_VERSION
    default_package = metadata.get("package") or DEFAULT_PACKAGE
    parser = argparse.ArgumentParser(
        prog="setup.py",
        description="Install the Lian runtime, copy the Lian Skill and register the lian-skill MCP server (Linux x86_64 only).",
    )
    parser.add_argument("--wheel", help="install from this local lian-analyzer Linux wheel instead of PyPI")
    parser.add_argument("--wheel-sha256", help="expected SHA-256 of --wheel")
    parser.add_argument("--version", default=None, help=f"exact package version (default: {default_version})")
    parser.add_argument("--package", default=default_package, help=f"PyPI package name (default: {default_package})")
    parser.add_argument("--install-dir", help="default: $LIAN_INSTALL_DIR or ~/.local/share/lian-to-skill")
    parser.add_argument("--host", default="claude-code", choices=list(SUPPORTED_HOSTS))
    parser.add_argument("--scope", choices=["user", "project"], default="user")
    parser.add_argument("--project-dir", help="project root for --scope project (default: current directory)")
    parser.add_argument("--config-dir", help="Claude config dir or Codex home override")
    parser.add_argument("--cli", help="explicit path to an existing lian CLI to prefer during detection")
    parser.add_argument("--detect", action="store_true", help="only report detected runtimes as JSON")
    parser.add_argument("--uninstall", action="store_true", help="remove managed MCP registration, unchanged Skill and runtime")
    parser.add_argument("--prune-runtimes", action="store_true", help="remove old managed runtimes except current/previous")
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
    install_dir = Path(args.install_dir or os.environ.get("LIAN_INSTALL_DIR") or base / "lian-to-skill").expanduser().resolve()
    return Bootstrap(args, metadata, install_dir).run()


if __name__ == "__main__":
    sys.exit(main())
