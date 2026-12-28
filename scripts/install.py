#!/usr/bin/env python3
"""Install the Lian engine, the Lian Skill, and the MCP registration.

Entry points (see install.sh / install-skill.sh / install-claude.sh):
    install.py engine  ...   install the engine, dependencies, parser check and MCP launcher
    install.py skill   ...   copy the Skill and register the MCP server with a coding agent
    install.py all     ...   engine, then skill

All output is human-readable by default. With --json, stdout carries exactly one JSON object
with the same steps; progress and subprocess logs go to stderr.
"""
from __future__ import annotations

import argparse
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
from types import SimpleNamespace
from pathlib import Path

SCHEMA_VERSION = 1
INSTALLER_VERSION = "0.1.0"
DEFAULT_ENGINE_URL = "https://gitee.com/fdu-ssr/lian.git"
DEFAULT_PACKAGE = "lian-analyzer"
SKILL_NAME = "lian"

SCRIPT_DIR = Path(__file__).resolve().parent
LIAN_ROOT = SCRIPT_DIR.parent
MCP_DIR = LIAN_ROOT / "integrations" / "mcp"
SKILL_DIR = LIAN_ROOT / "skills" / SKILL_NAME
SKILL_SCRIPTS = SKILL_DIR / "scripts"
sys.path.insert(0, str(SKILL_SCRIPTS))
from host_registration import (  # noqa: E402
    LAUNCHER_NAME, LAUNCHER_TEXT, LEGACY_LAUNCHER_NAME, SERVER_NAME,
    RegistrationError, claude_config_dir, claude_executable, host_config_path, is_supported,
    inspect_registration, launcher_name, parser_filename, parser_path, platform_key, platform_label, preflight_wheel, register, unregister,
    venv_cli, venv_python as venv_python_path,
)
from runtime_detection import detect_runtime, python_for_cli, write_launcher  # noqa: E402
import runtime_layout as layout  # noqa: E402

PLATFORM_KEY = platform_key()

IGNORE_NAMES = {"__pycache__", ".DS_Store", ".git"}
ENGINE_PATHS = ("venv", "engine", "server/lian-mcp.py", "server/value_trace.py", LAUNCHER_NAME, "lian-src")


class InstallError(Exception):
    """A failure with a short reason and a concrete next step for the user."""

    def __init__(self, reason: str, fix: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.fix = fix


class Report:
    def __init__(self, command: str, json_mode: bool):
        self.command = command
        self.json_mode = json_mode
        self.steps: list[dict] = []
        self.install_dir: str = ""
        self.result: dict = {}
        self.next: list[str] = []

    def add(self, name: str, status: str, detail: str = "", fix: str = ""):
        step = {"name": name, "status": status, "detail": detail}
        if fix:
            step["fix"] = fix
        self.steps.append(step)
        if not self.json_mode:
            line = f"[{status}] {name}"
            if detail:
                line += f": {detail}"
            print(line, flush=True)
            if fix:
                print(f"       fix: {fix}", flush=True)

    def overall(self, dry_run: bool) -> str:
        statuses = [s["status"] for s in self.steps]
        if any(status in ("failed", "disabled", "conflict") for status in statuses):
            return "failed"
        if "incomplete" in statuses:
            return "incomplete"
        if dry_run:
            return "dry_run"
        return "ok"

    def emit(self, dry_run: bool) -> int:
        status = self.overall(dry_run)
        payload = {
            "schema_version": SCHEMA_VERSION,
            "command": self.command,
            "status": status,
            "install_dir": self.install_dir,
            "steps": self.steps,
            "result": self.result,
            "next": self.next,
        }
        if self.json_mode:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"\nLian installer: {status}")
            for item in self.next:
                print(f"  next: {item}")
        return 1 if status == "failed" else 0


def log_stream(report: Report):
    return sys.stderr if report.json_mode else sys.stdout


def run(cmd: list[str], report: Report, cwd: Path | None = None, env: dict | None = None,
        capture: bool = False, timeout: int | None = None) -> subprocess.CompletedProcess:
    if capture:
        return subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    stream = log_stream(report)
    return subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, stdout=stream, stderr=stream,
                          timeout=timeout)


def default_install_dir() -> Path:
    if os.environ.get("LIAN_INSTALL_DIR"):
        return Path(os.environ["LIAN_INSTALL_DIR"]).expanduser().resolve()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "share"
    return (base / "lian-to-skill").resolve()


def read_json(path: Path) -> dict:
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def write_json_atomic(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    os.replace(tmp, path)


def tree_hash(root: Path) -> str:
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


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def engine_fingerprint(path: Path) -> str:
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
    saved = read_json(install_dir / "manifest.json").get("engine", {}).get("file_hashes", {})
    owned = set()
    for rel in ENGINE_PATHS:
        path = install_dir / rel
        if path.is_symlink() or (rel.startswith("server/") and path.parent.is_symlink()):
            continue
        if (rel in saved and engine_fingerprint(path) == saved[rel]) or (
            include_missing and not path.exists()
        ):
            owned.add(rel)
    return owned


def record_engine(install_dir: Path, report: Report, info: dict, owned: set[str]):
    hashes = {rel: engine_fingerprint(install_dir / rel) for rel in ENGINE_PATHS
              if rel in owned and (install_dir / rel).exists()}
    update_manifest(install_dir, "engine", {**info, "file_hashes": hashes}, list(hashes))
    report.add("manifest", "ok", f"recorded installation in {install_dir / 'manifest.json'}")


def engine_version(engine_dir: Path) -> str:
    setup = engine_dir / "setup.py"
    if setup.is_file():
        match = re.search(r"version\s*=\s*['\"]([^'\"]+)['\"]", setup.read_text(encoding="utf-8", errors="replace"))
        if match:
            return match.group(1)
    return "unknown"


def engine_commit(engine_dir: Path) -> str:
    try:
        result = subprocess.run(["git", "-C", str(engine_dir), "rev-parse", "HEAD"],
                                text=True, capture_output=True, timeout=10)
        return result.stdout.strip() if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def engine_looks_valid(path: Path) -> bool:
    return (path / "src" / "lian" / "main.py").is_file()


def check_engine_compatibility(engine_dir: Path):
    package = engine_dir / "src" / "lian"
    if not ((package / "entry.py").is_file() and (package / "agent" / "mcp_server.py").is_file()):
        raise InstallError(
            f"Lian checkout {engine_dir} does not include the native MCP runtime",
            "Use a Lian checkout or wheel that includes the native MCP runtime.")


# ---------------------------------------------------------------------------
# engine
# ---------------------------------------------------------------------------

def check_platform(report: Report, dry_run: bool) -> bool:
    if is_supported():
        report.add("platform", "ok", f"{platform_label()}; parser platform {PLATFORM_KEY}")
        return True
    report.add("platform", "failed", f"unsupported platform: {platform.system()} {platform.machine()}",
               "Use a supported platform (linux_x86_64 WSL/Linux or windows_x86_64 native) with a matching wheel.")
    return False


def check_python(report: Report, dry_run: bool) -> bool:
    if sys.version_info < (3, 10):
        report.add("python", "failed", f"Python {platform.python_version()} is too old",
                   "Install Python 3.10 or newer and rerun.")
        return False
    probe = run([sys.executable, "-m", "venv", "--help"], report, capture=True)
    if probe.returncode != 0:
        report.add("python", "failed", f"Python {platform.python_version()}; venv module unavailable",
                   "Install the python3-venv package for your distribution and rerun.")
        return False
    report.add("python", "ok", f"Python {platform.python_version()} with venv")
    return True


def resolve_engine(args, install_dir: Path, report: Report, dry_run: bool) -> dict:
    """Return info about the engine to use. Fetches a pinned checkout when needed."""
    explicit = args.engine_dir or os.environ.get("LIAN_ENGINE_DIR")
    checkout = Path(explicit).expanduser().resolve() if explicit else LIAN_ROOT
    if args.source in ("auto", "local"):
        if engine_looks_valid(checkout) and (explicit or (checkout / "src/lian/entry.py").is_file()):
            commit = engine_commit(checkout)
            report.add("engine_source", "ok",
                       f"local checkout {checkout}" + (f" @ {commit[:12]}" if commit else ""))
            return {"source": "local", "dir": str(checkout), "commit": commit, "managed": False}
        if args.source == "local" or explicit:
            raise InstallError(
                f"no Lian checkout with src/lian/main.py at {checkout}",
                "Pass --engine-dir /path/to/lian (or set LIAN_ENGINE_DIR), or use --source git.")
    if not args.commit:
        raise InstallError("no compatible local engine or release wheel was supplied",
                           "Build a Skill wheel with scripts/build_wheels.py and pass --wheel PATH, "
                           "or provide a compatible --engine-dir PATH. For Git, pass --commit with a verified "
                           "compatible engine revision.")
    commit = args.commit
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise InstallError("--commit must be a full Git commit hash", "Pass a verified compatible engine revision.")
    engine_dir = install_dir / "engine"
    if engine_looks_valid(engine_dir):
        found = engine_commit(engine_dir)
        if found == commit:
            report.add("engine_source", "ok", f"{engine_dir} @ {commit[:12]} (reused)")
            return {"source": "git", "dir": str(engine_dir), "commit": found, "managed": True}
        raise InstallError(
            f"{engine_dir} is at {found or 'an unknown revision'}, expected {commit}",
            "Remove that directory (or point --install-dir elsewhere) and rerun, "
            "or pass --engine-dir to use a local checkout.")
    if dry_run:
        report.add("engine_source", "dry_run", f"would fetch {DEFAULT_ENGINE_URL} @ {commit[:12]} into {engine_dir}")
        return {"source": "git", "dir": str(engine_dir), "commit": commit, "managed": True}
    install_dir.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="engine.", dir=str(install_dir)))
    try:
        steps = [
            ["git", "-C", str(staging), "init", "--quiet"],
            ["git", "-C", str(staging), "fetch", "--quiet", "--depth", "1", DEFAULT_ENGINE_URL, commit],
            ["git", "-C", str(staging), "checkout", "--quiet", "--detach", "FETCH_HEAD"],
        ]
        for cmd in steps:
            result = run(cmd, report, capture=True, timeout=300)
            if result.returncode != 0:
                raise InstallError(f"could not fetch Lian revision {commit[:12]} from {DEFAULT_ENGINE_URL}",
                                   "Check network access, or pass --engine-dir to a local checkout.")
        check_engine_compatibility(staging)
        os.rename(staging, engine_dir)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    found = engine_commit(engine_dir)
    if found != commit:
        raise InstallError(f"fetched revision {found or 'unknown'} does not match {commit}",
                           "Remove the engine directory and retry with a reachable revision.")
    report.add("engine_source", "ok", f"fetched {engine_dir} @ {commit[:12]}")
    return {"source": "git", "dir": str(engine_dir), "commit": found, "managed": True}


def check_parser(engine_dir: Path, report: Report, dry_run: bool):
    candidates = [
        parser_path(engine_dir / "src" / "lian" / "lib", "python"),  # packaged layout
        parser_path(engine_dir / "lib", "python"),                    # older source layout
    ]
    for parser in candidates:
        if parser.is_file():
            report.add("parser", "ok", f"{parser} ({parser.stat().st_size} bytes)")
            return
    raise InstallError(
        f"Python parser is missing: {candidates[0]}",
        f"Use a checkout that ships the {platform_label()} Python parser, or build parsers with "
        "scripts/build_parsers.py from the Lian repository.")


def ensure_venv(install_dir: Path, report: Report, dry_run: bool) -> Path:
    venv = install_dir / "venv"
    python = venv_python_path(venv)
    if venv.is_symlink():
        raise InstallError(f"{venv} is a symbolic link", "Use a fresh --install-dir.")
    if python.exists():
        report.add("venv", "ok", f"reuse {venv}")
        return python
    if dry_run:
        report.add("venv", "dry_run", f"would create {venv}")
        return python
    install_dir.mkdir(parents=True, exist_ok=True)
    result = run([sys.executable, "-m", "venv", str(venv)], report, capture=True)
    if result.returncode != 0 or not python.exists():
        raise InstallError("could not create the virtual environment",
                           "Install pyvenv/python3-venv support and make sure the install directory is writable.")
    report.add("venv", "ok", f"created {venv}")
    return python


def install_dependencies(python: Path, engine_dir: Path, report: Report, dry_run: bool, skip: bool):
    mcp_requirements = MCP_DIR / "requirements.txt"
    engine_requirements = engine_dir / "requirements.txt"
    if skip:
        report.add("dependencies", "skipped", "--skip-dependencies was given")
        return
    if dry_run:
        report.add("dependencies", "dry_run", "would pip install engine and MCP requirements")
        return
    cmd = [str(python), "-m", "pip", "install", "--disable-pip-version-check",
           "-r", str(engine_requirements)]
    if mcp_requirements.is_file():
        cmd += ["-r", str(mcp_requirements)]
    result = run(cmd, report, timeout=1800)
    if result.returncode != 0:
        raise InstallError("pip could not install the Python dependencies",
                           "Check network access / PIP_INDEX_URL, then rerun the same command.")
    report.add("dependencies", "ok", "engine and MCP requirements installed")


def parser_smoke(python: Path, engine_dir: Path, report: Report, dry_run: bool):
    if dry_run:
        report.add("parser_smoke", "dry_run", "would parse a two-line Python sample")
        return
    run_parser_smoke(python, [python, engine_dir / "src" / "lian" / "main.py"], engine_dir, report)


LEGACY_REPO_LAUNCHER = """#!/usr/bin/env bash
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
IFS= read -r LIAN_SRC < "$directory/lian-src"
export LIAN_SRC LIAN_WORKSPACE="$directory/workspace"
exec "$directory/venv/bin/python" "$directory/server/lian-mcp.py"
"""


def install_server_files(install_dir: Path, lian_src: Path, report: Report, dry_run: bool, owned: set[str]):
    sources = {"server/lian-mcp.py": MCP_DIR / "lian-mcp.py", "server/value_trace.py": MCP_DIR / "value_trace.py"}
    for src in sources.values():
        if not src.is_file():
            raise InstallError(f"missing MCP server file: {src}",
                               "Run the installer from a complete Lian checkout or use the bundled installer.")
    targets = {rel: src.read_bytes() for rel, src in sources.items()}
    targets[LAUNCHER_NAME] = LAUNCHER_TEXT.encode()
    targets["lian-src"] = (str(lian_src) + "\n").encode()
    if dry_run:
        for rel in list(targets) + ["manifest.json"]:
            report.add("write_files", "dry_run", f"would write {install_dir / rel}")
        return
    if (install_dir / "server").is_symlink():
        raise InstallError("server directory is a symbolic link", "Use a fresh --install-dir.")
    for rel, content in targets.items():
        destination = install_dir / rel
        if destination.is_symlink() or (destination.exists() and not destination.is_file()):
            raise InstallError(f"unexpected file type at {destination}", "Use a fresh --install-dir.")
        if destination.exists() and rel not in owned:
            existing = destination.read_bytes()
            if existing == content:
                continue
            if rel != LAUNCHER_NAME or existing.replace(b"\r\n", b"\n") != LEGACY_REPO_LAUNCHER.encode():
                raise InstallError(f"{destination} is pre-existing or modified", "Keep that file and use a fresh --install-dir.")
    for rel, content in targets.items():
        destination = install_dir / rel
        if destination.exists() and destination.read_bytes() == content:
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)
        if rel == LAUNCHER_NAME:
            destination.chmod(0o755)
    report.add("write_files", "ok", f"server files, launcher and lian-src under {install_dir}")


def run_parser_smoke(python: Path, command: list, cwd: Path | None, report: Report):
    """Run a minimal parse and fail unless the parser produced frontend output."""
    with tempfile.TemporaryDirectory(prefix="lian-parser-check-") as scratch:
        root = Path(scratch)
        sample = root / "check.py"
        sample.write_text("def check(value):\n    return value\n", encoding="utf-8")
        results = root / "lian_workspace"
        try:
            result = run([*command, "lang", "-l", "python", "--nomock", "--strict-parse-mode",
                          "-w", results, sample], report, cwd=cwd, capture=True, timeout=120)
        except subprocess.TimeoutExpired:
            raise InstallError("the parser smoke sample timed out after 120 seconds",
                               "Check the engine checkout and available memory, then rerun.")
        output = (result.stdout or "") + (result.stderr or "")
        frontend = results / "frontend"
        if result.returncode != 0 or "Failed to load AST parser" in output or not any(frontend.glob("*")):
            tail = "\n".join((output.splitlines() or ["(no output)"])[-12:])
            raise InstallError(f"Lian could not parse the Python smoke sample:\n{tail}",
                               "Verify the engine checkout and parser binary, then rerun.")
    report.add("parser_smoke", "ok", "parsed a minimal Python sample")


def skill_installations(manifest: dict) -> list[dict]:
    if "skill_installations" in manifest:
        return manifest["skill_installations"]
    return [manifest["skill"]] if manifest.get("skill") else []


def skill_key(record: dict) -> tuple:
    return tuple(record.get(key) for key in ("host", "scope", "target", "config_path"))


def update_manifest(install_dir: Path, section: str, data: dict, managed: list[str] | None = None,
                    remove_skill: dict | None = None):
    manifest_path = install_dir / "manifest.json"
    manifest = read_json(manifest_path)
    manifest["schema_version"] = SCHEMA_VERSION
    manifest["installer_version"] = INSTALLER_VERSION
    manifest["install_dir"] = str(install_dir)
    if section == "engine":
        manifest["engine"] = data
        manifest.setdefault("managed_files", {})["engine"] = managed
    else:
        record = data if data is not None else remove_skill
        records = [entry for entry in skill_installations(manifest) if skill_key(entry) != skill_key(record)]
        if data is not None:
            records.append(data)
        manifest["skill_installations"] = records
        if records:
            manifest["skill"] = records[-1]
        else:
            manifest.pop("skill", None)
        entries = []
        for item in records:
            host_scope = {"host": item["host"], "scope": item["scope"]}
            if item.get("managed"):
                entries.append({"kind": "skill", **host_scope, "path": item["target"]})
            if item.get("mcp_managed", item.get("registered", False)):
                entries.append({"kind": "mcp", **host_scope, "name": SERVER_NAME, "command": item["launcher"]})
        manifest["managed_entries"] = entries
    write_json_atomic(manifest_path, manifest)


def do_engine_package(args, report: Report, install_dir: Path, owned: set[str]) -> bool:
    """Install Lian from a built wheel or a PyPI package into the installer-managed venv."""
    dry_run = args.dry_run
    if args.source == "wheel":
        if not args.wheel:
            report.add("engine_source", "failed", "--source wheel requires --wheel PATH",
                       "Build a wheel (for example `python -m build`) and pass --wheel <file.whl>.")
            return False
        wheel = Path(args.wheel).expanduser().resolve()
        if not wheel.is_file():
            report.add("engine_source", "failed", f"wheel not found: {wheel}",
                       "Check the --wheel path, or use --source local / --source git.")
            return False
        preflight = preflight_wheel(wheel, expected_sha256=getattr(args, "wheel_sha256", None))
        if not preflight["ok"]:
            name = "wheel_checksum" if preflight["reasons"] == ["checksum_mismatch"] else "wheel_preflight"
            report.add(name, "failed", preflight["detail"], preflight["fix"])
            return False
        if getattr(args, "wheel_sha256", None):
            report.add("wheel_checksum", "ok", f"sha256 {preflight['sha256']}")
        report.add("wheel_preflight", "ok", preflight["detail"])
        spec = str(wheel)
        label = f"wheel {wheel.name}"
    else:
        version = getattr(args, "package_version", None)
        spec = args.package + (f"=={version}" if version else "")
        label = f"PyPI package {spec}"
    report.add("engine_source", "dry_run" if dry_run else "ok",
               f"{'would install' if dry_run else 'install'} {label}")
    if dry_run:
        report.add("venv", "dry_run", "would create or reuse the virtual environment")
        report.add("dependencies", "dry_run", f"would pip install {spec}")
        report.add("parser_smoke", "dry_run", "would parse a two-line Python sample with the installed package")
        report.add("write_files", "dry_run", f"would write server files, launcher and lian-src under {install_dir}")
        report.result["engine"] = {"source": args.source, "ready": True, "planned": True,
                                   "launcher": str(install_dir / LAUNCHER_NAME)}
        return True
    python = ensure_venv(install_dir, report, dry_run)
    pip_cmd = [str(python), "-m", "pip", "install", "--disable-pip-version-check", spec]
    mcp_requirements = MCP_DIR / "requirements.txt"
    if mcp_requirements.is_file():
        pip_cmd += ["-r", str(mcp_requirements)]
    result = run(pip_cmd, report, timeout=1800)
    if result.returncode != 0:
        report.add("dependencies", "failed", f"pip could not install {label}",
                   "Check the wheel path, network access or package name, "
                   "or use --source local / --source git.")
        return False
    report.add("dependencies", "ok", f"installed {label} and MCP requirements into {install_dir / 'venv'}")
    inspect = run([str(python), "-c",
                   "import json, os, importlib.metadata as m, lian; "
                   "print(json.dumps({'package_dir': os.path.dirname(lian.__file__), "
                   "'version': m.version('lian-analyzer')}))"],
                  report, capture=True, timeout=60)
    if inspect.returncode != 0:
        tail = ((inspect.stderr or "") + (inspect.stdout or "")).strip().splitlines()[-5:]
        report.add("engine", "failed", "the installed package could not be imported:\n" + "\n".join(tail),
                   "Check that the wheel matches this Python version and platform.")
        return False
    data = json.loads(inspect.stdout.strip().splitlines()[-1])
    package_dir = Path(data["package_dir"])
    site_packages = package_dir.parent
    parser = parser_path(package_dir / "lib", "python")
    if not parser.is_file():
        report.add("parser", "failed", f"Python parser is missing: {parser}",
                   f"The wheel does not contain the {platform_label()} Python parser; use a matching wheel.")
        return False
    report.add("parser", "ok", f"{parser} ({parser.stat().st_size} bytes)")
    try:
        run_parser_smoke(python, [python, "-m", "lian.main"], None, report)
        install_server_files(install_dir, site_packages, report, dry_run, owned)
        probe_mcp(report, install_dir / LAUNCHER_NAME, python, False, dry_run)
    except InstallError as error:
        report.add("engine", "failed", error.reason, error.fix)
        return False
    engine_info = {
        "source": args.source, "dir": str(package_dir), "version": data["version"],
        "commit": "", "lian_src": str(site_packages), "launcher": str(install_dir / LAUNCHER_NAME),
        "package": wheel.name if args.source == "wheel" else spec,
    }
    report.result["engine"] = engine_info
    record_engine(install_dir, report, {**engine_info, "managed_dir": False}, owned - {"engine"})
    report.result["engine"]["ready"] = True
    return True


def manifest_has_engine(install_dir: Path) -> bool:
    return bool(read_json(install_dir / "manifest.json").get("engine"))


def do_engine(args, report: Report) -> bool:
    install_dir = Path(args.install_dir).expanduser().resolve() if args.install_dir else default_install_dir()
    report.install_dir = str(install_dir)
    dry_run = args.dry_run
    if args.uninstall:
        return uninstall_engine(args, report, install_dir)
    if not check_platform(report, dry_run) or not check_python(report, dry_run):
        return False
    try:
        owned = set(ENGINE_PATHS) if dry_run else engine_ownership(install_dir, include_missing=True)
        if args.source == "auto" and args.wheel:
            args.source = "wheel"
        if args.source in ("wheel", "pypi"):
            return do_engine_package(args, report, install_dir, owned)
        if args.source == "auto" and not (args.engine_dir or os.environ.get("LIAN_ENGINE_DIR")):
            detection = detect_runtime(
                skill_dir=SKILL_DIR, install_dir=install_dir,
                host=getattr(args, "host", "claude-code"), scope=getattr(args, "scope", "user"),
                project_dir=getattr(args, "project_dir", None), config_dir=getattr(args, "config_dir", None))
            if detection["runtime"] == "compatible" and detection["selected"]:
                selected = detection["selected"]
                cli_path = Path(selected["cli_path"])
                launcher = Path(selected["launcher"]) if selected.get("launcher") else install_dir / LAUNCHER_NAME
                if not dry_run and not launcher.is_file():
                    launcher = write_launcher(install_dir, cli_path)
                report.add("runtime_detection", "ok",
                           f"compatible Lian {selected['version']} at {cli_path} ({selected['source']})")
                report.add("engine_source", "dry_run" if dry_run else "ok",
                           f"{'would reuse' if dry_run else 'reused'} Lian {selected['version']} at {cli_path} "
                           f"({selected['source']})")
                report.result["engine"] = {
                    "source": selected["source"], "dir": str(cli_path.parent),
                    "version": selected["version"], "commit": "", "lian_src": "",
                    "cli_path": str(cli_path), "launcher": str(launcher), "reused": True,
                }
                report.result["engine"]["ready"] = True
                if not dry_run and not manifest_has_engine(install_dir):
                    update_manifest(install_dir, "engine", {
                        **report.result["engine"], "managed_dir": False,
                    }, [])
                    report.add("manifest", "ok", f"recorded reused runtime in {install_dir / 'manifest.json'}")
                return True
            report.add("runtime_detection", "info",
                       f"{detection['runtime']}: {detection.get('reason') or 'no compatible runtime'}")
        info = resolve_engine(args, install_dir, report, dry_run)
    except (InstallError, OSError) as error:
        if isinstance(error, OSError):
            error = InstallError(str(error), "Check the install directory and retry.")
        report.add("engine_source", "failed", error.reason, error.fix)
        return False
    engine_dir = Path(info["dir"])
    planned_checkout = dry_run and info["source"] == "git" and not engine_dir.exists()
    try:
        if planned_checkout:
            report.add("parser", "dry_run", "would check the native MCP runtime and Python parser after checkout")
        else:
            check_engine_compatibility(engine_dir)
            check_parser(engine_dir, report, dry_run)
    except InstallError as error:
        report.add("parser", "failed", error.reason, error.fix)
        return False
    try:
        python = ensure_venv(install_dir, report, dry_run)
        install_dependencies(python, engine_dir, report, dry_run, args.skip_dependencies)
        parser_smoke(python, engine_dir, report, dry_run)
        install_server_files(install_dir, engine_dir / "src", report, dry_run, owned)
        probe_mcp(report, install_dir / LAUNCHER_NAME, python, args.skip_dependencies, dry_run)
    except InstallError as error:
        report.add("engine", "failed", error.reason, error.fix)
        return False
    report.result["engine"] = {
        "source": info["source"], "dir": str(engine_dir), "version": engine_version(engine_dir),
        "commit": info["commit"], "lian_src": str(engine_dir / "src"),
        "launcher": str(install_dir / LAUNCHER_NAME),
    }
    if not dry_run:
        if not info["managed"]:
            owned.discard("engine")
        record_engine(install_dir, report, {**report.result["engine"], "managed_dir": info["managed"]}, owned)
    report.result["engine"]["ready"] = True
    return True


def uninstall_engine(args, report: Report, install_dir: Path) -> bool:
    manifest_path = install_dir / "manifest.json"
    manifest = read_json(manifest_path)
    engine = manifest.get("engine")
    if not engine:
        report.add("uninstall", "failed", f"no installer-managed engine found in {install_dir}",
                   "Nothing was removed. Only installations recorded in manifest.json can be uninstalled.")
        return False
    managed = set(manifest.get("managed_files", {}).get("engine", []))
    owned = engine_ownership(install_dir, include_missing=False)
    paths = [install_dir / rel for rel in ENGINE_PATHS if rel in managed and rel in owned]
    for rel in sorted(managed - owned):
        path = install_dir / rel
        if rel not in ENGINE_PATHS or os.path.lexists(path):
            report.add("uninstall", "skipped", f"preserved {rel}; ownership or integrity could not be verified")
    if args.dry_run:
        for path in paths:
            report.add("uninstall", "dry_run", f"would remove {path}")
        return True
    for path in paths:
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()
    if manifest.get("skill") or manifest.get("bootstrap") or manifest.get("skill_installations"):
        manifest.pop("engine", None)
        manifest.pop("managed_files", None)
        write_json_atomic(manifest_path, manifest)
    elif manifest_path.exists():
        manifest_path.unlink()
    report.add("uninstall", "ok", f"removed engine files from {install_dir}")
    report.next.append("The MCP registration may still point at the removed launcher; "
                       "run install-skill.sh --uninstall first when removing everything.")
    return True


# ---------------------------------------------------------------------------
# skill
# ---------------------------------------------------------------------------

def validate_skill_dir(skill_dir: Path, report: Report):
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        raise InstallError(f"SKILL.md not found in {skill_dir}",
                           "Point --skill-source at the skills/lian directory of the Lian checkout.")
    text = skill_md.read_text(encoding="utf-8")
    match = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not match:
        raise InstallError(f"{skill_md} has no YAML frontmatter",
                           "Add name and description between --- markers.")
    front = match.group(1)
    if not re.search(r"^name:\s*['\"]?lian['\"]?\s*$", front, re.M):
        raise InstallError(f"{skill_md} frontmatter name must be 'lian'",
                           "Set the name field to lian.")
    if not re.search(r"^description:\s*\S", front, re.M):
        raise InstallError(f"{skill_md} frontmatter has no description",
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
        raise InstallError("Skill validation failed:\n  " + "\n  ".join(problems),
                           "Fix the listed links so the Skill works when copied on its own.")


SUPPORTED_HOSTS = ("claude-code", "codex")


def project_dir_for(args) -> Path:
    return Path(args.project_dir).expanduser().resolve() if args.project_dir else Path.cwd().resolve()


def skill_target(args) -> Path:
    if args.host == "codex":
        if args.scope == "user":
            return (Path.home() / ".agents" / "skills" / SKILL_NAME).resolve()
        return (project_dir_for(args) / ".agents" / "skills" / SKILL_NAME).resolve()
    if args.host != "claude-code":
        raise InstallError(f"unsupported host: {args.host}",
                           f"Supported hosts: {', '.join(SUPPORTED_HOSTS)}.")
    if args.scope == "user":
        config_dir = Path(args.config_dir).expanduser() if args.config_dir else \
            Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude")).expanduser()
        return (config_dir / "skills" / SKILL_NAME).resolve()
    return (project_dir_for(args) / ".claude" / "skills" / SKILL_NAME).resolve()


def copy_tree_atomic(src: Path, dst: Path):
    dst.parent.mkdir(parents=True, exist_ok=True)
    stage = dst.parent / f".{dst.name}.new-{os.getpid()}"
    backup = dst.parent / f".{dst.name}.old-{os.getpid()}"
    if stage.exists():
        shutil.rmtree(stage)
    shutil.copytree(src, stage, ignore=shutil.ignore_patterns(*IGNORE_NAMES))
    if dst.exists():
        os.rename(dst, backup)
    try:
        os.rename(stage, dst)
    except OSError:
        if backup.exists() and not dst.exists():
            os.rename(backup, dst)
        raise
    if backup.exists():
        shutil.rmtree(backup, ignore_errors=True)


def bootstrap_launcher(install_dir: Path, manifest: dict) -> Path | None:
    legacy = install_dir / LEGACY_LAUNCHER_NAME
    if manifest.get("bootstrap", {}).get("launcher") == str(legacy) and legacy.is_file():
        return legacy
    return None


def probe_mcp(report: Report, launcher: Path, python: Path, skip: bool, dry_run: bool):
    if dry_run:
        report.add("mcp_probe", "dry_run", "would start the MCP server and list its tools")
        return
    if skip:
        report.add("mcp_probe", "skipped", "--skip-dependencies was given")
        return
    probe = SKILL_SCRIPTS / "mcp_probe.py"
    try:
        result = run([str(python), str(probe), str(launcher)], report, capture=True, timeout=90)
    except subprocess.TimeoutExpired:
        raise InstallError("the MCP server did not answer the readiness probe within 90 seconds",
                           "Check the launcher output and the engine checkout, then rerun.")
    if result.returncode != 0:
        tail = "\n".join(((result.stderr or "") + (result.stdout or "")).strip().splitlines()[-12:])
        raise InstallError(f"the MCP readiness probe failed:\n{tail}",
                           "Fix the engine/MCP error above and rerun the same command.")
    try:
        tools = json.loads(result.stdout or "{}").get("tools", [])
    except json.JSONDecodeError:
        tools = []
    report.add("mcp_probe", "ok", f"MCP server answers; tools: {', '.join(tools)}")


def do_skill(args, report: Report) -> bool:
    install_dir = Path(args.install_dir).expanduser().resolve() if args.install_dir else default_install_dir()
    report.install_dir = str(install_dir)
    dry_run = args.dry_run
    if args.uninstall:
        return uninstall_skill(args, report, install_dir)
    skill_dir = Path(args.skill_source).expanduser().resolve() if args.skill_source else SKILL_DIR
    try:
        validate_skill_dir(skill_dir, report)
        report.add("skill_validation", "ok", f"{skill_dir} passes frontmatter and relative-link checks")
        source_hash = tree_hash(skill_dir)
        target = skill_target(args)
    except InstallError as error:
        report.add("skill_validation", "failed", error.reason, error.fix)
        return False

    config_dir = claude_config_dir(args) if args.host == "claude-code" else None
    metadata = {
        "host": args.host, "scope": args.scope, "target": str(target), "source": str(skill_dir),
        "tree_hash": source_hash, "config_path": str(host_config_path(args)),
        "config_dir": str(config_dir) if config_dir else None,
        "project_dir": str(project_dir_for(args)) if args.scope == "project" else None,
    }
    manifest = read_json(install_dir / "manifest.json")
    previous = next((item for item in skill_installations(manifest) if skill_key(item) == skill_key(metadata)), {})
    managed = previous.get("managed", False)
    if target.exists():
        current_hash = tree_hash(target)
        if current_hash == source_hash:
            report.add("skill_files", "ok", f"already installed at {target}")
        elif not managed or current_hash != previous.get("tree_hash"):
            report.add("skill_files", "failed", f"a different Lian Skill already exists at {target}",
                       "Keep that copy and choose a different project or scope.")
            return False
        elif dry_run:
            report.add("skill_files", "dry_run", f"would upgrade {target} to the current Skill")
        else:
            try:
                copy_tree_atomic(skill_dir, target)
            except OSError as error:
                report.add("skill_files", "failed", f"could not replace {target}: {error}",
                           "Check permissions and retry.")
                return False
            report.add("skill_files", "ok", f"upgraded {target}")
    elif dry_run:
        report.add("skill_files", "dry_run", f"would copy {skill_dir} -> {target}")
    else:
        try:
            copy_tree_atomic(skill_dir, target)
        except OSError as error:
            report.add("skill_files", "failed", f"could not copy the Skill to {target}: {error}",
                       "Check permissions on the target directory and rerun.")
            return False
        managed = True
        report.add("skill_files", "ok", f"copied {skill_dir} -> {target}")

    launcher = install_dir / LAUNCHER_NAME
    legacy = bootstrap_launcher(install_dir, manifest)
    if not launcher.is_file() and legacy:
        launcher, legacy = legacy, None
    managed_runtime = layout.current_runtime(install_dir)
    if managed_runtime and managed_runtime.get("launcher"):
        if not launcher.is_file():
            launcher = Path(managed_runtime["launcher"])
        if managed_runtime.get("python_path"):
            python_path = Path(managed_runtime["python_path"])
        else:
            python_path = venv_python_path(install_dir / "venv")
    else:
        python_path = venv_python_path(install_dir / "venv")
    detected = None
    if not launcher.is_file() and not legacy and not dry_run:
        detection = detect_runtime(skill_dir=skill_dir, install_dir=install_dir, host=args.host,
                                   scope=args.scope, project_dir=getattr(args, "project_dir", None),
                                   config_dir=getattr(args, "config_dir", None))
        if detection["runtime"] == "compatible" and detection["selected"]:
            detected = detection["selected"]
            cli_path = Path(detected["cli_path"])
            if detected.get("launcher") and Path(detected["launcher"]).is_file():
                launcher = Path(detected["launcher"])
            else:
                launcher = write_launcher(install_dir, cli_path)
            python_path = Path(python_for_cli(cli_path))
            metadata["cli_path"] = str(cli_path)
            metadata["version"] = detected.get("version")
            report.add("runtime_detection", "ok",
                       f"reused Lian {detected.get('version')} at {cli_path} ({detected.get('source')})")
    registered = created = False
    registration_state = inspect_registration(args, (launcher,) + ((legacy,) if legacy else ()))
    if registration_state.status == "disabled":
        report.add("mcp_registration", "disabled", registration_state.detail, registration_state.fix)
        return False
    if registration_state.status == "conflict":
        report.add("mcp_registration", "failed", registration_state.detail, registration_state.fix)
        return False
    if dry_run and (launcher.is_file() or report.result.get("engine", {}).get("ready")):
        report.add("mcp_registration", "dry_run", f"would register '{SERVER_NAME}' ({args.scope}) -> {launcher}")
        registered = True
    elif not launcher.is_file() or not python_path.is_file():
        report.add("mcp_registration", "incomplete", "engine launcher or Python environment is missing",
                   f"Install the engine first: bash {SCRIPT_DIR / 'install.sh'} --install-dir {install_dir}")
    elif not dry_run:
        try:
            if args.host == "claude-code":
                try:
                    claude_executable()
                except RegistrationError as error:
                    report.add("claude_cli", "failed", str(error),
                               "Install native Claude Code inside WSL and make it available on PATH.")
                    raise
            probe_mcp(report, launcher, python_path, args.skip_dependencies, False)
            if legacy and not args.skip_dependencies:
                try:
                    probe_mcp(report, legacy, python_path, False, False)
                except InstallError as error:
                    report.add("legacy_launcher", "skipped", error.reason)
                    legacy = None
            registration = register(args, launcher, legacy)
            launcher = registration.command
            created = registration.created
            registered = True
            detail = "registered" if created else "already registered"
            report.add("mcp_registration", "ok", f"'{SERVER_NAME}' {detail} in {metadata['config_path']} -> {launcher}")
            if created:
                report.result["requires_new_session"] = True
        except InstallError as error:
            report.add("mcp_probe", "failed", error.reason, error.fix)
        except (RegistrationError, OSError, subprocess.SubprocessError) as error:
            if not any(step["name"] == "claude_cli" and step["status"] == "failed" for step in report.steps):
                report.add("mcp_registration", "failed", str(error),
                           "Check the requested host configuration and rerun the same command.")

    metadata["launcher"] = str(launcher)
    report.result["skill"] = metadata
    if not dry_run:
        update_manifest(install_dir, "skill", {
            **metadata, "managed": managed, "registered": registered,
            "mcp_managed": created or previous.get("mcp_managed", previous.get("registered", False)),
        })
        report.add("manifest", "ok", f"recorded Skill installation in {install_dir / 'manifest.json'}")
    if registered and report.result.get("requires_new_session"):
        host = "Claude Code" if args.host == "claude-code" else "Codex"
        report.next.append(f"Open a new {host} session to pick up the registered MCP server.")
    return registered


def uninstall_skill(args, report: Report, install_dir: Path) -> bool:
    records = skill_installations(read_json(install_dir / "manifest.json"))
    selection = {"host": args.host, "scope": args.scope, "target": str(skill_target(args)),
                 "config_path": str(host_config_path(args))}
    skill = next((item for item in records if skill_key(item) == skill_key(selection)), None)
    if skill is None and len(records) == 1:
        skill = records[0]
    if skill is None:
        report.add("uninstall", "failed", "no matching Skill installation record",
                   "Pass the original --host, --scope and --project-dir/--config-dir.")
        return False
    target = Path(skill["target"])
    if skill.get("managed") and target.exists() and (target.is_symlink() or tree_hash(target) != skill["tree_hash"]):
        report.add("uninstall", "failed", f"{target} was changed after installation; refusing to delete it",
                   "Inspect that copy before uninstalling.")
        return False
    if args.dry_run:
        report.add("uninstall", "dry_run", f"would remove installer-owned entries recorded for {target}")
        return True
    if skill.get("mcp_managed", skill.get("registered", False)):
        config = Path(skill["config_path"])
        config_dir = skill.get("config_dir")
        if "config_dir" not in skill and skill["scope"] == "user":
            config_dir = str(config.parent)
        project = skill.get("project_dir")
        if not project and skill["scope"] == "project":
            project = str(config.parent.parent if skill["host"] == "codex" else config.parent)
        registered_args = SimpleNamespace(host=skill["host"], scope=skill["scope"], project_dir=project,
                                          config_dir=str(config.parent) if skill["host"] == "codex" else config_dir)
        try:
            if host_config_path(registered_args) != config:
                raise RegistrationError(f"registration location changed from {config}")
            removed = unregister(registered_args, Path(skill["launcher"]))
        except (RegistrationError, OSError, subprocess.SubprocessError) as error:
            report.add("mcp_remove", "failed", str(error), "Review the recorded configuration before retrying.")
            return False
        report.add("mcp_remove", "ok" if removed else "skipped", f"checked installer-owned MCP entry in {config}")
    if skill.get("managed") and target.exists():
        shutil.rmtree(target)
        report.add("uninstall", "ok", f"removed Skill at {target}")
    update_manifest(install_dir, "skill", None, remove_skill=skill)
    report.add("manifest", "ok", "removed Skill record from manifest.json")
    return True


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lian-install", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--dry-run", action="store_true", help="show planned actions without writing anything")
        p.add_argument("--json", action="store_true", help="print one machine-readable JSON object on stdout")
        p.add_argument("--install-dir", help="where Lian engine, venv and manifest live "
                                             "(default: $LIAN_INSTALL_DIR or ~/.local/share/lian-to-skill)")
        p.add_argument("--uninstall", action="store_true", help="remove only installer-managed files")
        p.add_argument("--version", action="version", version=f"lian-installer {INSTALLER_VERSION}")

    engine = sub.add_parser("engine", help="install the Lian engine, dependencies, parser check and MCP launcher")
    common(engine)
    engine.add_argument("--source", choices=["auto", "local", "git", "wheel", "pypi"], default="auto")
    engine.add_argument("--engine-dir", help="local Lian checkout (same as LIAN_ENGINE_DIR)")
    engine.add_argument("--commit", help="full compatible engine revision for --source git")
    engine.add_argument("--wheel", help="path to a built lian-analyzer wheel (auto or --source wheel)")
    engine.add_argument("--wheel-sha256", help="expected SHA-256 of the wheel; installation refuses a mismatch")
    engine.add_argument("--package", default=DEFAULT_PACKAGE, help="PyPI package name (for --source pypi)")
    engine.add_argument("--package-version", help="version to pin for --source pypi")
    engine.add_argument("--skip-dependencies", action="store_true",
                        help="skip pip install and the parser smoke test (tests/development only)")

    skill = sub.add_parser("skill", help="install the Skill and register the MCP server")
    common(skill)
    skill.add_argument("--host", default="claude-code", choices=list(SUPPORTED_HOSTS),
                       help="coding agent host (claude-code or codex)")
    skill.add_argument("--scope", choices=["user", "project"], default="user")
    skill.add_argument("--project-dir", help="project root for --scope project (default: current directory)")
    skill.add_argument("--config-dir", help="Claude config directory (default: $CLAUDE_CONFIG_DIR or ~/.claude)")
    skill.add_argument("--skill-source", help="Skill directory to install (default: skills/lian)")
    skill.add_argument("--skip-dependencies", action="store_true",
                       help="skip the MCP stdio readiness probe (tests/development only)")

    allp = sub.add_parser("all", help="install the engine and then the Skill/MCP registration")
    common(allp)
    allp.add_argument("--source", choices=["auto", "local", "git", "wheel", "pypi"], default="auto")
    allp.add_argument("--engine-dir", help="local Lian checkout (same as LIAN_ENGINE_DIR)")
    allp.add_argument("--commit")
    allp.add_argument("--wheel")
    allp.add_argument("--wheel-sha256")
    allp.add_argument("--package", default=DEFAULT_PACKAGE)
    allp.add_argument("--package-version")
    allp.add_argument("--host", default="claude-code", choices=list(SUPPORTED_HOSTS))
    allp.add_argument("--scope", choices=["user", "project"], default="user")
    allp.add_argument("--project-dir")
    allp.add_argument("--config-dir")
    allp.add_argument("--skill-source")
    allp.add_argument("--skip-dependencies", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = Report(args.command, args.json)
    if args.command == "engine":
        ok = do_engine(args, report)
        if ok and not args.dry_run and not args.uninstall:
            if not report.install_dir:
                report.install_dir = str(default_install_dir())
            if args.uninstall is False:
                report.next.append(f"Install the Skill: bash {SCRIPT_DIR / 'install-skill.sh'} "
                                   f"--install-dir {report.install_dir} --host claude-code")
        return report.emit(args.dry_run)
    if args.command == "skill":
        ok = do_skill(args, report)
        return report.emit(args.dry_run)
    if args.uninstall:
        if do_skill(args, report):
            do_engine(args, report)
        return report.emit(args.dry_run)

    # all
    if args.host == "claude-code" and not args.dry_run:
        try:
            claude_executable()
        except RegistrationError as error:
            report.add("claude_cli", "failed", str(error),
                       "Install native Claude Code inside WSL and put its bin directory on PATH, then rerun.")
            return report.emit(args.dry_run)
    ok = do_engine(args, report)
    if ok:
        ok = do_skill(args, report)
    return report.emit(args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
