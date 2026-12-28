"""Detect a compatible Lian runtime or MCP registration for the Lian Skill.

The detection is read-only: it inspects explicit paths, confirmed host MCP registrations,
the managed install directory and PATH, then validates each candidate with
``lian doctor --json`` / ``lian capabilities --json`` using an isolated temporary
workspace. The same version rule is reused for install previews and post-install checks.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import runtime_layout as layout
from host_registration import (
    LAUNCHER_TEXT,
    SERVER_NAME,
    claude_config_dir,
    host_config_path,
    inspect_registration,
    launcher_name,
    legacy_launcher_name,
    platform_key,
    platform_rules,
    venv_cli,
    venv_python,
)

REQUIRED_QUERIES = ("call_graph", "value_trace", "flows_from", "flows_to", "taint_flows")
DEFAULT_VERSION = "0.1.0"
DEFAULT_REQUIRES = ">=0.1.0"
DEFAULT_PACKAGE = "lian-analyzer"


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


def _read_registered_command(config_path: Path, host: str) -> str:
    if not config_path.is_file():
        return ""
    try:
        text = config_path.read_text(encoding="utf-8")
        if host == "claude-code":
            data = json.loads(text) if text.strip() else {}
            entry = (data.get("mcpServers") or {}).get(SERVER_NAME) if isinstance(data, dict) else None
        else:
            try:
                from tomllib import loads
            except ImportError:
                from tomli import loads
            data = loads(text)
            entry = (data.get("mcp_servers") or {}).get(SERVER_NAME) if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 - malformed host config is reported by registration later
        return ""
    if isinstance(entry, dict):
        command = entry.get("command")
        if isinstance(command, str) and command:
            return command
    return ""


def _host_args(host: str, scope: str, project_dir: str | None, config_dir: str | None) -> SimpleNamespace:
    return SimpleNamespace(host=host, scope=scope, project_dir=project_dir, config_dir=config_dir)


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
        derived = launcher.parent / "venv"
        cli = venv_cli(derived)
        if not cli.is_file() and launcher.name in ("lian", "lian.exe"):
            cli = launcher
        add("mcp-registration", cli, launcher=launcher, config_path=str(config_path),
            mcp_registered=state.status == "enabled", registration_status=state.status)

    install_dir = Path(install_dir)
    managed = layout.current_runtime(install_dir)
    if managed:
        managed_cli = Path(managed["cli_path"])
        launcher = Path(managed.get("launcher") or (install_dir / launcher_name()))
        add("managed-install", managed_cli, launcher=launcher if launcher.is_file() else None,
            install_dir=str(install_dir), runtime_dir=managed.get("runtime_dir"),
            runtime_version=managed.get("version"))

    which = shutil.which("lian", path=path_env if path_env is not None else os.environ.get("PATH"))
    if which:
        real = os.path.realpath(which).replace("\\", "/").lower()
        if platform_rules.platform_key() == "linux_x86_64" and (
                real.startswith("/mnt/") or real.endswith((".exe", ".cmd", ".bat"))):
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
    probe = Path(__file__).resolve().with_name("mcp_probe.py")
    interpreter = str(python) if python else sys.executable
    command = [interpreter, str(probe), str(launcher)]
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
    except ValueError:
        return False, [], "probe returned invalid JSON"


def python_for_cli(cli_path: Path) -> str:
    sibling = cli_path.parent / ("python.exe" if os.name == "nt" else "python")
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
    if os.name != "nt":
        try:
            os.access(cli, os.X_OK)
        except OSError:
            pass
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
    platform = doctor.get("platform") or caps.get("platform") or platform_key()
    parse_python = (caps.get("parse") or {}).get("python") or {}
    query_python = (caps.get("query") or {}).get("python") or {}
    missing_queries = [name for name in REQUIRED_QUERIES
                       if not (isinstance(query_python.get(name), dict) and query_python[name].get("verified"))]
    result.update({
        "version": version,
        "platform": platform,
        "platform_supported": bool(caps.get("platform_supported")) and caps.get("platform") == platform,
        "parser_available": bool(parse_python.get("available")),
        "parser_verified": bool(parse_python.get("verified")),
        "missing_queries": missing_queries,
        "doctor_status": doctor.get("status"),
        "capabilities": {"parse": caps.get("parse", {}), "query": caps.get("query", {}),
                         "platform": caps.get("platform", platform),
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
        "platform_supported": platform_rules.is_supported(here),
        "selected": selected_summary,
        "registration": registration,
        "runtime_diagnostics": layout.runtime_diagnostics(install_dir),
        "needs_registration": needs_registration,
        "reason": reason,
        "fix": fix,
        "candidates": probed,
    }


def write_launcher(install_dir: Path, cli_path: Path, *, key: str | None = None) -> Path:
    """Create a launcher for an externally installed compatible CLI without downloading anything."""
    key = key or platform_key()
    install_dir = Path(install_dir)
    install_dir.mkdir(parents=True, exist_ok=True)
    target = install_dir / launcher_name(key)
    if target.is_symlink():
        raise ValueError(f"{target} is a symbolic link")
    if (install_dir / "lian-src").is_file() and (install_dir / "venv").is_dir() and key == "linux_x86_64":
        text = LAUNCHER_TEXT
    elif key == "windows_x86_64":
        text = ("@echo off\r\n"
                "setlocal\r\n"
                f"if \"%LIAN_WORKSPACE%\"==\"\" set \"LIAN_WORKSPACE={install_dir / 'workspace'}\"\r\n"
                f"\"{cli_path}\" mcp serve %*\r\n")
    else:
        text = ("#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                f"export LIAN_WORKSPACE=\"${{LIAN_WORKSPACE:-{install_dir / 'workspace'}}}\"\n"
                f"exec \"{cli_path}\" mcp serve \"$@\"\n")
    target.write_text(text, encoding="utf-8", newline="")
    if key != "windows_x86_64":
        target.chmod(0o755)
    return target
