#!/usr/bin/env python3
"""Standalone runtime bootstrap for the Lian Skill.

The Skill files were already installed by a Skills distribution tool. This script
detects existing compatible runtimes (explicit path, host MCP registration, managed
install directory, PATH), installs the Lian engine into an isolated venv from a local
wheel or PyPI when necessary, writes a launcher, and registers the `lian-skill` stdio
MCP server. It is intentionally self-contained.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import runtime_layout as layout
from host_registration import (
    SERVER_NAME,
    RegistrationError,
    claude_executable,
    host_config_path,
    platform_key,
    register,
    unregister,
)
from platform_rules import (
    SUPPORTED_PLATFORMS,
    is_supported,
    launcher_name,
    platform_label,
    preflight_wheel,
    venv_cli,
    venv_python,
)
from runtime_detection import (
    DEFAULT_PACKAGE,
    DEFAULT_VERSION,
    detect_runtime,
    parse_version,
    probe_candidate,
    python_for_cli,
    read_skill_metadata,
    satisfies_requirement,
    write_launcher,
)

SKILL_DIR = Path(__file__).resolve().parent.parent
PROBE_SCRIPT = Path(__file__).resolve().with_name("mcp_probe.py")


def main(argv=None) -> int:
    metadata = read_skill_metadata(SKILL_DIR)
    parser = argparse.ArgumentParser(description="Install the Lian runtime for an installed Lian Skill")
    parser.add_argument("--wheel", help="install from this local lian-analyzer wheel instead of PyPI")
    parser.add_argument("--wheel-sha256", help="expected SHA-256 of --wheel; refuse to install on mismatch")
    parser.add_argument("--version", default=None,
                        help=f"install this exact package version (default from release.json: {metadata['default_version']})")
    parser.add_argument("--package", default=metadata["package"])
    parser.add_argument("--install-dir", help="default: $LIAN_INSTALL_DIR or ~/.local/share/lian-to-skill")
    parser.add_argument("--host", default="claude-code", choices=["claude-code", "codex"])
    parser.add_argument("--scope", choices=["user", "project"], default="user")
    parser.add_argument("--project-dir")
    parser.add_argument("--config-dir")
    parser.add_argument("--cli", help="explicit path to an existing lian CLI to prefer during detection")
    parser.add_argument("--detect", action="store_true", help="only report detected runtimes as JSON")
    parser.add_argument("--prune-runtimes", action="store_true", help="remove old managed runtimes except current/previous")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    steps: list[dict] = []

    def add(name, status, detail="", fix=""):
        entry = {"name": name, "status": status, "detail": detail}
        if fix:
            entry["fix"] = fix
        steps.append(entry)
        if not args.json:
            print(f"[{status}] {name}" + (f": {detail}" if detail else ""))
            if fix:
                print(f"       fix: {fix}")

    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    install_dir = Path(args.install_dir or os.environ.get("LIAN_INSTALL_DIR") or base / "lian-to-skill").expanduser().resolve()
    requested_version = args.version
    effective_version = requested_version or metadata["default_version"]

    if args.detect:
        detection = detect_runtime(skill_dir=SKILL_DIR, install_dir=install_dir, host=args.host,
                                   scope=args.scope, project_dir=args.project_dir, config_dir=args.config_dir,
                                   explicit_cli=args.cli, requested_version=requested_version)
        print(json.dumps(detection, ensure_ascii=False, indent=2))
        return 0

    def detection_summary(detection: dict) -> dict:
        return {key: detection.get(key) for key in (
            "runtime", "required_version", "requested_version", "default_version", "platform",
            "platform_supported", "selected", "needs_registration", "reason", "fix")}

    def finish(status, detection=None, extra=None):
        payload = {
            "schema_version": 1,
            "command": "skill-bootstrap",
            "status": status,
            "host": args.host,
            "scope": args.scope,
            "steps": steps,
        }
        if detection is not None:
            payload["detection"] = detection_summary(detection)
        if extra:
            payload.update(extra)
        failed = next((step for step in reversed(steps) if step["status"] == "failed"), None)
        if failed:
            payload["error"] = failed["detail"]
            if failed.get("fix"):
                payload["fix"] = failed["fix"]
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 1 if status == "failed" else 0

    if not is_supported():
        add("platform", "failed", f"unsupported platform: {platform_label()}",
            f"Use a supported platform ({', '.join(SUPPORTED_PLATFORMS)}) with a matching wheel.")
        return finish("failed")
    add("platform", "ok", platform_label())
    if args.prune_runtimes:
        pruned = layout.prune_runtimes(install_dir)
        add("prune_runtimes", "ok", f"kept {pruned['kept']}; removed {pruned['removed']}")
        return finish("ok", None, {"pruned": pruned})

    wheel = None
    wheel_sha = ""
    if args.wheel:
        wheel = Path(args.wheel).expanduser().resolve()
        if not wheel.is_file():
            add("wheel_checksum", "failed", f"wheel not found: {wheel}", "Check the --wheel path.")
            return finish("failed")
        report = preflight_wheel(wheel, expected_sha256=args.wheel_sha256)
        wheel_sha = report["sha256"]
        if not report["ok"]:
            step = "wheel_checksum" if report["reasons"] == ["checksum_mismatch"] else "wheel_preflight"
            add(step, "failed", report["detail"], report["fix"])
            return finish("failed")
        if args.wheel_sha256:
            add("wheel_checksum", "ok", f"sha256 {wheel_sha}")
        add("wheel_preflight", "ok", report["detail"])
        if not requested_version and report.get("version"):
            requested_version = report["version"]
            effective_version = requested_version
    elif args.wheel_sha256:
        add("wheel_checksum", "failed", "--wheel-sha256 requires --wheel")
        return finish("failed")

    detection = detect_runtime(skill_dir=SKILL_DIR, install_dir=install_dir, host=args.host,
                               scope=args.scope, project_dir=args.project_dir, config_dir=args.config_dir,
                               explicit_cli=args.cli, requested_version=requested_version)
    runtime = detection["runtime"]
    if runtime == "compatible":
        selected = detection["selected"]
        add("runtime_detection", "ok",
            f"{selected['version']} at {selected['cli_path']} ({selected['source']})")
    else:
        reasons = "; ".join(f"{item['source']}: {', '.join(item['reasons'])}"
                            for item in detection.get("candidates", []) if item.get("reasons")) or detection["reason"]
        add("runtime_detection", "info", f"{runtime} ({reasons})")

    label = f"wheel {wheel.name}" if wheel else f"PyPI package {args.package}[mcp]=={effective_version}"
    registration = detection.get("registration") or {}
    registration_status = registration.get("status", "missing")
    if registration_status in ("disabled", "conflict"):
        add("mcp_registration", registration_status,
            registration.get("detail") or f"existing '{SERVER_NAME}' registration is {registration_status}",
            registration.get("fix") or "Fix the host configuration and rerun detection.")
        return finish("incomplete", detection, {
            "version": (detection.get("selected") or {}).get("version") or effective_version,
            "cli_path": (detection.get("selected") or {}).get("cli_path", ""),
            "launcher": "", "mcp_registered": False, "requires_new_session": False})

    # ---- compatible runtime: reuse, optionally only register MCP ----------------------------
    if runtime == "compatible":
        selected = detection["selected"]
        cli_path = Path(selected["cli_path"])
        launcher = Path(selected["launcher"]) if selected.get("launcher") else None
        already_healthy = bool(selected.get("mcp_registered") and selected.get("mcp_healthy")
                               and registration_status == "enabled")
        managed = layout.current_runtime(install_dir)
        managed_launcher = install_dir / launcher_name()
        if (managed and not managed.get("legacy") and managed.get("cli_path") == str(cli_path)
                and launcher in (None, managed_launcher)):
            launcher = managed_launcher
            needs_launcher_update = not launcher.is_file() or launcher.read_bytes() != layout.LAUNCHER_TEXT.encode("utf-8")
        else:
            needs_launcher_update = False
        if args.dry_run:
            add("runtime", "dry_run",
                f"would reuse Lian {selected['version']} at {cli_path} ({selected['source']})")
            if already_healthy:
                add("mcp_registration", "dry_run",
                    f"'{SERVER_NAME}' already registered and healthy -> {launcher or host_config_path(args)}")
            else:
                target = launcher or (install_dir / launcher_name())
                add("mcp_registration", "dry_run",
                    f"would register '{SERVER_NAME}' in {host_config_path(args)} -> {target} (reusing runtime)")
            return finish("dry_run", detection,
                          {"version": selected["version"], "cli_path": str(cli_path),
                           "launcher": str(launcher) if launcher else "",
                           "mcp_registered": bool(selected.get("mcp_registered")),
                           "requires_new_session": False})
        add("runtime", "ok", f"reusing Lian {selected['version']} at {cli_path} ({selected['source']})")
        try:
            if args.host == "claude-code":
                claude_executable()
            if needs_launcher_update:
                with layout.install_lock(install_dir):
                    launcher = layout.ensure_stable_launcher(install_dir)
                already_healthy = False
            if already_healthy and launcher:
                add("mcp_probe", "ok", f"MCP tools answer through {launcher}")
                add("mcp_registration", "ok",
                    f"'{SERVER_NAME}' already registered and healthy in {host_config_path(args)} -> {launcher}")
                registration_created = False
                registered = True
            else:
                if launcher is None or not launcher.is_file():
                    if selected.get("source") == "managed-install" and layout.current_runtime(install_dir):
                        launcher = layout.ensure_stable_launcher(install_dir)
                    else:
                        launcher = write_launcher(install_dir, cli_path)
                python = python_for_cli(cli_path)
                if not launcher.is_file():
                    add("launcher", "failed", f"launcher missing: {launcher}", "Check the install directory.")
                    return finish("failed", detection, {"version": selected["version"], "cli_path": str(cli_path)})
                probe = subprocess.run([python, str(PROBE_SCRIPT), str(launcher)], text=True,
                                       capture_output=True, timeout=90)
                if probe.returncode:
                    detail = ((probe.stderr or "") + " " + (probe.stdout or "")).strip().splitlines()
                    add("mcp_probe", "failed", f"{launcher}: {detail[-1] if detail else 'probe failed'}",
                        "Inspect the existing runtime/MCP launcher and rerun after fixing it.")
                    return finish("failed", detection, {"version": selected["version"], "cli_path": str(cli_path),
                                                       "launcher": str(launcher), "mcp_registered": False})
                add("mcp_probe", "ok", f"MCP tools answer through {launcher}")
                registration = register(args, launcher, None)
                launcher = registration.command
                registration_created = registration.created
                registered = True
                action = "registered" if registration.created else "already registered"
                add("mcp_registration", "ok",
                    f"'{SERVER_NAME}' {action} in {host_config_path(args)} -> {launcher}")
        except (RegistrationError, OSError, ValueError) as error:
            add("mcp_registration", "failed", str(error),
                "Check the host configuration or PATH, then rerun the same command.")
            return finish("failed", detection, {"version": selected["version"], "cli_path": str(cli_path),
                                               "launcher": str(launcher) if launcher else "",
                                               "mcp_registered": False})
        except subprocess.SubprocessError as error:
            add("mcp_probe", "failed", str(error), "Check the reused runtime and retry.")
            return finish("failed", detection, {"version": selected["version"], "cli_path": str(cli_path),
                                               "mcp_registered": False})
        manifest_path = install_dir / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
            if not isinstance(manifest, dict):
                manifest = {}
        except (OSError, ValueError):
            manifest = {}
        manifest["bootstrap"] = {
            "host": args.host, "scope": args.scope, "launcher": str(launcher),
            "cli_path": str(cli_path), "version": selected["version"],
            "config_path": str(host_config_path(args)), "source": selected["source"],
            "spec": f"reused {selected['source']} runtime", "mcp_registered": registered,
        }
        install_dir.mkdir(parents=True, exist_ok=True)
        tmp = manifest_path.with_name(manifest_path.name + f".tmp-{os.getpid()}")
        tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, manifest_path)
        result = {
            "version": selected["version"], "cli_path": str(cli_path), "launcher": str(launcher),
            "host": args.host, "scope": args.scope, "mcp_registered": registered,
            "requires_new_session": bool(registration_created or needs_launcher_update),
        }
        if not args.json:
            print("\nRuntime ready. Open a new host session to pick up the registered MCP server.")
        return finish("ok", detection, result)

    # ---- missing or incompatible runtime: install and verify -------------------------------
    if args.dry_run:
        add("runtime", "dry_run", f"would install {label} into {install_dir}")
        add("mcp_registration", "dry_run",
            f"would register '{SERVER_NAME}' in {host_config_path(args)} -> {install_dir / launcher_name()}")
        return finish("dry_run", detection,
                      {"version": effective_version, "cli_path": "", "launcher": "",
                       "mcp_registered": False, "requires_new_session": False})

    spec = [str(wheel), "mcp>=2"] if wheel else [f"{args.package}[mcp]=={effective_version}"]
    stream = sys.stderr if args.json else sys.stdout
    checked = {"version": effective_version}
    registration = None
    try:
        with layout.install_lock(install_dir):
            if install_dir.is_symlink():
                raise RegistrationError(f"install directory is a symbolic link: {install_dir}")
            manifest_path = install_dir / "manifest.json"
            pointer_file = layout.pointer_path(install_dir)
            launcher_file = install_dir / launcher_name()
            old_manifest = manifest_path.read_bytes() if manifest_path.is_file() else None
            old_pointer = pointer_file.read_bytes() if pointer_file.is_file() else None
            old_launcher = launcher_file.read_bytes() if launcher_file.is_file() else None
            old_manifest_data = layout.read_manifest(install_dir)
            old_record = old_manifest_data.get("runtime") if isinstance(old_manifest_data.get("runtime"), dict) else {}
            previous = {key: old_record.get(key) for key in ("version", "runtime_dir", "venv_dir", "cli_path", "launcher") if old_record.get(key)}
            if not previous:
                legacy = layout.current_runtime(install_dir)
                if legacy and legacy.get("legacy"):
                    previous = {key: legacy.get(key) for key in ("version", "runtime_dir", "cli_path", "launcher") if legacy.get(key)}
            runtime_dir = layout.allocate_runtime_dir(install_dir, effective_version)
            venv = runtime_dir / "venv"
            switched = False
            try:
                created = subprocess.run([sys.executable, "-m", "venv", str(venv)],
                                         stdout=stream, stderr=stream, timeout=120)
                if created.returncode:
                    add("venv", "failed", "could not create the virtual environment",
                        "Install python3-venv support and make sure the install directory is writable.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return finish("failed", detection)
                add("venv", "ok", f"created {runtime_dir}")
                python = venv_python(venv)
                install = subprocess.run([str(python), "-m", "pip", "install", "--disable-pip-version-check", *spec],
                                         stdout=stream, stderr=stream, timeout=1800)
                if install.returncode:
                    add("dependencies", "failed", f"pip could not install {label}",
                        "Check the package source, network access or wheel compatibility, then rerun; "
                        "the previous installation was left unchanged.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return finish("failed", detection)
                add("dependencies", "ok", f"installed {label}")
                candidate_cli = venv_cli(venv)
                if not candidate_cli.is_file():
                    add("engine", "failed", f"installed package did not provide {candidate_cli}",
                        "Check that the wheel matches this Python and platform.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return finish("failed", detection)
                checked = probe_candidate({"source": "installed", "cli_path": str(candidate_cli)},
                                          requires=metadata["requires"], requested_version=effective_version)
                if not checked["compatible"]:
                    add("engine", "failed",
                        f"installed Lian {checked.get('version')} failed verification: {', '.join(checked['reasons'])}",
                        checked.get("fix") or "Use a compatible wheel and retry.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return finish("failed", detection)
                add("engine", "ok", f"Lian {checked['version']} verified ({candidate_cli})")
                # Probe the new runtime before touching the stable launcher/registration.
                runtime_launcher = runtime_dir / ("launch-mcp.cmd" if launcher_name().endswith(".cmd") else "launch-mcp.sh")
                if launcher_name().endswith(".cmd"):
                    layout.write_text_atomic(runtime_launcher, f"@echo off\r\n\"{candidate_cli}\" mcp serve %*\r\n")
                else:
                    layout.write_text_atomic(runtime_launcher, f"#!/usr/bin/env bash\nset -euo pipefail\nexec \"{candidate_cli}\" mcp serve \"$@\"\n")
                    runtime_launcher.chmod(0o755)
                probe = subprocess.run([str(python), str(PROBE_SCRIPT), str(runtime_launcher)], text=True,
                                       capture_output=True, timeout=90)
                if probe.returncode:
                    detail = ((probe.stderr or "") + " " + (probe.stdout or "")).strip().splitlines()
                    add("mcp_probe", "failed", f"{runtime_launcher}: {detail[-1] if detail else 'probe failed'}",
                        "Inspect the new runtime/MCP error and retry; the previous installation is unchanged.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return finish("failed", detection)
                add("mcp_probe", "ok", f"new runtime answers through {runtime_launcher}")
                cli_check = subprocess.run([str(candidate_cli), "--version"], text=True, capture_output=True, timeout=60)
                if cli_check.returncode or checked["version"] not in (cli_check.stdout or ""):
                    add("engine", "failed", f"installed CLI did not answer --version from {candidate_cli}",
                        "Check the runtime directory and retry; the previous installation is unchanged.")
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                    return finish("failed", detection)
                # Switch: stable launcher, current-runtime pointer, manifest record, host registration.
                switched = True
                record = layout.runtime_record(install_dir, runtime_dir, checked["version"], spec=label,
                                               wheel_sha256=wheel_sha if wheel else "", previous=previous)
                launcher = layout.ensure_stable_launcher(install_dir)
                layout.write_pointer(install_dir, layout.runtime_rel_dir(install_dir, runtime_dir))
                manifest = layout.read_manifest(install_dir)
                manifest["runtime"] = record
                manifest["bootstrap"] = {
                    "host": args.host, "scope": args.scope, "launcher": str(launcher),
                    "cli_path": str(candidate_cli), "python_path": str(python),
                    "runtime_dir": record["runtime_dir"], "version": checked["version"],
                    "config_path": str(host_config_path(args)), "spec": label,
                    "wheel_sha256": wheel_sha if wheel else "", "mcp_registered": False,
                }
                layout.write_manifest(install_dir, manifest)
                stable_python = venv_python(venv)
                final_probe = subprocess.run([str(stable_python), str(PROBE_SCRIPT), str(launcher)], text=True,
                                             capture_output=True, timeout=90)
                if final_probe.returncode:
                    detail = ((final_probe.stderr or "") + " " + (final_probe.stdout or "")).strip().splitlines()
                    raise RegistrationError(f"final MCP probe through {launcher} failed: {detail[-1] if detail else 'probe failed'}")
                if args.host == "claude-code":
                    claude_executable()
                registration = register(args, launcher, None)
                launcher = registration.command
                add("mcp_probe", "ok", f"MCP tools answer through {launcher}")
                add("mcp_registration", "ok",
                    f"'{SERVER_NAME}' {'registered' if registration.created else 'already registered'} "
                    f"in {host_config_path(args)} -> {launcher}")
                manifest = layout.read_manifest(install_dir)
                manifest["bootstrap"]["mcp_registered"] = True
                manifest["bootstrap"]["launcher"] = str(launcher)
                layout.write_manifest(install_dir, manifest)
                # Final recheck against the switched stable launcher and manifest record.
                final_probe = subprocess.run([str(stable_python), str(PROBE_SCRIPT), str(launcher)], text=True,
                                             capture_output=True, timeout=90)
                if final_probe.returncode:
                    raise RegistrationError("post-switch MCP recheck failed")
                record_now = layout.read_manifest(install_dir).get("runtime") or {}
                if record_now.get("cli_path") != str(candidate_cli) or not Path(record_now["cli_path"]).is_file():
                    raise RegistrationError("post-switch manifest/CLI recheck failed")
                cli_path = candidate_cli
            except Exception:
                if registration is not None and registration.created:
                    try:
                        unregister(args, registration.command)
                        add("mcp_rollback", "ok", f"removed the registration created in {host_config_path(args)}")
                    except (RegistrationError, OSError, ValueError, subprocess.SubprocessError) as error:
                        add("mcp_rollback", "failed", str(error),
                            f"Inspect the new '{SERVER_NAME}' entry in {host_config_path(args)} before retrying.")
                if switched or runtime_dir.exists():
                    if old_pointer is not None:
                        pointer_file.write_bytes(old_pointer)
                    elif pointer_file.exists():
                        pointer_file.unlink()
                    if old_launcher is not None:
                        launcher_file.write_bytes(old_launcher)
                    elif launcher_file.exists():
                        launcher_file.unlink()
                    if old_manifest is not None:
                        manifest_path.write_bytes(old_manifest)
                    elif manifest_path.exists():
                        manifest_path.unlink()
                    shutil.rmtree(runtime_dir, ignore_errors=True)
                raise
    except (RegistrationError, OSError, ValueError, subprocess.SubprocessError) as error:
        add("bootstrap", "failed", str(error),
            "Check the rollback steps and the target host configuration, then retry.")
        return finish("failed", detection)
    result = {
        "version": checked["version"], "cli_path": str(cli_path), "launcher": str(launcher),
        "host": args.host, "scope": args.scope, "mcp_registered": True,
        "requires_new_session": True,
        "runtime_dir": record.get("runtime_dir", ""),
    }
    if not args.json:
        print("\nOpen a new host session to pick up the registered MCP server.")
    return finish("ok", detection, result)

if __name__ == "__main__":
    sys.exit(main())
