"""Tests for runtime detection, version rules and standalone Skill dry-run/preview behavior.

Run on Linux or Windows with Python 3.10+:
    python test_runtime_detection.py
"""
from __future__ import annotations

import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parents[2]
SKILL_DIR = HERE / "skills" / "lian"
SKILL_SCRIPTS = SKILL_DIR / "scripts"
SETUP_PY = SKILL_SCRIPTS / "setup.py"
INSTALL_PY = HERE / "scripts" / "install.py"
sys.path.insert(0, str(SKILL_SCRIPTS))

import runtime_detection as rd  # noqa: E402
import runtime_layout as layout  # noqa: E402

FAKE_CLI = '''#!/usr/bin/env python3
import json, os, sys
version = os.environ.get("FAKE_LIAN_VERSION", "0.1.0")
parser = os.environ.get("FAKE_LIAN_PARSER", "1") == "1"
queries = [name for name in os.environ.get("FAKE_LIAN_QUERIES", "call_graph,value_trace,flows_from,flows_to,taint_flows").split(",") if name]
platform = os.environ.get("FAKE_LIAN_PLATFORM", "linux_x86_64")
args = sys.argv[1:]
if args == ["--version"]:
    print("lian " + version)
    sys.exit(0)
if args[:1] == ["doctor"]:
    caps = {"platform": platform, "platform_supported": True,
            "parse": {"python": {"available": parser, "verified": parser, "version": version}},
            "query": {"python": {name: {"verified": True, "version": version} for name in queries}}}
    checks = [] if parser else [{"name": "parser", "status": "failed", "detail": "missing", "fix": "install parser"}]
    print(json.dumps({"schema_version": 1, "command": "doctor", "status": "ok" if parser else "failed",
                      "version": version, "platform": platform, "platform_status": "supported",
                      "checks": checks, "capabilities": caps}))
    sys.exit(0)
if args[:1] == ["capabilities"]:
    caps = {"platform": platform, "platform_supported": True,
            "parse": {"python": {"available": parser, "verified": parser, "version": version}},
            "query": {"python": {name: {"verified": True, "version": version} for name in queries}}}
    print(json.dumps({"schema_version": 1, "command": "capabilities", "status": "ok", "version": version,
                      "capabilities": caps}))
    sys.exit(0)
sys.exit(2)
'''



def make_wheel(path: Path, platform_tag: str = "linux_x86_64", parser: bool = True, internal_tag: str | None = None,
               requires: str = "") -> Path:
    import zipfile
    internal = internal_tag or platform_tag
    key = "windows_x86_64" if platform_tag == "win_amd64" else "linux_x86_64"
    suffix = ".dll" if key == "windows_x86_64" else ".so"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("lian/entry.py", "def main():\n    return 0\n")
        z.writestr("lian/capabilities.json", "{}")
        if parser:
            z.writestr(f"lian/lib/{key}/python{suffix}", b"parser")
        z.writestr("lian_analyzer-0.1.0.dist-info/WHEEL", f"Wheel-Version: 1.0\nTag: py3-none-{internal}\n")
        meta = "Metadata-Version: 2.1\nName: lian-analyzer\nVersion: 0.1.0\n"
        if requires:
            meta += f"Requires-Dist: {requires}\n"
        z.writestr("lian_analyzer-0.1.0.dist-info/METADATA", meta)
        z.writestr("lian_analyzer-0.1.0.dist-info/RECORD", "")
    return path

class RuntimeDetectionTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="lian-detect-test-")
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.config_dir = self.root / "claude-config"
        self.install_dir = self.root / "install"
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir(parents=True)
        self.home.mkdir()
        self.cli = self.write_cli(self.bin_dir / "lian")
        self.claude = self.bin_dir / "claude"
        self.claude.write_text("#!/usr/bin/env python3\nimport sys\nprint('claude-stub')\n", encoding="utf-8")
        self.claude.chmod(0o755)
        self.env = os.environ.copy()
        self.env.update({"HOME": str(self.home), "CLAUDE_CONFIG_DIR": str(self.config_dir),
                         "PATH": str(self.bin_dir) + os.pathsep + "/usr/bin:/bin"})
        for key in ("FAKE_LIAN_VERSION", "FAKE_LIAN_PARSER", "FAKE_LIAN_QUERIES", "FAKE_LIAN_PLATFORM"):
            self.env.pop(key, None)

    def tearDown(self):
        self._tmp.cleanup()

    @unittest.skipUnless(sys.platform.startswith("linux"), "runs the WSL/Linux launcher")
    def test_managed_launcher_ignores_legacy_source_and_inherited_pythonpath(self):
        relative = "runtimes/new"
        python = self.install_dir / relative / "venv/bin/python"
        python.parent.mkdir(parents=True)
        python.write_text('#!/usr/bin/env bash\nprintf "%s\n" "$@" "$PYTHONPATH"\n', encoding="utf-8")
        python.chmod(0o755)
        layout.write_pointer(self.install_dir, relative)
        (self.install_dir / "lian-src").write_text("/old/site-packages\n", encoding="utf-8")
        launcher = layout.ensure_stable_launcher(self.install_dir)
        proc = subprocess.run([str(launcher)], env=dict(self.env, PYTHONPATH="/inherited"),
                              text=True, capture_output=True, check=True)
        self.assertEqual(proc.stdout.splitlines(), ["-I", "-m", "lian.entry", "mcp", "serve", "/inherited"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses a Linux wheel and launcher fixture")
    def test_failed_probe_after_registration_removes_only_the_new_entry(self):
        from contextlib import redirect_stdout
        from io import StringIO

        wheel = make_wheel(self.root / "lian_analyzer-0.1.0-py3-none-linux_x86_64.whl")
        config = self.root / "codex" / "config.toml"
        config.parent.mkdir()
        config.write_text('model = "existing"\n', encoding="utf-8")
        main = runpy.run_path(str(SETUP_PY))["main"]
        globals_ = main.__globals__

        def fake_run(args, **kwargs):
            if args[1:3] == ["-m", "venv"]:
                cli = Path(args[-1]) / "bin/lian"
                self.write_cli(cli)
            if args[-1] == "--version":
                return subprocess.CompletedProcess(args, 0, "lian 0.1.0\n", "")
            if Path(args[1]).name == "mcp_probe.py" and "lian-skill" in config.read_text(encoding="utf-8"):
                return subprocess.CompletedProcess(args, 1, "", "post-registration failure")
            return subprocess.CompletedProcess(args, 0, "", "")

        detected = {"runtime": "missing", "reason": "no runtime", "candidates": [], "registration": {"status": "missing"}}
        with mock.patch.dict(globals_, {"detect_runtime": lambda **_: detected,
                                       "probe_candidate": lambda *_a, **_k: {"compatible": True, "version": "0.1.0"}}), \
                mock.patch.object(subprocess, "run", side_effect=fake_run), redirect_stdout(StringIO()) as out:
            code = main(["--host", "codex", "--config-dir", str(config.parent),
                         "--install-dir", str(self.install_dir), "--wheel", str(wheel), "--json"])
        self.assertEqual(code, 1)
        self.assertIn({"name": "mcp_rollback", "status": "ok"},
                      [{"name": step["name"], "status": step["status"]} for step in json.loads(out.getvalue())["steps"]])
        self.assertEqual(config.read_text(encoding="utf-8").strip(), 'model = "existing"')
        self.assertFalse((self.install_dir / "start-mcp.sh").exists())

    def write_cli(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(FAKE_CLI, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
        return path

    def detect(self, **overrides):
        kwargs = dict(skill_dir=SKILL_DIR, install_dir=self.install_dir, host="claude-code",
                      scope="user", project_dir=None, config_dir=str(self.config_dir))
        kwargs.update(overrides)
        with mock.patch.dict(os.environ, {"PATH": str(self.bin_dir) + os.pathsep + "/usr/bin:/bin"}, clear=False):
            return rd.detect_runtime(**kwargs)

    def test_path_compatible_engine(self):
        result = self.detect()
        self.assertEqual(result["runtime"], "compatible")
        self.assertEqual(result["selected"]["source"], "path")
        self.assertEqual(result["selected"]["cli_path"], str(self.cli.resolve()))
        self.assertEqual(result["selected"]["version"], "0.1.0")

    def test_managed_venv_outside_path(self):
        managed = self.root / "managed"
        (managed / "venv" / "bin").mkdir(parents=True)
        shutil.copy2(self.cli, managed / "venv" / "bin" / "lian")
        (managed / "venv" / "bin" / "lian").chmod(0o755)
        result = self.detect(install_dir=managed)
        self.assertEqual(result["runtime"], "compatible")
        self.assertEqual(result["selected"]["source"], "managed-install")
        self.assertEqual(result["selected"]["version"], "0.1.0")

    def test_old_version_is_incompatible(self):
        with mock.patch.dict(os.environ, {"FAKE_LIAN_VERSION": "0.0.9"}):
            result = self.detect()
        self.assertEqual(result["runtime"], "incompatible")
        self.assertIn("version_incompatible", result["candidates"][0]["reasons"])
        self.assertIn(">=0.1.0", result["candidates"][0]["fix"] + result["candidates"][0].get("fix", "") + str(result["required_version"]))
        self.assertEqual(result["required_version"], ">=0.1.0")

    def test_explicit_version_mismatch(self):
        result = self.detect(requested_version="99.0.0")
        self.assertEqual(result["runtime"], "incompatible")
        self.assertIn("explicit_version_mismatch", result["candidates"][0]["reasons"])
        self.assertEqual(result["selected"], None)

    def test_missing_parser(self):
        with mock.patch.dict(os.environ, {"FAKE_LIAN_PARSER": "0"}):
            result = self.detect()
        self.assertEqual(result["runtime"], "incompatible")
        self.assertIn("parser_missing", result["candidates"][0]["reasons"])

    def test_missing_semantic_query(self):
        with mock.patch.dict(os.environ, {"FAKE_LIAN_QUERIES": "call_graph"}):
            result = self.detect()
        self.assertEqual(result["runtime"], "incompatible")
        self.assertIn("missing_queries", result["candidates"][0]["reasons"])
        self.assertIn("value_trace", result["candidates"][0]["missing_queries"])

    def test_no_engine(self):
        self.cli.unlink()
        result = self.detect()
        self.assertEqual(result["runtime"], "missing")
        self.assertEqual(result["candidates"], [])
        self.assertEqual(result["selected"], None)

    def test_registered_healthy_mcp_is_preferred_and_stable(self):
        managed = self.root / "managed-registered"
        (managed / "venv" / "bin").mkdir(parents=True)
        cli = managed / "venv" / "bin" / "lian"
        cli.write_text(FAKE_CLI, encoding="utf-8")
        cli.chmod(0o755)
        launcher = managed / "start-mcp.sh"
        launcher.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        launcher.chmod(0o755)
        self.config_dir.mkdir(parents=True)
        (self.config_dir / ".claude.json").write_text(json.dumps({
            "mcpServers": {"lian-skill": {"command": str(launcher), "args": []}}}), encoding="utf-8")
        with mock.patch.object(rd, "probe_launcher", return_value=(True, ["run_lian", "trace_value"], "")):
            first = self.detect(install_dir=managed)
            second = self.detect(install_dir=managed)
        self.assertEqual(first["runtime"], "compatible")
        self.assertEqual(first["selected"]["source"], "mcp-registration")
        self.assertTrue(first["selected"]["mcp_registered"])
        self.assertTrue(first["selected"]["mcp_healthy"])
        self.assertFalse(first["needs_registration"])
        self.assertEqual(first["selected"], second["selected"])

    def test_unhealthy_registration_keeps_runtime_but_needs_repair(self):
        managed = self.root / "managed-unhealthy"
        (managed / "venv" / "bin").mkdir(parents=True)
        cli = managed / "venv" / "bin" / "lian"
        cli.write_text(FAKE_CLI, encoding="utf-8")
        cli.chmod(0o755)
        launcher = managed / "start-mcp.sh"
        launcher.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        launcher.chmod(0o755)
        self.config_dir.mkdir(parents=True)
        (self.config_dir / ".claude.json").write_text(json.dumps({
            "mcpServers": {"lian-skill": {"command": str(launcher), "args": []}}}), encoding="utf-8")
        with mock.patch.object(rd, "probe_launcher", return_value=(False, [], "boom")):
            result = self.detect(install_dir=managed)
        self.assertEqual(result["runtime"], "compatible")
        self.assertEqual(result["selected"]["source"], "mcp-registration")
        self.assertFalse(result["selected"]["mcp_healthy"])
        self.assertTrue(result["needs_registration"])

    def test_version_rule_helpers(self):
        self.assertTrue(rd.satisfies_requirement("0.1.0", ">=0.1.0"))
        self.assertTrue(rd.satisfies_requirement("0.2.3", ">=0.1.0,<1.0.0"))
        self.assertFalse(rd.satisfies_requirement("0.0.9", ">=0.1.0"))
        self.assertTrue(rd.version_decision("0.1.0", ">=0.1.0")[0])
        self.assertFalse(rd.version_decision("0.1.0", ">=0.1.0", "99.0.0")[0])
        ok, reasons = rd.version_decision("0.1.0", ">=0.1.0", "0.1")
        self.assertTrue(ok, reasons)

    def run_setup(self, *args, env=None, expect=None):
        process = subprocess.run([sys.executable, str(SETUP_PY), *args], text=True, capture_output=True,
                                 env=env or self.env, timeout=300)
        if expect is not None:
            self.assertEqual(process.returncode, expect, process.stdout + "\n" + process.stderr)
        return process, json.loads(process.stdout)

    def test_setup_detect_cli_reports_compatible_path_engine(self):
        _, payload = self.run_setup("--install-dir", str(self.install_dir), "--detect", "--json")
        self.assertEqual(payload["runtime"], "compatible")
        self.assertEqual(payload["selected"]["source"], "path")

    def test_setup_dry_run_explicit_version_mismatch_does_not_reuse(self):
        managed = self.root / "managed-dry"
        (managed / "venv" / "bin").mkdir(parents=True)
        cli = managed / "venv" / "bin" / "lian"
        cli.write_text(FAKE_CLI, encoding="utf-8")
        cli.chmod(0o755)
        _, payload = self.run_setup("--install-dir", str(managed), "--version", "99.0.0",
                                    "--dry-run", "--json", expect=0)
        runtime_step = next(step for step in payload["steps"] if step["name"] == "runtime")
        self.assertIn("would install", runtime_step["detail"])
        self.assertIn("99.0.0", runtime_step["detail"])
        self.assertEqual(payload["detection"]["runtime"], "incompatible")
        self.assertEqual(payload["detection"]["requested_version"], "99.0.0")

    def test_setup_dry_run_compatible_reuses_without_writes(self):
        _, payload = self.run_setup("--install-dir", str(self.install_dir), "--dry-run", "--json", expect=0)
        runtime_step = next(step for step in payload["steps"] if step["name"] == "runtime")
        self.assertIn("would reuse", runtime_step["detail"])
        self.assertFalse(self.install_dir.exists())
        self.assertFalse((self.config_dir / ".claude.json").exists())

    def test_setup_checksum_mismatch_refuses_and_writes_nothing(self):
        wheel = self.root / "candidate.whl"
        wheel.write_bytes(b"not a real wheel")
        _, payload = self.run_setup("--install-dir", str(self.install_dir), "--wheel", str(wheel),
                                    "--wheel-sha256", "0" * 64, "--json", expect=1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["steps"][-1]["name"], "wheel_checksum")
        self.assertFalse(self.install_dir.exists())
        self.assertFalse((self.config_dir / ".claude.json").exists())

    def test_setup_dependency_failure_is_identifiable(self):
        wheel = make_wheel(self.root / "lian_analyzer-0.1.0-py3-none-linux_x86_64.whl", requires="lian-missing-dep-xyz")
        self.cli.unlink()
        env = dict(self.env, PIP_NO_INDEX="1")
        _, payload = self.run_setup("--install-dir", str(self.install_dir), "--wheel", str(wheel), "--json",
                                    env=env, expect=1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["steps"][-1]["name"], "dependencies")
        self.assertFalse((self.config_dir / ".claude.json").exists())

    def test_wheel_preflight_rejects_wrong_platform_before_install_and_dry_run(self):
        win = make_wheel(self.root / "lian_analyzer-0.1.0-py3-none-win_amd64.whl", "win_amd64")
        sha = __import__("hashlib").sha256(win.read_bytes()).hexdigest()
        for extra in (["--dry-run"], []):
            _, payload = self.run_setup("--install-dir", str(self.install_dir), "--wheel", str(win),
                                        "--wheel-sha256", sha, "--json", *extra, expect=1)
            self.assertEqual(payload["status"], "failed")
            self.assertEqual(payload["steps"][-1]["name"], "wheel_preflight")
            self.assertIn("linux_x86_64", payload["steps"][-1]["detail"])
            self.assertFalse(self.install_dir.exists())

    def test_wheel_preflight_reason_matrix(self):
        from platform_rules import preflight_wheel
        linux = make_wheel(self.root / "lian_analyzer-0.1.0-py3-none-linux_x86_64.whl")
        self.assertTrue(preflight_wheel(linux)["ok"])
        win = make_wheel(self.root / "lian_analyzer-0.1.0-py3-none-win_amd64.whl", "win_amd64")
        self.assertIn("platform_mismatch", preflight_wheel(win)["reasons"])
        self.assertIn("checksum_mismatch", preflight_wheel(linux, expected_sha256="0" * 64)["reasons"])
        bad = self.root / "lian_analyzer-0.1.0-py3-none-linux_x86_64.whl"
        bad.write_bytes(b"not a zip")
        self.assertIn("invalid_archive", preflight_wheel(bad)["reasons"])
        bad.unlink()
        make_wheel(bad, internal_tag="win_amd64")
        self.assertIn("tag_mismatch", preflight_wheel(bad)["reasons"])
        bad.unlink()
        make_wheel(bad, parser=False)
        self.assertIn("parser_missing", preflight_wheel(bad)["reasons"])

    def test_codex_disabled_entry_is_reported_and_preserved(self):
        managed = self.root / "managed-codex"
        (managed / "venv" / "bin").mkdir(parents=True)
        cli = managed / "venv" / "bin" / "lian"
        cli.write_text(FAKE_CLI, encoding="utf-8")
        cli.chmod(0o755)
        launcher = managed / "start-mcp.sh"
        launcher.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        launcher.chmod(0o755)
        codex_config = self.root / "codex-config"
        codex_config.mkdir(parents=True)
        original = ('[mcp_servers."lian-skill"]\n'
                    f'command = {json.dumps(str(launcher))}\n'
                    'enabled = false\n')
        config_file = codex_config / "config.toml"
        config_file.write_text(original, encoding="utf-8")
        with mock.patch.object(rd, "probe_launcher", side_effect=AssertionError("must not probe a disabled entry")):
            result = rd.detect_runtime(skill_dir=SKILL_DIR, install_dir=managed, host="codex", scope="user",
                                       config_dir=str(codex_config))
        self.assertEqual(result["registration"]["status"], "disabled")
        self.assertTrue(result["needs_registration"])
        self.assertNotEqual((result["selected"] or {}).get("mcp_healthy"), True)
        self.assertEqual(result["selected"].get("mcp_registration_status"), "disabled")
        _, payload = self.run_setup("--host", "codex", "--config-dir", str(codex_config),
                                    "--install-dir", str(managed), "--dry-run", "--json")
        self.assertEqual(payload["status"], "incomplete")
        self.assertEqual(payload["steps"][-1]["status"], "disabled")
        self.assertEqual(config_file.read_text(encoding="utf-8"), original)
        self.assertFalse((self.root / "claude-config" / ".claude.json").exists())

    def test_installer_auto_reuses_path_engine_without_creating_venv(self):
        process = subprocess.run(
            [sys.executable, str(INSTALL_PY), "engine", "--install-dir", str(self.install_dir), "--json"],
            text=True, capture_output=True, env=self.env, timeout=120)
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        payload = json.loads(process.stdout)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["result"]["engine"].get("reused"))
        self.assertFalse((self.install_dir / "venv").exists())


if __name__ == "__main__":
    unittest.main()
