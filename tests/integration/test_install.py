"""Tests for scripts/install.py (engine install, Skill registration, conflicts, rollback, uninstall).

Run on Linux (or WSL) with Python 3.10+:
    python3 test_install.py

The tests use a tiny fake engine checkout and a stub `claude` command, so they do not
need network access, pip downloads, a real Claude session, or the Lian parser binaries.
"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[2]
INSTALL_PY = HERE / "scripts" / "install.py"
REAL_SKILL = HERE / "skills" / "lian"

FAKE_ENGINE_MAIN = """\
import os, pathlib, sys
if os.environ.get("FAKE_ENGINE_FAIL"):
    print("simulated parser failure", file=sys.stderr)
    sys.exit(3)
workspace = pathlib.Path(sys.argv[sys.argv.index("-w") + 1])
(workspace / "frontend").mkdir(parents=True, exist_ok=True)
(workspace / "frontend" / "unit.json").write_text("{}", encoding="utf-8")
print("GIR-Parsing: 1")
"""

CLAUDE_STUB = """\
#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
if args[:1] == ["--version"]:
    print("claude-stub 0.0.1")
    sys.exit(0)
if len(args) >= 2 and args[0] == "mcp":
    action = args[1]

    def config_path(scope):
        if scope == "user":
            base = Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude"))
            return base / ".claude.json"
        return Path.cwd() / ".mcp.json"

    def load(path):
        return json.loads(path.read_text()) if path.exists() else {}

    if action == "get":
        name = args[2]
        for scope in ("user", "project"):
            server = load(config_path(scope)).get("mcpServers", {}).get(name)
            if server:
                command = " ".join([server["command"], *server.get("args", [])])
                print(f"{name}:")
                print(f"  Scope: {'User' if scope == 'user' else 'Project'}")
                print(f"  Command: {command}")
                sys.exit(0)
        print(f"No MCP server found with name: {name}", file=sys.stderr)
        sys.exit(1)

    if action == "add":
        rest = args[2:]
        scope, name, command = "local", None, []
        i = 0
        while i < len(rest):
            token = rest[i]
            if token in ("--transport", "-t", "--scope", "-s"):
                if token in ("--scope", "-s"):
                    scope = rest[i + 1]
                i += 2
                continue
            if token == "--":
                command = rest[i + 1:]
                break
            if name is None:
                name = token
            i += 1
        if os.environ.get("FAKE_CLAUDE_ADD_FAIL"):
            print("simulated registration failure", file=sys.stderr)
            sys.exit(1)
        path = config_path(scope)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = load(path)
        data.setdefault("mcpServers", {})[name] = {"command": command[0], "args": command[1:]}
        path.write_text(json.dumps(data, indent=2))
        print(f"Added stdio MCP server {name} with command: {' '.join(command)} to {scope} config")
        sys.exit(0)

    if action == "remove":
        rest = args[2:]
        scope, name = None, None
        i = 0
        while i < len(rest):
            if rest[i] in ("--scope", "-s"):
                scope = rest[i + 1]
                i += 2
                continue
            name = rest[i]
            i += 1
        scopes = [scope] if scope else ["user", "project"]
        removed = False
        for candidate in scopes:
            path = config_path(candidate)
            data = load(path)
            if name in data.get("mcpServers", {}):
                del data["mcpServers"][name]
                path.write_text(json.dumps(data, indent=2))
                removed = True
        sys.exit(0 if removed else 1)
print(f"unsupported stub invocation: {args}", file=sys.stderr)
sys.exit(2)
"""


def make_fake_engine(root: Path) -> Path:
    engine = root / "fake-lian"
    (engine / "src" / "lian").mkdir(parents=True)
    (engine / "src" / "lian" / "main.py").write_text(FAKE_ENGINE_MAIN, encoding="utf-8")
    (engine / "src" / "lian" / "entry.py").touch()
    (engine / "src" / "lian" / "agent").mkdir()
    (engine / "src" / "lian" / "agent" / "mcp_server.py").touch()
    (engine / "src" / "lian" / "lib" / "linux_x86_64").mkdir(parents=True)
    (engine / "src" / "lian" / "lib" / "linux_x86_64" / "python.so").write_bytes(b"fake parser")
    (engine / "requirements.txt").write_text("", encoding="utf-8")
    (engine / "setup.py").write_text("from setuptools import setup\nsetup(name='lian', version='0.1')\n",
                                     encoding="utf-8")
    return engine



def make_minimal_wheel(path: Path, platform_tag: str = "linux_x86_64", parser: bool = True, internal_tag: str | None = None) -> Path:
    """Create a minimal structurally valid wheel for preflight tests."""
    import zipfile
    internal = internal_tag or platform_tag
    suffix = ".dll" if platform_tag == "win_amd64" else ".so"
    platform_key = "windows_x86_64" if platform_tag == "win_amd64" else "linux_x86_64"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("lian/entry.py", "def main():\n    return 0\n")
        z.writestr("lian/capabilities.json", "{}")
        if parser:
            z.writestr(f"lian/lib/{platform_key}/python{suffix}", b"parser")
        z.writestr("lian_analyzer-0.1.0.dist-info/WHEEL", f"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: py3-none-{internal}\n")
        z.writestr("lian_analyzer-0.1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: lian-analyzer\nVersion: 0.1.0\n")
    return path

class InstallerTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="lian-install-test-")
        self.root = Path(self._tmp.name)
        self.engine = make_fake_engine(self.root)
        self.install_dir = self.root / "install"
        self.config_dir = self.root / "claude-config"
        self.project_dir = self.root / "project"
        self.project_dir.mkdir()
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.claude = self.bin_dir / "claude"
        self.claude.write_text(CLAUDE_STUB, encoding="utf-8")
        self.claude.chmod(self.claude.stat().st_mode | stat.S_IEXEC)
        self.skill = self.root / "skill-src"
        shutil.copytree(REAL_SKILL, self.skill)
        self.env = os.environ.copy()
        self.env["PATH"] = str(self.bin_dir) + os.pathsep + self.env.get("PATH", "")
        self.env["CLAUDE_CONFIG_DIR"] = str(self.config_dir)
        for name in ("FAKE_ENGINE_FAIL", "FAKE_CLAUDE_ADD_FAIL"):
            self.env.pop(name, None)

    def tearDown(self):
        self._tmp.cleanup()

    # helpers
    def run_installer(self, *args, env=None, expect=None):
        process = subprocess.run([sys.executable, str(INSTALL_PY), *args],
                                 text=True, capture_output=True, env=env or self.env, timeout=300)
        try:
            payload = json.loads(process.stdout)
        except json.JSONDecodeError:
            self.fail(f"installer did not print JSON:\nstdout:\n{process.stdout}\nstderr:\n{process.stderr}")
        if expect is not None:
            self.assertEqual(process.returncode, expect,
                             f"exit code; stdout={process.stdout}\nstderr={process.stderr}")
        return process.returncode, payload

    def engine_args(self, *extra):
        return ["engine", "--source", "local", "--engine-dir", str(self.engine),
                "--install-dir", str(self.install_dir), "--skip-dependencies", "--json", *extra]

    def skill_args(self, *extra):
        return ["skill", "--install-dir", str(self.install_dir), "--config-dir", str(self.config_dir),
                "--skill-source", str(self.skill), "--skip-dependencies", "--json", *extra]

    def install_engine(self, *extra):
        return self.run_installer(*self.engine_args(*extra), expect=0)

    def install_skill(self, *extra, env=None, expect=0):
        return self.run_installer(*self.skill_args(*extra), env=env, expect=expect)

    def config(self):
        path = self.config_dir / ".claude.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def tree_hash(self, path: Path) -> str:
        digest = hashlib.sha256()
        for item in sorted(p for p in path.rglob("*") if p.is_file()):
            rel = item.relative_to(path)
            if any(part in {"__pycache__", ".DS_Store", ".git"} for part in rel.parts):
                continue
            digest.update(rel.as_posix().encode())
            digest.update(b"\0")
            digest.update(item.read_bytes())
            digest.update(b"\0")
        return digest.hexdigest()

    # engine
    def test_engine_dry_run_writes_nothing(self):
        _, payload = self.run_installer(*self.engine_args("--dry-run"), expect=0)
        self.assertEqual(payload["status"], "dry_run")
        self.assertFalse(self.install_dir.exists())

    def test_all_dry_run_reports_dry_run(self):
        _, payload = self.run_installer(
            "all", "--source", "local", "--engine-dir", str(self.engine),
            "--install-dir", str(self.install_dir), "--config-dir", str(self.config_dir),
            "--skill-source", str(self.skill), "--skip-dependencies", "--dry-run", "--json", expect=0)
        self.assertEqual(payload["status"], "dry_run")
        self.assertNotIn("incomplete", [step["status"] for step in payload["steps"]])
        self.assertFalse(self.install_dir.exists())

    def test_engine_install_and_rerun(self):
        _, first = self.install_engine()
        self.assertEqual(first["status"], "ok")
        self.assertTrue((self.install_dir / "manifest.json").is_file())
        self.assertTrue((self.install_dir / "start-mcp.sh").is_file())
        self.assertTrue(os.access(self.install_dir / "start-mcp.sh", os.X_OK))
        self.assertTrue((self.install_dir / "server" / "lian-mcp.py").is_file())
        self.assertEqual((self.install_dir / "lian-src").read_text().strip(),
                         str(self.engine / "src"))
        manifest = json.loads((self.install_dir / "manifest.json").read_text())
        self.assertEqual(manifest["engine"]["source"], "local")
        self.assertFalse(manifest["engine"]["managed_dir"])
        _, second = self.install_engine()
        self.assertEqual(second["status"], "ok")
        self.assertEqual(json.loads((self.install_dir / "manifest.json").read_text())["engine"],
                         manifest["engine"])

    def test_engine_failure_is_not_ready_then_retry_succeeds(self):
        bad_env = dict(self.env, FAKE_ENGINE_FAIL="1")
        rc, failed = self.run_installer(*self.engine_args(), env=bad_env)
        self.assertEqual(rc, 1)
        self.assertEqual(failed["status"], "failed")
        failed_step = [s for s in failed["steps"] if s["status"] == "failed"][-1]
        self.assertIn("fix", failed_step)
        self.assertFalse((self.install_dir / "manifest.json").exists())
        self.assertFalse((self.install_dir / "start-mcp.sh").exists())
        _, retried = self.install_engine()
        self.assertEqual(retried["status"], "ok")
        self.assertTrue((self.install_dir / "manifest.json").is_file())

    def test_missing_parser_is_reported(self):
        (self.engine / "src" / "lian" / "lib" / "linux_x86_64" / "python.so").unlink()
        rc, payload = self.run_installer(*self.engine_args())
        self.assertEqual(rc, 1)
        parser = [s for s in payload["steps"] if s["name"] == "parser"][-1]
        self.assertEqual(parser["status"], "failed")
        self.assertIn("python.so", parser["detail"])

    def test_incompatible_checkout_rejected_before_creating_runtime(self):
        (self.engine / "src" / "lian" / "agent" / "mcp_server.py").unlink()
        _, payload = self.run_installer(*self.engine_args(), expect=1)
        self.assertTrue(any("native MCP runtime" in step["detail"] for step in payload["steps"]))
        self.assertFalse(self.install_dir.exists())

    def test_unpinned_git_install_stops_before_creating_runtime(self):
        _, payload = self.run_installer(*self.engine_args("--source", "git"), expect=1)
        self.assertTrue(any("--commit" in step.get("fix", "") for step in payload["steps"]))
        self.assertFalse(self.install_dir.exists())

    def test_wheel_source_dry_run_and_missing_wheel(self):
        args = ["engine", "--source", "wheel", "--install-dir", str(self.install_dir),
                "--json", "--dry-run"]
        rc, payload = self.run_installer(*args, expect=1)
        step = [s for s in payload["steps"] if s["name"] == "engine_source"][-1]
        self.assertEqual(step["status"], "failed")
        self.assertIn("--wheel", step["detail"])
        wheel = make_minimal_wheel(self.root / "lian_analyzer-0.1.0-py3-none-linux_x86_64.whl")
        rc, payload = self.run_installer(*args, "--wheel", str(wheel), expect=0)
        self.assertEqual(payload["status"], "dry_run")
        self.assertFalse(self.install_dir.exists())

    def test_wrong_platform_and_bad_wheels_rejected_before_writes(self):
        win = make_minimal_wheel(self.root / "lian_analyzer-0.1.0-py3-none-win_amd64.whl", "win_amd64")
        _, payload = self.run_installer("engine", "--source", "wheel", "--wheel", str(win),
                                        "--install-dir", str(self.install_dir), "--dry-run", "--json", expect=1)
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["steps"][-1]["name"], "wheel_preflight")
        self.assertFalse(self.install_dir.exists())
        bad = self.root / "lian_analyzer-0.1.0-py3-none-linux_x86_64.whl"
        make_minimal_wheel(bad, "linux_x86_64", internal_tag="win_amd64")
        _, payload = self.run_installer("engine", "--source", "wheel", "--wheel", str(bad),
                                        "--install-dir", str(self.install_dir), "--json", expect=1)
        self.assertFalse(self.install_dir.exists())

    # skill
    def test_skill_without_engine_is_incomplete_then_completes(self):
        _, first = self.install_skill()
        self.assertEqual(first["status"], "incomplete")
        target = self.config_dir / "skills" / "lian"
        self.assertTrue((target / "SKILL.md").is_file())
        self.assertTrue((target / "references" / "installation.md").is_file())
        self.assertNotIn("lian-skill", self.config().get("mcpServers", {}))
        self.install_engine()
        _, second = self.install_skill()
        self.assertEqual(second["status"], "ok")
        entry = self.config()["mcpServers"]["lian-skill"]
        self.assertEqual(entry["command"], str(self.install_dir / "start-mcp.sh"))
        self.assertTrue(second["result"]["requires_new_session"])

    def test_skill_install_is_idempotent(self):
        self.install_engine()
        self.install_skill()
        _, again = self.install_skill()
        self.assertEqual(again["status"], "ok")
        servers = self.config()["mcpServers"]
        self.assertEqual([name for name in servers if name == "lian-skill"], ["lian-skill"])
        self.assertEqual(len(servers), 1)
        files_step = [s for s in again["steps"] if s["name"] == "skill_files"][-1]
        self.assertIn("already installed", files_step["detail"])
        manifest = json.loads((self.install_dir / "manifest.json").read_text())
        self.assertEqual(len(manifest["managed_entries"]), 2)
        self.assertEqual({entry["kind"] for entry in manifest["managed_entries"]}, {"skill", "mcp"})

    def test_skill_conflict_with_unmanaged_copy_keeps_it(self):
        target = self.config_dir / "skills" / "lian"
        target.mkdir(parents=True)
        (target / "SKILL.md").write_text("---\nname: lian\ndescription: other\n---\nother content\n",
                                         encoding="utf-8")
        rc, payload = self.run_installer(*self.skill_args())
        self.assertEqual(rc, 1)
        self.assertEqual(payload["status"], "failed")
        files_step = [s for s in payload["steps"] if s["name"] == "skill_files"][-1]
        self.assertIn("different Lian Skill already exists", files_step["detail"])
        self.assertIn("other content", (target / "SKILL.md").read_text(encoding="utf-8"))

    def test_mcp_entry_owned_by_another_install_is_a_conflict(self):
        self.install_engine()
        self.config_dir.mkdir(parents=True, exist_ok=True)
        (self.config_dir / ".claude.json").write_text(json.dumps({
            "mcpServers": {"lian-skill": {"command": "/somewhere/else/start-mcp.sh", "args": []}}
        }), encoding="utf-8")
        rc, payload = self.run_installer(*self.skill_args())
        self.assertEqual(rc, 1)
        step = [s for s in payload["steps"] if s["name"] == "mcp_registration"][-1]
        self.assertEqual(step["status"], "failed")
        self.assertIn("another installation", step["detail"])
        self.assertIn("fix", step)
        self.assertEqual(self.config()["mcpServers"]["lian-skill"]["command"],
                         "/somewhere/else/start-mcp.sh")

    def test_registration_failure_then_retry(self):
        self.install_engine()
        failing_env = dict(self.env, FAKE_CLAUDE_ADD_FAIL="1")
        rc, failed = self.run_installer(*self.skill_args(), env=failing_env)
        self.assertEqual(rc, 1)
        self.assertEqual(failed["status"], "failed")
        self.assertNotIn("lian-skill", self.config().get("mcpServers", {}))
        _, retried = self.install_skill()
        self.assertEqual(retried["status"], "ok")
        self.assertEqual(len(self.config()["mcpServers"]), 1)

    def test_upgrade_and_failed_upgrade_keeps_previous_copy(self):
        self.install_engine()
        _, first = self.install_skill()
        target = self.config_dir / "skills" / "lian"
        old_hash = self.tree_hash(target)
        self.assertEqual(old_hash, first["result"]["skill"]["tree_hash"])
        # valid change -> upgraded because the current copy matches the recorded hash
        with (self.skill / "SKILL.md").open("a", encoding="utf-8") as handle:
            handle.write("\n<!-- upgrade marker -->\n")
        _, upgraded = self.install_skill()
        self.assertEqual(upgraded["status"], "ok")
        new_hash = self.tree_hash(target)
        self.assertNotEqual(new_hash, old_hash)
        self.assertIn("upgrade marker", (target / "SKILL.md").read_text(encoding="utf-8"))
        # invalid change -> validation fails before anything is copied
        with (self.skill / "SKILL.md").open("a", encoding="utf-8") as handle:
            handle.write("\nSee [missing](references/does-not-exist.md).\n")
        rc, broken = self.run_installer(*self.skill_args())
        self.assertEqual(rc, 1)
        self.assertEqual(broken["status"], "failed")
        self.assertEqual(self.tree_hash(target), new_hash)
        self.assertNotIn("does-not-exist", (target / "SKILL.md").read_text(encoding="utf-8"))

    def test_skill_dry_run_writes_nothing(self):
        self.install_engine()
        _, payload = self.run_installer(*self.skill_args("--dry-run"), expect=0)
        self.assertEqual(payload["status"], "dry_run")
        self.assertFalse((self.config_dir / "skills" / "lian").exists())
        self.assertNotIn("lian-skill", self.config().get("mcpServers", {}))

    def test_project_scope_uses_project_claude_dir(self):
        self.install_engine()
        rc, payload = self.run_installer(
            "skill", "--install-dir", str(self.install_dir), "--config-dir", str(self.config_dir),
            "--skill-source", str(self.skill), "--skip-dependencies", "--json",
            "--scope", "project", "--project-dir", str(self.project_dir), expect=0)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue((self.project_dir / ".claude" / "skills" / "lian" / "SKILL.md").is_file())
        mcp_file = self.project_dir / ".mcp.json"
        self.assertTrue(mcp_file.is_file())
        self.assertEqual(json.loads(mcp_file.read_text())["mcpServers"]["lian-skill"]["command"],
                         str(self.install_dir / "start-mcp.sh"))

    def test_project_registration_and_uninstall_with_existing_user_registration(self):
        self.install_engine()
        self.install_skill()
        project_args = ("--scope", "project", "--project-dir", str(self.project_dir))
        self.install_skill(*project_args)
        config = self.project_dir / ".mcp.json"
        self.assertIn("lian-skill", json.loads(config.read_text())["mcpServers"])
        _, report = self.install_skill(*project_args, "--uninstall")
        self.assertEqual(report["status"], "ok")
        self.assertNotIn("lian-skill", json.loads(config.read_text())["mcpServers"])
        self.assertIn("lian-skill", self.config()["mcpServers"])

    def test_real_skill_source_passes_validation(self):
        self.install_engine()
        rc, payload = self.run_installer(
            "skill", "--install-dir", str(self.install_dir), "--config-dir", str(self.config_dir),
            "--skip-dependencies", "--json", expect=0)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue((self.config_dir / "skills" / "lian" / "references" / "dataflow.md").is_file())

    # codex host
    def codex_args(self, *extra):
        return ["skill", "--host", "codex", "--install-dir", str(self.install_dir),
                "--config-dir", str(self.root / "codex-config"), "--skill-source", str(self.skill),
                "--skip-dependencies", "--json", *extra]

    def test_codex_user_scope_registers_config_and_is_idempotent(self):
        self.install_engine()
        home = self.root / "home"
        env = dict(self.env, HOME=str(home))
        env.pop("CODEX_HOME", None)
        _, payload = self.run_installer(*self.codex_args(), env=env, expect=0)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue((home / ".agents" / "skills" / "lian" / "SKILL.md").is_file())
        config = (self.root / "codex-config" / "config.toml").read_text()
        self.assertIn("[mcp_servers.lian-skill]", config)
        self.assertIn(str(self.install_dir / "start-mcp.sh"), config)
        self.assertIn("tool_timeout_sec = 600", config)
        _, again = self.run_installer(*self.codex_args(), env=env, expect=0)
        self.assertEqual(again["status"], "ok")
        config_again = (self.root / "codex-config" / "config.toml").read_text()
        self.assertEqual(config_again.count("[mcp_servers.lian-skill]"), 1)
        self.assertEqual(config_again, config)

    def test_codex_conflicting_section_is_reported(self):
        self.install_engine()
        home = self.root / "home"
        env = dict(self.env, HOME=str(home))
        config_dir = self.root / "codex-config"
        config_dir.mkdir()
        original = '[mcp_servers.lian-skill]\ncommand = "/somewhere/else/start-mcp.sh"\nargs = []\n'
        (config_dir / "config.toml").write_text(original)
        rc, payload = self.run_installer(*self.codex_args(), env=env)
        self.assertEqual(rc, 1)
        step = [s for s in payload["steps"] if s["name"] == "mcp_registration"][-1]
        self.assertEqual(step["status"], "failed")
        self.assertIn("another installation", step["detail"])
        self.assertEqual((config_dir / "config.toml").read_text(), original)

    def test_codex_quoted_and_disabled_entries_preserve_config(self):
        self.install_engine()
        config_dir = self.root / "codex-config"
        config_dir.mkdir()
        config = config_dir / "config.toml"
        env = dict(self.env, HOME=str(self.root / "home"))
        for command, enabled, expected in [
            ("/tmp/other", "true", 1),
            (str(self.install_dir / "start-mcp.sh"), "false", 1),
            (str(self.install_dir / "start-mcp.sh"), "true", 0),
        ]:
            with self.subTest(command=command, enabled=enabled):
                original = '[mcp_servers."lian-skill"]\ncommand = ' + json.dumps(command) + f"\nenabled = {enabled}\n"
                config.write_text(original, encoding="utf-8")
                self.run_installer(*self.codex_args(), env=env, expect=expected)
                self.assertEqual(config.read_text(encoding="utf-8"), original)

    def test_codex_project_scope_and_uninstall(self):
        self.install_engine()
        home = self.root / "home"
        env = dict(self.env, HOME=str(home))
        args = self.codex_args("--scope", "project", "--project-dir", str(self.project_dir))
        _, payload = self.run_installer(*args, env=env, expect=0)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue((self.project_dir / ".agents" / "skills" / "lian" / "SKILL.md").is_file())
        config = self.project_dir / ".codex" / "config.toml"
        self.assertIn("[mcp_servers.lian-skill]", config.read_text())
        _, removed = self.run_installer(*self.codex_args("--uninstall"), env=env, expect=0)
        self.assertEqual(removed["status"], "ok")
        self.assertFalse((self.project_dir / ".agents" / "skills" / "lian").exists())
        self.assertNotIn("[mcp_servers.lian-skill]", config.read_text())

    def test_windows_claude_executable_is_rejected(self):
        self.install_engine()
        win_bin = self.root / "winbin"
        win_bin.mkdir()
        target = win_bin / "claude.exe"
        target.write_text(CLAUDE_STUB, encoding="utf-8")
        target.chmod(target.stat().st_mode | stat.S_IEXEC)
        os.symlink(target, win_bin / "claude")
        env = dict(self.env, PATH=str(win_bin) + os.pathsep + self.env["PATH"])
        rc, payload = self.run_installer(*self.skill_args(), env=env)
        self.assertEqual(rc, 1)
        step = [s for s in payload["steps"] if s["name"] == "claude_cli"][-1]
        self.assertEqual(step["status"], "failed")
        self.assertIn("Windows executable", step["detail"])

    # uninstall
    def test_uninstall_removes_only_managed_entries(self):
        self.install_engine()
        self.install_skill()
        target = self.config_dir / "skills" / "lian"
        self.assertTrue(target.exists())
        _, removed_skill = self.run_installer(*self.skill_args("--uninstall"), expect=0)
        self.assertEqual(removed_skill["status"], "ok")
        self.assertFalse(target.exists())
        self.assertNotIn("lian-skill", self.config().get("mcpServers", {}))
        _, removed_engine = self.run_installer(*self.engine_args("--uninstall"), expect=0)
        self.assertEqual(removed_engine["status"], "ok")
        self.assertFalse((self.install_dir / "venv").exists())
        self.assertFalse((self.install_dir / "start-mcp.sh").exists())
        self.assertFalse((self.install_dir / "manifest.json").exists())
        self.assertTrue((self.engine / "src" / "lian" / "main.py").is_file())

    def test_uninstall_refuses_modified_skill(self):
        self.install_engine()
        self.install_skill()
        target = self.config_dir / "skills" / "lian"
        with (target / "SKILL.md").open("a", encoding="utf-8") as handle:
            handle.write("\nuser edit\n")
        rc, payload = self.run_installer(*self.skill_args("--uninstall"))
        self.assertEqual(rc, 1)
        self.assertTrue(target.exists())
        self.assertIn("lian-skill", self.config()["mcpServers"])

    def test_engine_uninstall_preserves_reused_venv_and_modified_launcher(self):
        venv = self.install_dir / "venv"
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
        note = venv / "note.txt"
        note.write_text("pre-existing", encoding="utf-8")
        self.install_engine()
        launcher = self.install_dir / "start-mcp.sh"
        with launcher.open("a", encoding="utf-8") as handle:
            handle.write("\n# user change\n")
        self.run_installer(*self.engine_args("--uninstall"), expect=0)
        self.assertEqual(note.read_text(encoding="utf-8"), "pre-existing")
        self.assertIn("# user change", launcher.read_text(encoding="utf-8"))

    def test_engine_uninstall_preserves_modified_owned_venv(self):
        self.install_engine()
        note = self.install_dir / "venv" / "note.txt"
        note.write_text("added after install", encoding="utf-8")
        self.run_installer(*self.engine_args("--uninstall"), expect=0)
        self.assertEqual(note.read_text(encoding="utf-8"), "added after install")


if __name__ == "__main__":
    unittest.main(verbosity=2)
