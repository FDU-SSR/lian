#!/usr/bin/env python3

import contextlib
import hashlib
import importlib.util
import inspect
import io
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNTIME_SRC = REPO_ROOT / "skills" / "agent-runtime" / "src"
SKILL_DIR = REPO_ROOT / "skills" / "lian"

if str(RUNTIME_SRC) not in sys.path:
    sys.path.insert(0, str(RUNTIME_SRC))

from lian_skill_runtime import api, engine, platform_rules
from lian_skill_runtime.agent import cli, errors, languages, queries, workspace


def _load_setup_module():
    spec = importlib.util.spec_from_file_location("lian_skill_setup", SKILL_DIR / "setup.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _make_valid_wheel(path: Path) -> str:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("lian_analyzer-0.1.0.dist-info/WHEEL", "Tag: py3-none-linux_x86_64\n")
        zf.writestr("lian_skill_runtime/engine/lib/linux_x86_64/python.so", b"\x7fELF")
        zf.writestr("lian_skill_runtime/entry.py", "")
        zf.writestr("lian_skill_runtime/capabilities.json", "{}")
        zf.writestr("lian_skill_runtime/engine/src/lian/main.py", "")
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestSkillRuntimeEngine(unittest.TestCase):
    def test_settings_merges_all_yaml_files_and_rewrites_unit_path(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed in this Python interpreter")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_engine = root / "fake_engine"
            (fake_engine / "src").mkdir(parents=True)
            (fake_engine / "lib").mkdir(parents=True)
            default_settings = fake_engine / "default_settings"
            default_settings.mkdir(parents=True)

            for name in ("source.yaml", "sink.yaml", "propagation.yaml", "entry.yaml", "icall.yaml", "source_from_code.yaml"):
                (default_settings / name).write_text("[]\n", encoding="utf-8")

            extra = root / "extra_rules"
            extra.mkdir()
            orig_file = str((root / "proj" / "app.py").resolve())
            staged_file = str((root / "staged" / "app.py").resolve())
            (extra / "source.yaml").write_text(
                yaml.safe_dump([{"lang": "python", "rules": [{"operation": "call_stmt", "name": "input", "unit_path": orig_file}]}]),
                encoding="utf-8",
            )
            (extra / "entry.yaml").write_text(
                yaml.safe_dump([{"lang": "python", "method_list": ["main"]}]),
                encoding="utf-8",
            )
            (extra / "icall.yaml").write_text(
                yaml.safe_dump([{"lang": "javascript", "method": "then", "args": "%arg0"}]),
                encoding="utf-8",
            )
            (extra / "source_from_code.yaml").write_text(
                yaml.safe_dump([{"lang": "python", "rules": [{"unit_path": orig_file, "line_num": 5, "symbol_name": "custom_src"}]}]),
                encoding="utf-8",
            )

            scratch = root / "scratch"
            scratch.mkdir()
            with patch.object(engine, "ENGINE_ROOT", fake_engine):
                out_root, out_settings = engine._settings(
                    {"additional_settings": str(extra)},
                    scratch,
                    {staged_file: orig_file},
                )

            self.assertEqual(out_root, fake_engine)

            merged_source = yaml.safe_load((out_settings / "source.yaml").read_text(encoding="utf-8"))
            self.assertEqual(merged_source[0]["rules"][0]["unit_path"], staged_file)
            merged_entry = yaml.safe_load((out_settings / "entry.yaml").read_text(encoding="utf-8"))
            self.assertEqual(merged_entry[0]["method_list"], ["main"])
            merged_icall = yaml.safe_load((out_settings / "icall.yaml").read_text(encoding="utf-8"))
            self.assertEqual(merged_icall[0]["method"], "then")
            merged_code_src = yaml.safe_load((out_settings / "source_from_code.yaml").read_text(encoding="utf-8"))
            self.assertEqual(merged_code_src[0]["rules"][0]["unit_path"], staged_file)
            self.assertEqual(merged_code_src[0]["rules"][0]["symbol_name"], "custom_src")

            try:
                from lian.taint.rule_manager import RuleManager
            except ImportError:
                RuleManager = None
            if RuleManager is not None:
                manager = RuleManager(str(out_settings))
                self.assertTrue(
                    any(
                        r.symbol_name == "custom_src" and r.unit_path == staged_file
                        for r in manager.all_sources_from_code
                    ),
                    f"RuleManager did not load source_from_code.yaml: {manager.all_sources_from_code}",
                )


class TestSkillWorkspaceAndFixes(unittest.TestCase):
    def test_settings_snapshot_invalidates_reuse_and_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            proj.mkdir()
            (proj / "app.py").write_text("x = 1\n", encoding="utf-8")
            rules_dir = root / "rules"
            rules_dir.mkdir()
            sink_file = rules_dir / "sink.yaml"
            sink_file.write_text("- lang: python\n  rules: []\n", encoding="utf-8")

            ws = workspace.Workspace(root / "ws")
            results_dir = root / "results"
            (results_dir / "frontend").mkdir(parents=True)
            options = workspace.normalize_options({"additional_settings": str(rules_dir)})
            key = workspace.run_key(str(proj), "python")
            snap_src = workspace.project_snapshot(str(proj), [".py"])
            snap_before = workspace.settings_snapshot(options)
            self.assertTrue(snap_before)

            ws.save_runs({
                "current": key,
                "runs": {
                    key: {
                        "key": key,
                        "path": str(proj),
                        "language": "python",
                        "results": str(results_dir),
                        "snapshot": snap_src,
                        "engine_version": workspace.__version__,
                        "engine_layout": "stock-checkout",
                        "options": options,
                        "settings_snapshot": snap_before,
                        "scan": {"include": [], "respect_gitignore": True},
                    }
                },
            })

            self.assertIsNotNone(ws._existing_reusable(str(proj), "python", options, snap_src, [], True))
            st_ok = ws.status(str(proj), "python")
            self.assertEqual(st_ok["status"], "valid")
            self.assertTrue(st_ok["settings_snapshot_valid"])

            sink_file.write_text("- lang: python\n  rules:\n    - name: eval\n", encoding="utf-8")
            self.assertNotEqual(workspace.settings_snapshot(options), snap_before)
            self.assertIsNone(ws._existing_reusable(str(proj), "python", options, snap_src, [], True))
            st_stale = ws.status(str(proj), "python")
            self.assertEqual(st_stale["status"], "stale")
            self.assertFalse(st_stale["settings_snapshot_valid"])

    def test_clean_preserves_running_async_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = workspace.Workspace(Path(tmp) / "ws")
            slot = ws.dir / "runs" / "abc123"
            running_gen = slot / "analysis-running"
            orphan_gen = slot / "analysis-orphan"
            running_gen.mkdir(parents=True)
            orphan_gen.mkdir(parents=True)
            (running_gen / "job.json").write_text(json.dumps({
                "key": "abc123", "path": "/tmp/p", "language": "python",
                "done": str(running_gen / "done.json"), "pid": os.getpid(),
            }), encoding="utf-8")

            report = ws.clean()
            self.assertTrue(running_gen.is_dir())
            self.assertFalse(orphan_gen.exists())
            self.assertIn(str(orphan_gen), report["removed"])
            self.assertNotIn(str(running_gen), report["removed"])

    def test_clean_preserves_active_sync_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = workspace.Workspace(Path(tmp) / "ws")
            slot = ws.dir / "runs" / "sync123"
            live_gen = slot / "analysis-live"
            dead_gen = slot / "analysis-dead"
            live_gen.mkdir(parents=True)
            dead_gen.mkdir(parents=True)
            (live_gen / ".active.pid").write_text(str(os.getpid()), encoding="utf-8")
            (dead_gen / ".active.pid").write_text("99999999", encoding="utf-8")

            report = ws.clean()
            self.assertTrue(live_gen.is_dir())
            self.assertFalse(dead_gen.exists())
            self.assertIn(str(dead_gen), report["removed"])
            self.assertNotIn(str(live_gen), report["removed"])

    def test_finalize_job_revalidates_live_pid_without_deleting(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = workspace.Workspace(Path(tmp) / "ws")
            proj = Path(tmp) / "proj"
            proj.mkdir()
            slot = ws.dir / "runs" / "job123"
            gen = slot / "analysis-livejob"
            gen.mkdir(parents=True)
            job_file = gen / "job.json"
            job_data = {
                "key": "job123", "path": str(proj), "language": "python",
                "results": str(gen / "lian_workspace"),
                "done": str(gen / "done.json"), "log": str(gen / "engine.log"),
                "pid": os.getpid(),
            }
            job_file.write_text(json.dumps(job_data), encoding="utf-8")

            stale = {**job_data, "_job_file": str(job_file), "_generation": str(gen), "_state": "lost"}
            res = ws._finalize_job(stale)
            self.assertIsInstance(res, dict)
            self.assertTrue(res.get("_still_running"))
            self.assertTrue(gen.is_dir())

            st = ws.status(str(proj), "python", wait=False)
            self.assertEqual(st["status"], "running")

    def test_query_trace_and_flows_forward_language_on_multilang_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws = workspace.Workspace(ws_dir)
            ws.save_runs({"current": "py-run", "runs": {
                "py-run": {
                    "key": "py-run", "path": tmp, "language": "python",
                    "results": tmp, "snapshot": "s1", "finished": "2026-01-01",
                },
                "js-run": {
                    "key": "js-run", "path": tmp, "language": "javascript",
                    "results": tmp, "snapshot": "s2", "finished": "2026-01-02",
                },
            }})
            calls = []

            def fake_trace(self, path, sf, sl, ss, uf, ul, us, language=None):
                calls.append(("trace_value", language))
                return {"status": "observed", "source": {"file": sf, "line": sl, "symbol": ss},
                        "use": {"file": uf, "line": ul, "symbol": us},
                        "paths": [], "paths_omitted": 0, "reaching_definitions": []}

            def fake_from(self, path, sf, sl, ss, language=None):
                calls.append(("flows_from", language))
                return {"status": "observed", "source": {"file": sf, "line": sl, "symbol": ss},
                        "uses": [], "uses_omitted": 0, "paths": []}

            def fake_to(self, path, uf, ul, us, language=None):
                calls.append(("flows_to", language))
                return {"status": "observed", "use": {"file": uf, "line": ul, "symbol": us},
                        "sources": [], "sources_omitted": 0, "paths": []}

            with patch.object(queries.QueryService, "trace_value", fake_trace), \
                 patch.object(queries.QueryService, "flows_from", fake_from), \
                 patch.object(queries.QueryService, "flows_to", fake_to):
                for kind, extra_args, kw in (
                    ("trace-value", dict(source_file="a.js", source_line=1, source_symbol="x",
                                         use_file="a.js", use_line=2, use_symbol="y"),
                     dict(source_file="a.js", source_line=1, source_symbol="x",
                          use_file="a.js", use_line=2, use_symbol="y")),
                    ("flows-from", dict(source_file="a.js", source_line=1, source_symbol="x"),
                     dict(source_file="a.js", source_line=1, source_symbol="x")),
                    ("flows-to", dict(use_file="a.js", use_line=2, use_symbol="y"),
                     dict(use_file="a.js", use_line=2, use_symbol="y")),
                ):
                    ns = SimpleNamespace(
                        query_command=kind, json=True, workspace=str(ws_dir),
                        run_id=None, project=tmp, language="javascript", path=tmp, **extra_args,
                    )
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(cli.run_query(ns), errors.EXIT_OK)
                    res = api.query(kind, workspace=ws_dir, project=tmp, language="javascript", path=tmp, **kw)
                    self.assertEqual(res["status"], "observed")

            self.assertEqual(
                calls,
                [
                    ("trace_value", "javascript"), ("trace_value", "javascript"),
                    ("flows_from", "javascript"), ("flows_from", "javascript"),
                    ("flows_to", "javascript"), ("flows_to", "javascript"),
                ],
            )
            try:
                from lian_skill_runtime.agent import mcp_server
            except ImportError:
                mcp_server = None
            if mcp_server is not None:
                for fn in (mcp_server.trace_value, mcp_server.flows_from, mcp_server.flows_to):
                    self.assertIn("language", inspect.signature(fn).parameters)

    def test_project_snapshot_does_not_cache_within_racy_window(self):
        from lian_skill_runtime.agent import value_trace
        import time

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fresh = root / "fresh.py"
            fresh.write_text("x = 1\n", encoding="utf-8")
            old = root / "old.py"
            old.write_text("y = 2\n", encoding="utf-8")
            past = time.time() - 10.0
            os.utime(old, (past, past))

            fresh_key = str(fresh.resolve())
            old_key = str(old.resolve())
            value_trace._STAT_HASH_CACHE.pop(fresh_key, None)
            value_trace._STAT_HASH_CACHE.pop(old_key, None)
            try:
                value_trace.project_snapshot(str(fresh), [".py"])
                self.assertNotIn(fresh_key, value_trace._STAT_HASH_CACHE)
                value_trace.project_snapshot(str(old), [".py"])
                self.assertIn(old_key, value_trace._STAT_HASH_CACHE)
            finally:
                value_trace._STAT_HASH_CACHE.pop(fresh_key, None)
                value_trace._STAT_HASH_CACHE.pop(old_key, None)

    def test_is_parser_available_supports_pypi_grammars_without_so(self):
        from lian_skill_runtime import capabilities as caps_mod
        from lian.config import config

        def fake_find_spec(name, *args, **kwargs):
            return object() if name == "tree_sitter_python" else None

        with tempfile.TemporaryDirectory() as empty_so_dir:
            with patch.object(engine, "load_engine", return_value=None), \
                 patch.object(caps_mod, "load_engine", return_value=None), \
                 patch.object(config, "LANG_SO_DIR", empty_so_dir), \
                 patch.object(importlib.util, "find_spec", side_effect=fake_find_spec), \
                 patch.dict(os.environ, {}, clear=False):
                os.environ.pop("LIAN_PARSER_BACKEND", None)
                self.assertTrue(engine.is_parser_available("python"))
                caps = caps_mod.current_capabilities()
                self.assertTrue(caps["parse"]["python"]["available"])
            with patch.object(engine, "load_engine", return_value=None), \
                 patch.object(caps_mod, "load_engine", return_value=None), \
                 patch.object(config, "LANG_SO_DIR", empty_so_dir), \
                 patch.object(importlib.util, "find_spec", side_effect=fake_find_spec), \
                 patch.dict(os.environ, {"LIAN_PARSER_BACKEND": "so"}, clear=False):
                self.assertFalse(engine.is_parser_available("python"))

    def test_cli_query_error_uses_subcommand_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = SimpleNamespace(
                query_command="methods", json=True, workspace=tmp,
                run_id="does-not-exist", project=None, language=None,
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.run_query(args)
            self.assertNotEqual(rc, errors.EXIT_OK)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["command"], "query methods")
            self.assertEqual(payload["status"], "error")

    def test_cli_mcp_propagates_workspace_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "custom_ws"
            seen = {}
            fake_mod = types.ModuleType("lian_skill_runtime.agent.mcp_server")
            fake_mod.run = lambda: seen.setdefault("ws", os.environ.get("LIAN_WORKSPACE"))
            args = SimpleNamespace(mcp_command="serve", workspace=str(ws_dir))
            with patch.dict(sys.modules, {"lian_skill_runtime.agent.mcp_server": fake_mod}):
                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("LIAN_WORKSPACE", None)
                    rc = cli.run_mcp(args)
            self.assertEqual(rc, errors.EXIT_OK)
            self.assertEqual(seen["ws"], str(ws_dir.resolve()))

    def test_api_query_invalid_int_returns_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = workspace.Workspace(Path(tmp) / "ws")
            ws.save_runs({"current": "r1", "runs": {"r1": {
                "key": "r1", "path": tmp, "language": "python",
                "results": tmp, "snapshot": "", "finished": "now",
            }}})
            res = api.query("methods", workspace=ws.dir, offset="not-an-int")
            self.assertEqual(res["status"], "error")
            self.assertEqual(res["exit_code"], errors.EXIT_USAGE)

    def test_platform_rules_linux_only_support(self):
        self.assertTrue(platform_rules.is_supported("linux_x86_64"))
        self.assertFalse(platform_rules.is_supported("windows_x86_64"))
        self.assertFalse(hasattr(platform_rules, "legacy_launcher_name"))

    def test_render_notes_handles_missing_file(self):
        out = queries.render_notes({("/nonexistent/path/to/file.py", 1): ["source"]})
        self.assertTrue(any("unreadable" in line for line in out))

    def test_scan_files_excludes_host_skill_dirs_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app.py"
            app.write_text("x = 1\n", encoding="utf-8")
            for sub in (".agents/skills/lian/setup.py", ".claude/skills/lian/setup.py", ".codex/helper.py"):
                p = root / sub
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("y = 2\n", encoding="utf-8")
            found = languages.scan_files(root, [".py"])
            self.assertEqual([p.resolve() for p in found], [app.resolve()])
            included = languages.scan_files(root, [".py"], include=[".agents"])
            self.assertIn((root / ".agents/skills/lian/setup.py").resolve(), [p.resolve() for p in included])


class TestSkillSetupAndSchemas(unittest.TestCase):
    def test_validate_skill_dir_passes(self):
        setup_mod = _load_setup_module()
        setup_mod.validate_skill_dir(SKILL_DIR)

    def test_preflight_wheel_checks(self):
        setup_mod = _load_setup_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertFalse(setup_mod.preflight_wheel(root / "missing.whl")["ok"])

            bad_tag = root / "lian_analyzer-0.1.0-py3-none-win_amd64.whl"
            with zipfile.ZipFile(bad_tag, "w") as zf:
                zf.writestr("lian_analyzer-0.1.0.dist-info/WHEEL", "Tag: py3-none-win_amd64\n")
            self.assertFalse(platform_rules.preflight_wheel(bad_tag)["ok"])
            self.assertFalse(setup_mod.preflight_wheel(bad_tag)["ok"])

            legacy_whl = root / "lian_analyzer-0.1.0-py3-none-linux_x86_64.whl"
            with zipfile.ZipFile(legacy_whl, "w") as zf:
                zf.writestr("lian_analyzer-0.1.0.dist-info/WHEEL", "Tag: py3-none-linux_x86_64\n")
                zf.writestr("lian/lib/linux_x86_64/python.so", b"")
                zf.writestr("lian/entry.py", "")
                zf.writestr("lian/capabilities.json", "{}")
            self.assertIn("parser_missing", platform_rules.preflight_wheel(legacy_whl)["reasons"])
            self.assertIn("parser_missing", setup_mod.preflight_wheel(legacy_whl)["reasons"])

            good_whl = root / "lian_analyzer-0.1.0-py3-none-linux_x86_64.whl"
            sha = _make_valid_wheel(good_whl)
            self.assertTrue(setup_mod.preflight_wheel(good_whl, expected_sha256=sha)["ok"])
            self.assertIn("checksum_mismatch", setup_mod.preflight_wheel(good_whl, expected_sha256="0" * 64)["reasons"])

    def test_codex_register_idempotent_and_unregister(self):
        setup_mod = _load_setup_module()
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            cfg = proj / ".codex" / "config.toml"
            cfg.parent.mkdir(parents=True)
            cfg.write_text('[model]\nname = "o3"\n', encoding="utf-8")
            launcher = Path(tmp) / "start-mcp.sh"
            args = SimpleNamespace(host="codex", scope="project", project_dir=str(proj), config_dir=None)

            reg1 = setup_mod.register(args, launcher)
            self.assertTrue(reg1.created)
            reg2 = setup_mod.register(args, launcher)
            self.assertFalse(reg2.created)
            self.assertEqual(setup_mod.inspect_registration(args, (launcher,)).status, "enabled")

            other = Path(tmp) / "other.sh"
            self.assertEqual(setup_mod.inspect_registration(args, (other,)).status, "conflict")
            with self.assertRaises(setup_mod.RegistrationError):
                setup_mod.register(args, other)

            self.assertTrue(setup_mod.unregister(args, launcher))
            self.assertIn('[model]', cfg.read_text(encoding="utf-8"))
            self.assertNotIn("lian-skill", cfg.read_text(encoding="utf-8"))

            cfg.write_text('[mcp_servers.lian-skill]\ncommand = "/x"\nenabled = false\n', encoding="utf-8")
            self.assertEqual(setup_mod.inspect_registration(args).status, "disabled")

    def test_detect_and_dry_run_cli(self):
        setup_mod = _load_setup_module()
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            install_dir = Path(tmp) / "install"
            with patch.object(shutil, "which", return_value=None):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = setup_mod.main(["--detect", "--json", "--install-dir", str(install_dir),
                                         "--host", "codex", "--scope", "project", "--project-dir", str(proj)])
                self.assertEqual(rc, 0)
                det = json.loads(buf.getvalue())
                self.assertEqual(det["command"], "runtime-detect")
                self.assertEqual(det["runtime"], "missing")
                self.assertTrue(det["platform_supported"])

                buf2 = io.StringIO()
                with contextlib.redirect_stdout(buf2):
                    rc2 = setup_mod.main(["--dry-run", "--json", "--install-dir", str(install_dir),
                                          "--host", "codex", "--scope", "project", "--project-dir", str(proj)])
                self.assertEqual(rc2, 0)
                dry = json.loads(buf2.getvalue())
                self.assertEqual(dry["status"], "dry_run")
                self.assertFalse(install_dir.exists())
                self.assertFalse((proj / ".agents" / "skills" / "lian").exists())

    def test_uninstall_dry_run_refuses_modified_and_removes_clean(self):
        setup_mod = _load_setup_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            install_dir = root / "install"
            rt_rel = "runtimes/0.1.0-1-1"
            rt_dir = install_dir / rt_rel
            rt_dir.mkdir(parents=True)
            launcher = install_dir / setup_mod.LAUNCHER_NAME
            launcher.write_text(setup_mod.LAUNCHER_TEXT, encoding="utf-8")
            launcher.chmod(0o755)
            setup_mod.write_pointer(install_dir, rt_rel)

            skill_copy = proj / ".agents" / "skills" / "lian"
            shutil.copytree(SKILL_DIR, skill_copy, ignore=shutil.ignore_patterns(*setup_mod.IGNORE_NAMES))
            args = SimpleNamespace(host="codex", scope="project", project_dir=str(proj), config_dir=None)
            setup_mod.register(args, launcher)
            cfg_path = setup_mod.host_config_path(args)

            manifest = {
                "schema_version": 1,
                "runtime": {
                    "version": "0.1.0", "runtime_dir": rt_rel,
                    "cli_path": str(rt_dir / "venv" / "bin" / "lian"),
                    "launcher": str(launcher), "launcher_managed": True,
                    "launcher_sha256": setup_mod.file_sha256(launcher),
                },
                "bootstrap": {
                    "host": "codex", "scope": "project", "launcher": str(launcher),
                    "config_path": str(cfg_path), "mcp_registered": True,
                },
                "skill_installations": [{
                    "host": "codex", "scope": "project", "target": str(skill_copy),
                    "tree_hash": setup_mod.tree_hash(skill_copy), "config_path": str(cfg_path),
                    "project_dir": str(proj), "launcher": str(launcher),
                    "managed": True, "registered": True, "mcp_managed": True, "version": "0.1.0",
                }],
            }
            setup_mod.write_manifest(install_dir, manifest)

            base_argv = ["--uninstall", "--json", "--install-dir", str(install_dir),
                         "--host", "codex", "--scope", "project", "--project-dir", str(proj)]

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(setup_mod.main([*base_argv, "--dry-run"]), 0)
            self.assertEqual(json.loads(buf.getvalue())["status"], "dry_run")
            self.assertTrue(skill_copy.is_dir())
            self.assertTrue(rt_dir.is_dir())

            # Locally modified Skill copy must block uninstall.
            marker = skill_copy / "LOCAL_EDIT.txt"
            marker.write_text("edited\n", encoding="utf-8")
            buf_refuse = io.StringIO()
            with contextlib.redirect_stdout(buf_refuse):
                self.assertEqual(setup_mod.main(base_argv), 1)
            self.assertTrue(skill_copy.is_dir())
            self.assertTrue(rt_dir.is_dir())

            # Clean copy uninstalls completely.
            marker.unlink()
            buf_ok = io.StringIO()
            with contextlib.redirect_stdout(buf_ok):
                self.assertEqual(setup_mod.main(base_argv), 0)
            res = json.loads(buf_ok.getvalue())
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["uninstalled"]["skill_removed"])
            self.assertTrue(res["uninstalled"]["mcp_unregistered"])
            self.assertTrue(res["uninstalled"]["runtime_removed"])
            self.assertTrue(res["uninstalled"]["launcher_removed"])
            self.assertTrue(res["uninstalled"]["pointer_removed"])
            self.assertTrue(res["uninstalled"]["manifest_removed"])
            self.assertFalse(skill_copy.exists())
            self.assertFalse(rt_dir.exists())
            self.assertNotIn("lian-skill", cfg_path.read_text(encoding="utf-8"))

    def test_prune_runtimes_keeps_current_and_previous(self):
        setup_mod = _load_setup_module()
        with tempfile.TemporaryDirectory() as tmp:
            install_dir = Path(tmp) / "install"
            for name in ("r-old", "r-prev", "r-curr"):
                (install_dir / "runtimes" / name).mkdir(parents=True)
            setup_mod.write_manifest(install_dir, {"runtime": {
                "runtime_dir": "runtimes/r-curr",
                "previous": {"runtime_dir": "runtimes/r-prev"},
            }})
            report = setup_mod.prune_runtimes(install_dir)
            self.assertEqual(report["removed"], ["runtimes/r-old"])
            self.assertTrue((install_dir / "runtimes" / "r-curr").is_dir())
            self.assertTrue((install_dir / "runtimes" / "r-prev").is_dir())
            self.assertFalse((install_dir / "runtimes" / "r-old").exists())

    def test_exit_codes_schema_matches_constants(self):
        schema_path = RUNTIME_SRC / "lian_skill_runtime" / "schemas" / "exit_codes.json"
        data = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(
            {int(k) for k in data["codes"]},
            {
                errors.EXIT_OK, errors.EXIT_USAGE, errors.EXIT_ENV,
                errors.EXIT_STATE, errors.EXIT_ANALYSIS, errors.EXIT_QUERY,
            },
        )

    def test_mcp_server_surface_when_mcp_installed(self):
        try:
            from lian_skill_runtime.agent import mcp_server
        except ImportError:
            self.skipTest("mcp package not installed in this Python interpreter")
        self.assertFalse(hasattr(mcp_server, "SERVICE"))
        self.assertTrue(callable(mcp_server.find_callees))
        self.assertTrue(callable(mcp_server.run_status))
        params = inspect.signature(mcp_server.run_lian).parameters
        for expected in ("path", "language", "additional_settings", "force", "enable_context_budget", "cores"):
            self.assertIn(expected, params)
        if mcp_server.ToolAnnotations is not None:
            ro = getattr(mcp_server._READ_ONLY, "read_only_hint", getattr(mcp_server._READ_ONLY, "readOnlyHint", None))
            rw = getattr(mcp_server._CACHE_WRITE, "read_only_hint", getattr(mcp_server._CACHE_WRITE, "readOnlyHint", None))
            self.assertTrue(ro)
            self.assertFalse(rw)

    def test_live_mcp_probe_when_mcp_installed(self):
        try:
            import anyio  # noqa: F401
            import mcp  # noqa: F401
        except ImportError:
            self.skipTest("mcp/anyio not installed in this Python interpreter")
        setup_mod = _load_setup_module()
        with tempfile.TemporaryDirectory() as tmp:
            launcher = Path(tmp) / "probe-mcp.sh"
            ws = Path(tmp) / "ws"
            launcher.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                f'export PYTHONPATH="{RUNTIME_SRC}:${{PYTHONPATH:-}}"\n'
                f'export LIAN_WORKSPACE="{ws}"\n'
                f'exec "{sys.executable}" -c "from lian_skill_runtime.agent.mcp_server import run; run()"\n',
                encoding="utf-8",
            )
            launcher.chmod(0o755)
            ok, tools, detail = setup_mod.probe_mcp(launcher, python=sys.executable)
            self.assertTrue(ok, detail)
            self.assertTrue(setup_mod.REQUIRED_MCP_TOOLS <= set(tools))


class TestSkillEndToEnd(unittest.TestCase):
    def test_end_to_end_analyze_queries_trace_and_taint(self):
        try:
            import networkx  # noqa: F401
            import pandas  # noqa: F401
            import tree_sitter  # noqa: F401
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("Lian engine dependencies not installed in this Python interpreter")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            proj.mkdir()
            (proj / "app.py").write_text(
                "def dangerous(cmd):\n"
                "    return cmd\n\n"
                "def forward(x):\n"
                "    y = x\n"
                "    return dangerous(y)\n\n"
                "def main():\n"
                "    user = get_input()\n"
                "    return forward(user)\n",
                encoding="utf-8",
            )
            rules = root / "rules"
            rules.mkdir()
            (rules / "source.yaml").write_text(
                "- lang: python\n"
                "  rules:\n"
                "    - operation: call_stmt\n"
                "      name: get_input\n",
                encoding="utf-8",
            )
            (rules / "sink.yaml").write_text(
                "- lang: python\n"
                "  rules:\n"
                "    - operation: call_stmt\n"
                "      name: dangerous\n"
                "      target: [\\%arg0]\n",
                encoding="utf-8",
            )
            ws = workspace.Workspace(root / "ws")
            opts = workspace.normalize_options({"additional_settings": str(rules)})
            with patch.object(engine, "ENGINE_ROOT", REPO_ROOT):
                res = ws.analyze(str(proj), "python", opts, timeout=180)
                self.assertEqual(res["status"], "analyzed")
                self.assertGreaterEqual(res["taint_flows"], 1)

                res2 = ws.analyze(str(proj), "python", opts, timeout=180)
                self.assertEqual(res2["status"], "reused")

                svc = queries.QueryService(ws)
                methods = svc.list_methods()
                self.assertIn("forward", {m["name"] for m in methods["methods"]})
                self.assertIn("forward", svc.find_callers("dangerous")["callers"])
                self.assertTrue(svc.find_callees("main")["callees"])
                self.assertTrue(svc.call_path("main", "dangerous")["paths"])
                flows = svc.list_taint_flows()
                self.assertGreaterEqual(flows["total_flows"], 1)
                trace = svc.trace_value(str(proj), "app.py", 9, "user", "app.py", 6, "y")
                self.assertEqual(trace["status"], "observed")
                self.assertTrue(svc.annotate_flows(1))

                expected_app = str((proj / "app.py").resolve())
                taint_json = Path(ws.current_run_info()["results"]) / "taint" / "taint_data_flow.json"
                saved_flows = json.loads(taint_json.read_text(encoding="utf-8"))
                self.assertTrue(saved_flows)
                for flow in saved_flows:
                    self.assertEqual(flow["source_file_path"], expected_app)
                    self.assertEqual(flow["sink_file_path"], expected_app)
                    for step in flow.get("data_flow") or ():
                        self.assertEqual(step["file_path"], expected_app)

    def test_value_trace_cross_file_expr_and_ordered_flows_to(self):
        try:
            import networkx  # noqa: F401
            import pandas  # noqa: F401
            import tree_sitter  # noqa: F401
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("Lian engine dependencies not installed in this Python interpreter")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            proj.mkdir()
            (proj / "db.py").write_text(
                "def execute_sql(sql):\n"
                "    return f'RAN:{sql}'\n\n"
                "def run_query(query):\n"
                "    sql = query\n"
                "    return execute_sql(sql)\n",
                encoding="utf-8",
            )
            (proj / "app.py").write_text(
                "from db import run_query\n\n"
                "def get_user_input():\n"
                "    return 'user_data'\n\n"
                "def build_query(raw):\n"
                "    return 'SELECT ' + raw\n\n"
                "def ignore(x):\n"
                "    return 1\n\n"
                "def handle_request():\n"
                "    user_input = get_user_input()\n"
                "    ignored = ignore(user_input)\n"
                "    sink_ignored = ignored\n"
                "    q = build_query(user_input)\n"
                "    return run_query(q)\n\n"
                "handle_request()\n",
                encoding="utf-8",
            )
            ws = workspace.Workspace(root / "ws")
            with patch.object(engine, "ENGINE_ROOT", REPO_ROOT):
                res = ws.analyze(str(proj), "python", timeout=180)
                self.assertEqual(res["files"], 2)
                svc = queries.QueryService(ws)
                trace = svc.trace_value(str(proj), "app.py", 13, "user_input", "db.py", 6, "sql")
                self.assertEqual(trace["status"], "observed")
                self.assertTrue(trace["paths"])
                self.assertEqual(trace["paths"][0][0]["file"], "app.py")
                self.assertEqual(trace["paths"][0][-1]["file"], "db.py")

                param_trace = svc.trace_value(str(proj), "app.py", 13, "user_input", "db.py", 1, "sql")
                self.assertEqual(param_trace["status"], "observed")
                self.assertEqual(param_trace["paths"][0][-1]["file"], "db.py")
                self.assertEqual(param_trace["paths"][0][-1]["line"], 1)
                self.assertEqual(param_trace["paths"][0][-1]["operation"], "parameter_decl")

                param_back = svc.flows_to(str(proj), "db.py", 1, "sql")
                self.assertEqual(param_back["status"], "observed")
                self.assertIn("user_input", {s["symbol"] for s in param_back["sources"]})

                neg = svc.trace_value(str(proj), "app.py", 13, "user_input", "app.py", 15, "ignored")
                self.assertNotEqual(neg["status"], "observed")

                back = svc.flows_to(str(proj), "db.py", 6, "sql")
                self.assertEqual(back["status"], "observed")
                self.assertTrue(back["paths"])
                for path in back["paths"]:
                    # A call site may legitimately appear twice (call entry and return),
                    # but consecutive steps must not repeat and the final db.py tail must not cycle back to app.py.
                    keys = [(s["file"], s["line"], s["operation"]) for s in path]
                    for prev, curr in zip(keys, keys[1:]):
                        self.assertNotEqual(prev, curr, f"consecutive duplicate step in flows_to path: {path}")
                    db_keys = [k for k in keys if k[0] == "db.py"]
                    self.assertEqual(len(db_keys), len(set(db_keys)), f"duplicate db.py step in flows_to path: {path}")
                    if path[0]["file"] == "app.py":
                        first_db = next(i for i, s in enumerate(path) if s["file"] == "db.py")
                        self.assertTrue(all(s["file"] == "db.py" for s in path[first_db:]),
                                        f"flows_to path oscillated back out of db.py: {path}")

    def test_library_without_top_level_calls_warns_and_entry_yaml_works(self):
        try:
            import networkx  # noqa: F401
            import pandas  # noqa: F401
            import tree_sitter  # noqa: F401
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("Lian engine dependencies not installed in this Python interpreter")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "libproj"
            proj.mkdir()
            (proj / "db.py").write_text(
                "def execute_sql(sql):\n"
                "    return sql\n\n"
                "def run_query(query):\n"
                "    sql = query\n"
                "    return execute_sql(sql)\n",
                encoding="utf-8",
            )
            (proj / "app.py").write_text(
                "from db import run_query\n\n"
                "def handle_request():\n"
                "    return run_query('x')\n",
                encoding="utf-8",
            )
            entry_rules = root / "entry_rules"
            entry_rules.mkdir()
            (entry_rules / "entry.yaml").write_text(
                "- lang: python\n"
                "  method_list: [\"handle_request\"]\n",
                encoding="utf-8",
            )
            ws = workspace.Workspace(root / "ws")
            with patch.object(engine, "ENGINE_ROOT", REPO_ROOT):
                ws.analyze(str(proj), "python", timeout=180)
                svc = queries.QueryService(ws)
                self.assertIn("entry.yaml", svc.find_callers("execute_sql").get("note", ""))
                self.assertIn("entry.yaml", svc.find_callees("handle_request").get("note", ""))
                self.assertIn("entry.yaml", svc.call_path("handle_request", "execute_sql").get("note", ""))

                opts = workspace.normalize_options({"additional_settings": str(entry_rules)})
                ws.analyze(str(proj), "python", opts, timeout=180)
                svc = queries.QueryService(ws)
                self.assertIn("run_query", svc.find_callers("execute_sql")["callers"])
                self.assertTrue(svc.call_path("handle_request", "execute_sql")["paths"])

    def test_rw_lock_fast_snapshot_and_taint_path_restore(self):
        import time
        from lian_skill_runtime.agent import value_trace

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "proj"
            proj.mkdir()
            src = proj / "app.py"
            src.write_text("x = 123\n", encoding="utf-8")

            # 1. Reentrant lock and concurrent shared locks on two Workspace handles
            ws1 = workspace.Workspace(root / "ws")
            ws2 = workspace.Workspace(root / "ws")
            with ws1.lock(exclusive=False):
                with ws1.lock(exclusive=False):
                    with ws2.lock(exclusive=False):
                        pass
            with ws1.lock(exclusive=True):
                with ws1.lock(exclusive=False):
                    pass

            # 2. Fast snapshot skips hashing for settled files, catches same-size edits in racy window
            old_ts = time.time() - 10
            os.utime(src, (old_ts, old_ts))
            stats1 = value_trace.collect_file_stats(proj, [".py"])
            self.assertIsNotNone(stats1)
            snap1 = value_trace.project_snapshot(proj, [".py"])
            run_stub = {"path": str(proj), "language": "python", "snapshot": snap1, "file_stats": stats1, "scan": {}}
            self.assertTrue(ws1._snapshot_matches(run_stub))
            # Edit with same byte length right now (within 1s racy window)
            src.write_text("x = 456\n", encoding="utf-8")
            self.assertIsNone(value_trace.collect_file_stats(proj, [".py"]))
            self.assertFalse(ws1._snapshot_matches(run_stub))

            # 3. _restore_original_paths patches taint_data_flow.json and list_taint_flows exposes vuln_type
            res_dir = root / "res"
            (res_dir / "taint").mkdir(parents=True)
            fake_staged = "/tmp/lian-input-fake/proj/app.py"
            taint_file = res_dir / "taint" / "taint_data_flow.json"
            taint_file.write_text(json.dumps([{
                "source_stmt_id": 1, "sink_stmt_id": 2,
                "source_line": 1, "sink_line": 1,
                "source_file_path": fake_staged, "sink_file_path": fake_staged,
                "vuln_type": "SQLI",
                "data_flow": [{"stmt_id": 1, "start_line": 1, "file_path": fake_staged}],
            }]), encoding="utf-8")
            (res_dir / "frontend").mkdir(parents=True)
            import pandas as pd
            pd.DataFrame([{"module_id": 1, "original_path": fake_staged, "unit_path": fake_staged}]).to_feather(
                res_dir / "frontend" / "module_symbols"
            )
            with patch.object(engine, "ENGINE_ROOT", REPO_ROOT):
                engine._restore_original_paths(res_dir, {fake_staged: str(src.resolve())})
            patched = json.loads(taint_file.read_text(encoding="utf-8"))
            self.assertEqual(patched[0]["source_file_path"], str(src.resolve()))
            self.assertEqual(patched[0]["data_flow"][0]["file_path"], str(src.resolve()))

    def test_multilang_and_state_external_value_trace(self):
        try:
            import networkx  # noqa: F401
            import pandas  # noqa: F401
            import tree_sitter  # noqa: F401
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("Lian engine dependencies not installed in this Python interpreter")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. JavaScript value_trace end-to-end (non-Python run selection)
            js_proj = root / "js_proj"
            js_proj.mkdir()
            (js_proj / "app.js").write_text(
                "function pass(v) { return v; }\n"
                "function main() {\n"
                "  let user = getInput();\n"
                "  let out = pass(user);\n"
                "  return out;\n"
                "}\n"
                "main();\n",
                encoding="utf-8",
            )
            ws_js = workspace.Workspace(root / "ws_js")
            with patch.object(engine, "ENGINE_ROOT", REPO_ROOT):
                ws_js.analyze(str(js_proj), "javascript", timeout=180)
                svc_js = queries.QueryService(ws_js)
                js_trace = svc_js.trace_value(str(js_proj), "app.js", 3, "user", "app.js", 5, "out")
                self.assertEqual(js_trace["status"], "observed")

            # 2. Python object field + external call (str) propagation, while ignore() stays untraced
            py_proj = root / "py_proj"
            py_proj.mkdir()
            (py_proj / "app.py").write_text(
                "class Box:\n"
                "    pass\n\n"
                "def ignore(x):\n"
                "    return 1\n\n"
                "def main():\n"
                "    secret = get_secret()\n"
                "    box = Box()\n"
                "    box.val = secret\n"
                "    read_val = box.val\n"
                "    wrapped = str(read_val)\n"
                "    dropped = ignore(secret)\n"
                "    return wrapped, dropped\n\n"
                "main()\n",
                encoding="utf-8",
            )
            ws_py = workspace.Workspace(root / "ws_py")
            with patch.object(engine, "ENGINE_ROOT", REPO_ROOT):
                ws_py.analyze(str(py_proj), "python", timeout=180)
                svc_py = queries.QueryService(ws_py)
                t_ok = svc_py.trace_value(str(py_proj), "app.py", 8, "secret", "app.py", 14, "wrapped")
                self.assertEqual(t_ok["status"], "observed")
                t_drop = svc_py.trace_value(str(py_proj), "app.py", 8, "secret", "app.py", 14, "dropped")
                self.assertNotEqual(t_drop["status"], "observed")

    def test_value_trace_flow_sensitivity_sibling_isolation_and_lock_guard(self):
        try:
            import networkx  # noqa: F401
            import pandas  # noqa: F401
            import tree_sitter  # noqa: F401
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("Lian engine dependencies not installed in this Python interpreter")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = workspace.Workspace(root / "ws_lock")
            with ws.lock(exclusive=False):
                with self.assertRaises(RuntimeError):
                    with ws.lock(exclusive=True):
                        pass

            proj = root / "proj"
            proj.mkdir()
            (proj / "app.py").write_text(
                "class Box:\n"
                "    pass\n\n"
                "def reassign(user):\n"
                "    x = user\n"
                "    x = 'clean'\n"
                "    sink(x)\n\n"
                "def rev(user):\n"
                "    x = 'clean'\n"
                "    y = x\n"
                "    x = user\n"
                "    sink(y)\n\n"
                "def fields(user):\n"
                "    b = Box()\n"
                "    b.a = user\n"
                "    b.clean = 'ok'\n"
                "    good = b.a\n"
                "    bad = b.clean\n"
                "    sink(b)\n"
                "    sink(good)\n"
                "    sink(bad)\n\n"
                "def main():\n"
                "    u = input()\n"
                "    reassign(u)\n"
                "    rev(u)\n"
                "    fields(u)\n\n"
                "main()\n",
                encoding="utf-8",
            )
            ws_py = workspace.Workspace(root / "ws_py")
            with patch.object(engine, "ENGINE_ROOT", REPO_ROOT):
                ws_py.analyze(str(proj), "python", timeout=180)
                svc = queries.QueryService(ws_py)
                # Reassignment kill & reverse-time flow must not be observed
                self.assertEqual(svc.trace_value(str(proj), "app.py", 4, "user", "app.py", 7, "x")["status"], "no_path_observed")
                self.assertEqual(svc.trace_value(str(proj), "app.py", 9, "user", "app.py", 13, "y")["status"], "no_path_observed")
                # Sibling field isolation (both forward trace_value and backward flows_to)
                self.assertEqual(svc.trace_value(str(proj), "app.py", 15, "user", "app.py", 23, "bad")["status"], "no_path_observed")
                back_bad = svc.flows_to(str(proj), "app.py", 23, "bad")
                self.assertFalse(
                    any(s["symbol"] == "user" and s["line"] == 15 for s in back_bad["sources"]),
                    f"Sibling field leaked in flows_to: {back_bad['sources']}",
                )
                # Positive container flows must stay observed
                self.assertEqual(svc.trace_value(str(proj), "app.py", 15, "user", "app.py", 22, "good")["status"], "observed")
                self.assertEqual(svc.trace_value(str(proj), "app.py", 15, "user", "app.py", 21, "b")["status"], "observed")


if __name__ == "__main__":
    unittest.main()
