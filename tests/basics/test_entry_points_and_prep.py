#!/usr/bin/env python3

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import sys

from tests import _bootstrap  # noqa: F401
from lian.config import config
from lian.util import util


class TestYamlFastLoadAndEntryPointIndex(unittest.TestCase):
    def test_yaml_safe_load_matches_pyyaml_safe_load_on_entry_yaml(self):
        import yaml
        from lian.config import config

        entry_path = os.path.join(config.DEFAULT_SETTINGS, config.ENTRY_POINTS_FILE)
        with open(entry_path, "r") as f:
            expected = yaml.load(f, Loader=yaml.SafeLoader)
        with open(entry_path, "r") as f:
            actual = util.yaml_safe_load(f)
        self.assertEqual(actual, expected)

    def test_entry_point_filter_rule_by_unit_info_matches_legacy_semantics(self):
        from lian.basics.entry_points import EntryPointGenerator, EntryPointRule
        from lian.config import config

        gen = EntryPointGenerator.__new__(EntryPointGenerator)
        gen.options = SimpleNamespace(default_settings=config.DEFAULT_SETTINGS)
        gen.entry_point_rules = [
            EntryPointRule(lang="python", method_list=["%unit_init"]),
            EntryPointRule(lang="", method_list=["global_entry"]),
            EntryPointRule(lang="python", unit_name="server.py", method_list=["run"]),
            EntryPointRule(lang="python", unit_name="serv", unit_path="pkg/serv", method_list=["serve"]),
            EntryPointRule(lang="python", unit_name="server.py", exclude_paths=["/tests/"], method_list=["main"]),
            EntryPointRule(lang="python", unit_id=42, method_list=["by_id"]),
            EntryPointRule(lang="java", method_list=["main"]),
        ]
        gen.entry_point_results = set()
        gen._indexed_rule_count = -1
        gen._generic_rules_by_lang = {}
        gen._unit_name_rules_by_lang = {}

        def _legacy_filter(unit_info):
            uname = os.path.basename(unit_info.unit_path)
            out = []
            for rule in gen.entry_point_rules:
                if rule.is_lang_available and rule.lang != unit_info.lang:
                    continue
                if rule.unit_id >= 0 and rule.unit_id != unit_info.module_id:
                    continue
                if rule.is_unit_name_available and rule.unit_name not in uname:
                    continue
                if rule.is_unit_path_available and rule.unit_path not in unit_info.unit_path:
                    continue
                if rule.is_exclude_paths_available and any(ex in unit_info.unit_path for ex in rule.exclude_paths):
                    continue
                out.append(rule)
            return out

        units = [
            SimpleNamespace(lang="python", module_id=42, unit_path="/repo/pkg/server.py"),
            SimpleNamespace(lang="python", module_id=99, unit_path="/repo/tests/server.py"),
            SimpleNamespace(lang="python", module_id=7, unit_path="/repo/other.py"),
            SimpleNamespace(lang="java", module_id=8, unit_path="/repo/Main.java"),
        ]
        for u in units:
            self.assertEqual(gen.filter_rule_by_unit_info(u), _legacy_filter(u))

        # Appending a new rule invalidates the index automatically
        gen.entry_point_rules.append(EntryPointRule(lang="python", unit_name="other.py", method_list=["foo"]))
        u_dyn = units[2]
        self.assertEqual(gen.filter_rule_by_unit_info(u_dyn), _legacy_filter(u_dyn))


class TestEntryPointsAndPreparation(unittest.TestCase):
    def test_preparation_symlink_skips_git_and_non_incremental_hash(self):
        import os
        import tempfile
        from lian import preparation
        from lian.config import config as lian_config

        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            os.makedirs(os.path.join(repo_dir, ".git", "objects"))
            os.makedirs(os.path.join(repo_dir, "empty_sub"))
            os.makedirs(os.path.join(repo_dir, "src"))
            with open(os.path.join(repo_dir, ".git", "ignored.py"), "w") as f:
                f.write("x = 1\n")
            src_py = os.path.join(repo_dir, "src", "app.py")
            with open(src_py, "w") as f:
                f.write("def main():\n    return 1\n")

            ws1 = os.path.join(tmp, "ws_fast")
            opts1 = SimpleNamespace(
                workspace=ws1, force=True, quiet=True, incremental=False,
                strict_parse_mode=False, enable_header_preprocess=False,
                lang=["python"], lang_extensions=[".py"], in_path=[repo_dir], nomock=True,
            )
            for d in ("src", "externs", "frontend", "semantic_p1", "semantic_p2", "semantic_p3"):
                os.makedirs(os.path.join(ws1, d), exist_ok=True)
            wb1 = preparation.WorkspaceBuilder(opts1)
            dst_map1 = wb1.run()
            dst_app = os.path.abspath(os.path.join(ws1, lian_config.SOURCE_CODE_DIR, "repo", "src", "app.py"))
            self.assertFalse(os.path.exists(dst_app))
            self.assertEqual(dst_map1.get(dst_app), os.path.realpath(src_py))
            self.assertFalse(os.path.exists(os.path.join(ws1, lian_config.SOURCE_CODE_DIR, "repo", ".git")))
            self.assertFalse(os.path.exists(os.path.join(ws1, lian_config.SOURCE_CODE_DIR, "repo", "empty_sub")))

            fake_loader = SimpleNamespace(save_module_symbols=lambda rows: setattr(fake_loader, "rows", rows))
            msb1 = preparation.ModuleSymbolsBuilder(opts1, fake_loader, dst_map1)
            msb1.run()
            unit_rows = [r for r in fake_loader.rows if r.get("unit_id") and not r.get("is_extern")]
            self.assertEqual(len(unit_rows), 1)
            self.assertEqual(unit_rows[0]["unit_path"], dst_app)
            self.assertEqual(unit_rows[0]["original_path"], os.path.realpath(src_py))
            self.assertEqual(len(unit_rows[0]["hash"]), 64)

            ws2 = os.path.join(tmp, "ws_inc")
            opts2 = SimpleNamespace(**{**vars(opts1), "workspace": ws2, "incremental": True})
            wb2 = preparation.WorkspaceBuilder(opts2)
            dst_map2 = wb2.run()
            msb2 = preparation.ModuleSymbolsBuilder(opts2, fake_loader, dst_map2)
            msb2.run()
            unit_rows2 = [r for r in fake_loader.rows if r.get("unit_id") and not r.get("is_extern")]
            self.assertEqual(len(unit_rows2[0]["hash"]), 64)

    def test_preparation_parallel_bfs_deterministic_and_skips_vcs(self):
        from lian.preparation import WorkspaceBuilder

        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            ws_dir = os.path.join(tmp, "ws")
            os.makedirs(os.path.join(repo_dir, ".git", "objects"), exist_ok=True)
            os.makedirs(os.path.join(repo_dir, "b_dir", "nested"), exist_ok=True)
            os.makedirs(os.path.join(repo_dir, "a_dir"), exist_ok=True)
            with open(os.path.join(repo_dir, ".git", "objects", "ignored.js"), "w") as f:
                f.write("ignored\n")
            for rel in ("root.js", "b_dir/b.js", "a_dir/a.js", "b_dir/nested/deep.js"):
                with open(os.path.join(repo_dir, rel), "w") as f:
                    f.write("export default 1;\n")
            with open(os.path.join(repo_dir, "a_dir/notes.txt"), "w") as f:
                f.write("ignore\n")

            opts = SimpleNamespace(
                lang="javascript",
                lang_extensions=[".js"],
                workspace=ws_dir,
                strict_parse_mode=False,
                enable_header_preprocess=False,
                incremental=False,
            )
            wb = WorkspaceBuilder(opts)
            dst_src = os.path.join(ws_dir, config.SOURCE_CODE_DIR)
            wb.copytree_with_extension(repo_dir, dst_src, place_files=False)

            discovered_rels = [
                os.path.relpath(src_path, os.path.realpath(repo_dir))
                for src_path in wb.dst_file_to_src_file.values()
            ]
            # Sorted BFS order: level 0 (root.js), level 1 (a_dir/a.js, b_dir/b.js), level 2 (b_dir/nested/deep.js)
            self.assertEqual(
                discovered_rels,
                ["root.js", "a_dir/a.js", "b_dir/b.js", "b_dir/nested/deep.js"],
            )

    def test_args_parser_parses_cores_as_int(self):
        from lian.args_parser import ArgsParser

        ap = ArgsParser().init()
        parsed = ap.main_parser.parse_args(["lang", "-l", "python", "-c", "8", "/tmp"])
        self.assertIs(type(parsed.cores), int)
        self.assertEqual(parsed.cores, 8)

    def test_entry_point_generator_filters_active_lang_and_exact_dotted_unit(self):

        from lian.basics.entry_points import EntryPointGenerator
        with tempfile.TemporaryDirectory() as rules_dir:
            with open(os.path.join(rules_dir, "entry.yaml"), "w", encoding="utf-8") as f:
                f.write(
                    '- lang: python\n  unit_name: "a.py"\n  method_list: ["foo"]\n'
                    '- lang: c\n  unit_name: "main.c"\n  method_list: ["main"]\n'
                )
            ep_c = EntryPointGenerator(SimpleNamespace(lang=["c"], default_settings=rules_dir), None, None)
            self.assertEqual([r.lang for r in ep_c.entry_point_rules], ["c"])
            ep_py = EntryPointGenerator(SimpleNamespace(lang=["python"], default_settings=rules_dir), None, None)
            self.assertTrue(ep_py.filter_rule_by_unit_info(SimpleNamespace(unit_path="/p/a.py", module_id=1, lang="python")))
            self.assertEqual(ep_py.filter_rule_by_unit_info(SimpleNamespace(unit_path="/p/data.py", module_id=2, lang="python")), [])

    def test_entry_point_generator_layers_additional_settings(self):
        from lian.basics.entry_points import EntryPointGenerator

        with tempfile.TemporaryDirectory() as extra_dir:
            with open(os.path.join(extra_dir, "entry.yaml"), "w", encoding="utf-8") as f:
                f.write('- lang: python\n  method_list: ["extra_handler"]\n')
            gen = EntryPointGenerator(
                SimpleNamespace(lang=["python"], default_settings=config.DEFAULT_SETTINGS, additional_settings=extra_dir),
                None,
                None,
            )
            methods = set()
            for r in gen.entry_point_rules:
                if r.lang == "python":
                    methods.update(r.method_list)
            self.assertIn("%unit_init", methods)
            self.assertIn("extra_handler", methods)

    def test_entry_point_yaml_filter_wildcard_comments_and_indentation(self):
        from lian.basics.entry_points import EntryPointGenerator
        # 1. entry_points._filter_yaml_by_active_langs: %, inline comment, indented fallback
        epg = EntryPointGenerator.__new__(EntryPointGenerator)
        epg.options = SimpleNamespace(lang=["python"])
        sample = (
            '- lang: "%"\n'
            '  method_name: global_main\n'
            '- lang: python # inline comment\n'
            '  method_name: py_run\n'
            '- lang: java\n'
            '  method_name: java_skip\n'
        )
        filtered = epg._filter_yaml_by_active_langs(sample)
        self.assertIn("global_main", filtered)
        self.assertIn("py_run", filtered)
        self.assertNotIn("java_skip", filtered)
        indented = "  - lang: python\n    method_name: ind_run\n"
        self.assertEqual(epg._filter_yaml_by_active_langs(indented), indented)

    def test_detect_languages_multilang_skip_dirs_txt_and_headers(self):
        from lian.config import lang_config

        with tempfile.TemporaryDirectory() as tmp:
            # Multi-language + .txt (must NOT trigger abc) + skipped dirs
            for rel in (
                "app.py",
                "web/index.js",
                "README.txt",
                "node_modules/pkg/dep.ts",
                ".git/hook.rb",
                ".venv/lib/site.go",
            ):
                p = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                Path(p).write_text("", encoding="utf-8")
            self.assertEqual(lang_config.detect_languages(tmp), ["javascript", "python"])

            # .h paired with .cpp only -> cpp
            cpp_dir = os.path.join(tmp, "cpp_only")
            os.makedirs(cpp_dir)
            Path(os.path.join(cpp_dir, "a.hpp")).write_text("", encoding="utf-8")
            Path(os.path.join(cpp_dir, "b.h")).write_text("", encoding="utf-8")
            Path(os.path.join(cpp_dir, "c.cpp")).write_text("", encoding="utf-8")
            self.assertEqual(lang_config.detect_languages(cpp_dir), ["cpp"])

            # .h paired with .c -> c
            c_dir = os.path.join(tmp, "c_only")
            os.makedirs(c_dir)
            Path(os.path.join(c_dir, "a.h")).write_text("", encoding="utf-8")
            Path(os.path.join(c_dir, "b.c")).write_text("", encoding="utf-8")
            self.assertEqual(lang_config.detect_languages(c_dir), ["c"])

    def test_entry_point_wildcard_lang_matches_any_unit(self):
        from lian.basics.entry_points import EntryPointGenerator

        with tempfile.TemporaryDirectory() as rules_dir:
            with open(os.path.join(rules_dir, "entry.yaml"), "w", encoding="utf-8") as f:
                f.write('- lang: "%"\n  method_list: ["main"]\n')
            ep = EntryPointGenerator(SimpleNamespace(lang=["python"], default_settings=rules_dir), None, None)
            matched = ep.filter_rule_by_unit_info(SimpleNamespace(unit_path="/p/app.py", module_id=1, lang="python"))
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0].method_list, frozenset({"main"}))

    def test_entry_point_load_settings_is_non_recursive(self):
        from lian.basics.entry_points import EntryPointGenerator

        with tempfile.TemporaryDirectory() as rules_dir:
            sub = os.path.join(rules_dir, "cve_benchmarks")
            os.makedirs(sub)
            with open(os.path.join(rules_dir, "entry.yaml"), "w", encoding="utf-8") as f:
                f.write('- lang: python\n  method_list: ["top_entry"]\n')
            with open(os.path.join(sub, "entry.yaml"), "w", encoding="utf-8") as f:
                f.write('- lang: python\n  method_list: ["nested_should_ignore"]\n')
            ep = EntryPointGenerator(SimpleNamespace(lang=["python"], default_settings=rules_dir), None, None)
            all_methods = set().union(*(r.method_list for r in ep.entry_point_rules))
            self.assertEqual(all_methods, {"top_entry"})

    def test_args_parser_rejects_invalid_settings_dirs(self):
        from lian.args_parser import ArgsParser

        for flag in ("--default-settings", "--rules"):
            ap = ArgsParser().init()
            with patch.object(sys, "argv", ["lian", "run", "-l", "python", flag, "/nonexistent_lian_dir_xyz", "/tmp"]):
                with self.assertRaises(SystemExit) as ctx:
                    ap.parse_cmds()
                self.assertNotEqual(ctx.exception.code, 0)

    def test_preparation_skips_auto_detect_skip_dirs_and_config_resolves_share_dir(self):
        from lian.config import config as cfg
        from lian.preparation import WorkspaceBuilder

        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            ws_dir = os.path.join(tmp, "ws")
            for rel in ("app.py", "node_modules/x.py", ".venv/y.py", "dist/z.py", "build/w.py"):
                p = os.path.join(repo_dir, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                Path(p).write_text("x = 1\n", encoding="utf-8")
            opts = SimpleNamespace(
                lang="python",
                lang_extensions=[".py"],
                workspace=ws_dir,
                strict_parse_mode=False,
                enable_header_preprocess=False,
                incremental=False,
            )
            wb = WorkspaceBuilder(opts)
            wb.copytree_with_extension(repo_dir, os.path.join(ws_dir, cfg.SOURCE_CODE_DIR), place_files=False)
            found = {os.path.basename(p) for p in wb.dst_file_to_src_file.values()}
            self.assertEqual(found, {"app.py"})

            fake_prefix = os.path.join(tmp, "fake_prefix")
            share_ds = os.path.join(fake_prefix, "share", "lian", "default_settings")
            os.makedirs(share_ds)
            with patch.object(cfg, "ROOT_DIR", os.path.join(tmp, "no_root")), \
                 patch.object(cfg, "SRC_LIAN_DIR", os.path.join(tmp, "no_pkg")), \
                 patch.object(cfg.sys, "prefix", fake_prefix), \
                 patch.dict(os.environ, {}, clear=False):
                os.environ.pop("LIAN_DEFAULT_SETTINGS", None)
                self.assertEqual(cfg._resolve_asset_dir("LIAN_DEFAULT_SETTINGS", "default_settings"), share_ds)



if __name__ == "__main__":
    unittest.main()
