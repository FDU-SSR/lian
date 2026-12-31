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

    def test_expand_scope_files_and_dynamic_entry_points(self):
        from lian.basics.entry_points import EntryPointGenerator
        from lian.preparation import _expand_scope_files

        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            sub = pkg / "sub"
            sub.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (sub / "__init__.py").write_text("", encoding="utf-8")
            seed = sub / "entry.py"
            hop1 = sub / "helper.py"
            hop2 = pkg / "deep.py"
            unrelated = pkg / "unrelated.py"
            seed.write_text("from .helper import run_helper\n", encoding="utf-8")
            hop1.write_text("from pkg.deep import run_deep\n", encoding="utf-8")
            hop2.write_text("def run_deep():\n    return 1\n", encoding="utf-8")
            unrelated.write_text("def nope():\n    return 0\n", encoding="utf-8")

            sel1, seeds = _expand_scope_files(tmp, ["pkg/sub/entry.py"], {".py"}, hops=1, max_files=20)
            self.assertEqual(seeds, {os.path.realpath(seed)})
            self.assertIn(os.path.realpath(pkg / "__init__.py"), sel1)
            self.assertIn(os.path.realpath(sub / "__init__.py"), sel1)
            self.assertIn(os.path.realpath(hop1), sel1)
            self.assertNotIn(os.path.realpath(hop2), sel1)
            self.assertNotIn(os.path.realpath(unrelated), sel1)

            sel2, _ = _expand_scope_files(tmp, ["pkg/sub/entry.py"], {".py"}, hops=2, max_files=20)
            self.assertIn(os.path.realpath(hop2), sel2)
            self.assertNotIn(os.path.realpath(unrelated), sel2)

            sel_cap, _ = _expand_scope_files(tmp, ["pkg/sub/entry.py"], {".py"}, hops=2, max_files=3)
            self.assertLessEqual(len(sel_cap), 3)

            ep = EntryPointGenerator(
                SimpleNamespace(
                    lang=["python"],
                    default_settings=config.DEFAULT_SETTINGS,
                    entry_methods=["pkg/sub/entry.py:MyCls.handle"],
                    scope_files=["pkg/sub/entry.py"],
                    auto_entry_on_scope=True,
                ),
                None,
                None,
            )
            matched_seed = ep.filter_rule_by_unit_info(
                SimpleNamespace(unit_path=f"{tmp}/pkg/sub/entry.py", module_id=1, lang="python")
            )
            matched_other = ep.filter_rule_by_unit_info(
                SimpleNamespace(unit_path=f"{tmp}/pkg/unrelated.py", module_id=2, lang="python")
            )
            self.assertTrue(any(r.method_list == frozenset({"handle"}) for r in matched_seed))
            self.assertTrue(any("__repr__" in r.exclude_methods for r in matched_seed))
            self.assertEqual(matched_other, [])

    def test_expand_scope_files_include_siblings_not_in_seeds(self):
        from lian.preparation import _expand_scope_files

        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "pkg"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            seed = pkg / "target.py"
            peer = pkg / "peer_view.py"
            test_peer = pkg / "test_peer.py"
            seed.write_text("x = 1\n", encoding="utf-8")
            peer.write_text("class PeerView:\n    pass\n", encoding="utf-8")
            test_peer.write_text("def test_x():\n    pass\n", encoding="utf-8")

            sel, seeds = _expand_scope_files(
                tmp, ["pkg/target.py"], {".py"}, hops=1, max_files=20, include_siblings=5
            )
            self.assertEqual(seeds, {os.path.realpath(seed)})
            self.assertIn(os.path.realpath(peer), sel)
            self.assertNotIn(os.path.realpath(peer), seeds)
            self.assertNotIn(os.path.realpath(test_peer), sel)

    def test_entry_points_replace_and_prune_auto_entries(self):
        from lian.basics.entry_points import EntryPointGenerator
        from lian.util.loader.basic_loaders import EntryPointsLoader

        with tempfile.TemporaryDirectory() as tmp:
            ep_path = os.path.join(tmp, "entry_points")
            epl = EntryPointsLoader(ep_path)
            epl.save({1, 2, 3})
            self.assertEqual(epl.get_entry_points(), {1, 2, 3})
            epl.save({2}, replace=True)
            self.assertEqual(epl.get_entry_points(), {2})

            class _FakeLoader:
                def __init__(self):
                    self._entry_points_loader = epl
                    self.exported = False

                def get_method_internal_callees(self, mid):
                    if mid == 1:
                        return [SimpleNamespace(stmt_id=101), SimpleNamespace(stmt_id=102)]
                    if mid == 2:
                        return [SimpleNamespace(stmt_id=103)]
                    return []

                def get_stmt_gir(self, sid):
                    mapping = {
                        101: SimpleNamespace(name="_helper"),
                        102: SimpleNamespace(name="os.path.join"),
                        103: SimpleNamespace(name="other"),
                    }
                    return mapping.get(sid)

                def convert_method_id_to_stmt_ids(self, mid):
                    return list(range(10 if mid == 1 else 2))

                def convert_method_id_to_method_name(self, mid):
                    return {1: "public_api", 2: "other_api", 3: "_helper", 4: "extra_api"}[mid]

                def export_entry_points(self):
                    self.exported = True

            fake_loader = _FakeLoader()
            ep = EntryPointGenerator(
                SimpleNamespace(
                    lang=["python"],
                    default_settings=config.DEFAULT_SETTINGS,
                    entry_methods=[],
                    scope_files=["pkg/a.py"],
                    auto_entry_on_scope=True,
                    max_auto_entries=2,
                ),
                None,
                fake_loader,
            )
            ep.entry_point_results = {1, 2, 3, 4}
            ep._auto_entry_meta = {
                1: ("public_api", "login_required"),
                2: ("other_api", ""),
                3: ("_helper", ""),
                4: ("extra_api", ""),
            }
            ep.prune_auto_entries(fake_loader)
            # _helper (3) is pruned because public_api calls it; capped at 2 favoring decorated public_api (1).
            self.assertNotIn(3, ep.entry_point_results)
            self.assertIn(1, ep.entry_point_results)
            self.assertEqual(len(ep.entry_point_results), 2)
            self.assertEqual(epl.get_entry_points(), ep.entry_point_results)
            self.assertTrue(fake_loader.exported)

    def test_python_parser_extracts_function_and_class_decorators(self):
        from lian.config import lang_config
        from lian.lang.python_parser import Parser as PythonParser
        from lian.util.loader import Loader
        import tree_sitter

        so_path = os.path.join(config.LANG_SO_DIR, "python.so")
        if not os.path.isfile(so_path):
            self.skipTest("python.so parser not available")
        lang = lang_config.load_language_so(so_path, "python")
        ts_parser = tree_sitter.Parser(lang)
        src = (
            "@login_required\n"
            "@cherrypy.expose\n"
            "@permission_required('auth.change_user')\n"
            "@method_decorator(csrf_protect, name='dispatch')\n"
            "class SecureView:\n"
            "    @login_required\n"
            "    def get(self):\n"
            "        return 1\n"
        ).encode("utf-8")
        tree = ts_parser.parse(src)
        options = SimpleNamespace(
            lang=["python"],
            strict_parse_mode=False,
            debug=False,
            print_stmts=False,
        )
        stmts = []
        p = PythonParser(options, all_interpreters=None)
        p.parse(tree.root_node, stmts)
        cls_stmts = [s for s in stmts if "class_decl" in s and s.get("name") == "SecureView"]
        fn_stmts = [s for s in stmts if "method_decl" in s and s.get("name") == "get"]
        self.assertTrue(cls_stmts, stmts)
        cls_attrs = cls_stmts[0]["attrs"]
        self.assertIn("login_required", cls_attrs)
        self.assertIn("cherrypy.expose", cls_attrs)
        self.assertIn("permission_required", cls_attrs)
        self.assertIn("method_decorator:csrf_protect", cls_attrs)
        self.assertTrue(fn_stmts, stmts)
        self.assertIn("login_required", fn_stmts[0]["attrs"])

    def test_class_id_to_members_loader_live_cache_and_shard_invalidation(self):
        from lian.util.loader.basic_loaders import ClassIDToMembersLoader

        with tempfile.TemporaryDirectory() as tmp:
            opts = SimpleNamespace(debug=False)
            path = os.path.join(tmp, "class_to_members")
            ldr = ClassIDToMembersLoader(opts, [], path, 16, 16)
            ldr.save(10, {"token": {"__snapshots__": [{"v": 1}]}})
            # Live cache returns saved dict without flushing to disk yet
            self.assertEqual(ldr.get_item_by_id(10)["token"]["__snapshots__"], [{"v": 1}])
            ldr.export()
            ldr.export_indexing()

            reloaded = ClassIDToMembersLoader(opts, [], path, 16, 16)
            reloaded.restore_indexing()
            self.assertEqual(reloaded.get_item_by_id(10)["token"]["__snapshots__"], [{"v": 1}])

            ldr.begin_worker_shard(0, 2)
            ldr.save(10, {"token": {"__snapshots__": [{"v": 2}]}})
            shard = ldr.finish_worker_shard()
            self.assertIn(10, shard[0])
            ldr.merge_worker_shard(shard[0], shard[1])
            self.assertEqual(ldr.get_item_by_id(10)["token"]["__snapshots__"], [{"v": 2}])

    def test_parallel_cores_matches_serial_after_sqlite_reload(self):
        from lian_skill_runtime import api as lian_api
        from lian_skill_runtime.engine import is_parser_available

        if not is_parser_available("python"):
            self.skipTest("python parser not available")

        filler = "\n".join(f"        x_{i} = {i}" for i in range(42))
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "repo"
            proj.mkdir()
            (proj / "helper.py").write_text(
                "import os\n"
                "class Runner:\n"
                "    def exec_cmd(self, cmd):\n"
                "        return os.system(cmd)\n",
                encoding="utf-8",
            )
            for idx in range(7):
                (proj / f"pad_{idx}.py").write_text(f"def pad_{idx}(v):\n    return v + {idx}\n", encoding="utf-8")
            (proj / "app.py").write_text(
                "from helper import Runner\n"
                "class Service:\n"
                "    def __init__(self):\n"
                "        self.runner = None\n"
                "        self.flag_a = 1\n"
                "        self.flag_b = 2\n"
                "    def setup_runner(self):\n"
                f"{filler}\n"
                "        self.runner = Runner()\n"
                "        return self.runner\n"
                "    def m1(self, cmd):\n"
                f"{filler}\n"
                "        return self.runner.exec_cmd(cmd)\n"
                "    def m2(self, cmd):\n"
                f"{filler}\n"
                "        if cmd:\n"
                "            return self.m2(cmd[:-1])\n"
                "        return self.runner.exec_cmd(cmd)\n"
                "    def m3(self, cmd):\n"
                f"{filler}\n"
                "        return self.runner.exec_cmd(cmd)\n"
                "    def m4(self, cmd):\n"
                f"{filler}\n"
                "        return self.runner.exec_cmd(cmd)\n"
                "def make_service(cmd):\n"
                "    svc = Service()\n"
                "    svc.extra = 3\n"
                "    return svc.m1(cmd)\n",
                encoding="utf-8",
            )

            out = {}
            for cores in (1, 4):
                ws = Path(tmp) / f"ws_{cores}"
                res = lian_api.extract_security_slice(
                    str(proj),
                    "python",
                    workspace=ws,
                    target_files=["app.py"],
                    scope_hops=1,
                    auto_entry_on_scope=True,
                    taint_entry_params=True,
                    incremental=False,
                    cores=cores,
                    timeout=60,
                )
                self.assertEqual(res.get("status"), "ok", res)
                cy = sorted((c["file"], c["kind"], tuple(c["cycle"])) for c in (res.get("recursion_cycles") or []))
                xc = sorted((c["caller_file"], c["caller"], c["callee_file"], c["callee"]) for c in (res.get("cross_file_calls") or []))
                tf = sorted((f["vuln_type"], f["source"], f["sink"]) for f in (res.get("taint_flows") or []))
                out[cores] = (res["summary"], cy, xc, tf)

            self.assertEqual(out[1], out[4])
            self.assertTrue(out[4][1], "expected self_recursion cycle for m2 after SQLite reload")
            self.assertTrue(out[4][2], "expected cross_file_calls via self.runner after parallel P3")

    def test_is_test_basename_excludes_test_and_tests_variants(self):
        from lian.taint.guard_analysis import is_test_basename

        for name in ("test.py", "tests.py", "conftest.py", "test_app.py", "app_test.py", "app_tests.py"):
            self.assertTrue(is_test_basename(name), name)
        for name in ("app.py", "testing_utils.py", "attest.py"):
            self.assertFalse(is_test_basename(name), name)

    def test_explicit_entry_methods_includes_nested_closures(self):
        from lian_skill_runtime import api as lian_api

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            (proj / "routing.py").write_text(
                "def parse_json(raw):\n"
                "    return eval(raw)\n"
                "def get_request_handler():\n"
                "    def inner_app(request):\n"
                "        return parse_json(request)\n"
                "    return inner_app\n",
                encoding="utf-8",
            )
            res = lian_api.extract_security_slice(
                str(proj),
                "python",
                workspace=Path(tmp) / "ws",
                target_files=["routing.py"],
                entry_methods=["routing.py:get_request_handler"],
                scope_hops=1,
                auto_entry_on_scope=False,
                taint_entry_params=True,
                incremental=False,
                cores=1,
                timeout=60,
            )
            self.assertEqual(res.get("status"), "ok", res)
            ep_names = {e["name"] for e in (res.get("entry_points") or [])}
            self.assertIn("get_request_handler", ep_names)
            self.assertIn("inner_app", ep_names)

    def test_sibling_parity_filters_test_py_captures_decorators_and_cwd_sink(self):
        from lian_skill_runtime import api as lian_api

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "pkg"
            proj.mkdir()
            (proj / "__init__.py").write_text("", encoding="utf-8")
            (proj / "test.py").write_text(
                "class Base:\n    pass\n"
                "class WebCase(Base):\n"
                "    def create_admin_user(self):\n        return 1\n"
                "class AppTestCase(Base):\n"
                "    def create_admin_user(self):\n        return 2\n",
                encoding="utf-8",
            )
            (proj / "a.py").write_text(
                "import os\n"
                "class Base:\n    pass\n"
                "def secure_headers():\n    return lambda fn: fn\n"
                "class Alpha(Base):\n"
                "    max_length = 128\n"
                "    @secure_headers()\n"
                "    def handle(self):\n"
                "        os.makedirs('/tmp/a')\n"
                "        os.chmod('/tmp/a', 0o700)\n",
                encoding="utf-8",
            )
            (proj / "b.py").write_text(
                "import os\n"
                "class Base:\n    pass\n"
                "def secure_headers():\n    return lambda fn: fn\n"
                "class Beta(Base):\n"
                "    max_length = 128\n"
                "    @secure_headers()\n"
                "    def handle(self):\n"
                "        os.makedirs('/tmp/b')\n"
                "        os.chmod('/tmp/b', 0o700)\n",
                encoding="utf-8",
            )
            (proj / "target.py").write_text(
                "import os\n"
                "class Base:\n    pass\n"
                "class Gamma(Base):\n"
                "    def handle(self):\n"
                "        cfg = [os.getcwd()]\n"
                "        os.makedirs('/tmp/c')\n"
                "        return cfg\n",
                encoding="utf-8",
            )
            res = lian_api.extract_security_slice(
                str(proj),
                "python",
                workspace=Path(tmp) / "ws",
                target_files=["target.py"],
                scope_hops=1,
                include_sibling_files=10,
                auto_entry_on_scope=True,
                taint_entry_params=True,
                incremental=False,
                cores=1,
                timeout=60,
            )
            self.assertEqual(res.get("status"), "ok", res)
            sibs = res.get("sibling_parity") or []
            for sc in sibs:
                self.assertFalse(str(sc.get("base_class") or "").startswith("<parent_dir:/"), sc)
                for ref in (sc.get("sample_siblings") or []):
                    self.assertNotIn("test.py", ref)
                self.assertNotIn("create_admin_user", sc.get("missing_common_calls") or [])
            from lian.taint.guard_analysis import is_test_file_path
            self.assertFalse(is_test_file_path("/tmp/tests/proj/app.py", "/tmp/tests/proj"))
            self.assertTrue(is_test_file_path("/tmp/tests/proj/tests/test_a.py", "/tmp/tests/proj"))
            all_missing_attrs = {a for sc in sibs for a in (sc.get("missing_common_attrs") or [])}
            all_missing_calls = {c for sc in sibs for c in (sc.get("missing_common_calls") or [])}
            self.assertNotIn("max_length", all_missing_attrs)
            self.assertTrue(any("secure_headers" in a for a in all_missing_attrs), all_missing_attrs)
            self.assertIn("chmod", all_missing_calls)
            sink_types = {s["vuln_type"] for s in (res.get("unguarded_sinks") or [])}
            self.assertIn("untrusted_cwd", sink_types)

    def test_scope_files_preserves_extern_mocks_and_exact_entry_matching(self):
        from lian import preparation
        from lian.basics.entry_points import EntryPointGenerator
        from lian.config import config as lian_config

        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            pkg_dir = os.path.join(repo_dir, "pkg")
            os.makedirs(pkg_dir, exist_ok=True)
            a_py = os.path.join(pkg_dir, "a.py")
            data_py = os.path.join(pkg_dir, "data.py")
            with open(a_py, "w", encoding="utf-8") as f:
                f.write("def foo():\n    return 1\n")
            with open(data_py, "w", encoding="utf-8") as f:
                f.write("def foo():\n    return 2\n")

            ws_dir = os.path.join(tmp, "ws")
            for d in ("src", "externs", "frontend", "semantic_p1", "semantic_p2", "semantic_p3"):
                os.makedirs(os.path.join(ws_dir, d), exist_ok=True)
            opts = SimpleNamespace(
                workspace=ws_dir,
                force=True,
                quiet=True,
                incremental=False,
                strict_parse_mode=False,
                enable_header_preprocess=False,
                lang=["python"],
                lang_extensions=[".py"],
                in_path=[repo_dir],
                scope_files=["pkg/a.py"],
                scope_hops=0,
                max_scope_files=10,
                include_sibling_files=0,
                nomock=False,
            )
            wb = preparation.WorkspaceBuilder(opts)
            dst_map = wb.run()
            extern_root = os.path.join(ws_dir, lian_config.EXTERNS_DIR)
            extern_files = [
                p for p in dst_map
                if os.path.abspath(p).startswith(os.path.abspath(extern_root) + os.sep)
            ]
            self.assertGreater(len(extern_files), 0)

            # Exact path matching for --entry-methods
            gen = EntryPointGenerator.__new__(EntryPointGenerator)
            gen.options = SimpleNamespace(
                default_settings=lian_config.DEFAULT_SETTINGS,
                additional_settings="",
                entry_methods=["a.py:foo"],
                scope_files=["pkg/a.py"],
                auto_entry_on_scope=False,
            )
            gen.entry_point_rules = []
            gen.entry_point_results = set()
            gen._auto_entry_meta = {}
            gen._explicit_entry_ids = set()
            gen._explicit_entry_methods = False
            gen._indexed_rule_count = -1
            gen._generic_rules_by_lang = {}
            gen._unit_name_exact_by_lang = {}
            gen._unit_name_substr_by_lang = {}
            gen._load_settings()

            u_a = SimpleNamespace(lang="python", module_id=1, unit_path="/ws/src/pkg/a.py", original_path=a_py)
            u_data = SimpleNamespace(lang="python", module_id=2, unit_path="/ws/src/pkg/data.py", original_path=data_py)
            self.assertTrue(gen.filter_rule_by_unit_info(u_a))
            self.assertFalse(gen.filter_rule_by_unit_info(u_data))

            # Absolute path matches via original_path
            gen_abs = EntryPointGenerator.__new__(EntryPointGenerator)
            gen_abs.options = SimpleNamespace(
                default_settings=lian_config.DEFAULT_SETTINGS,
                additional_settings="",
                entry_methods=[f"{a_py}:foo"],
                scope_files=[],
                auto_entry_on_scope=False,
            )
            gen_abs.entry_point_rules = []
            gen_abs.entry_point_results = set()
            gen_abs._auto_entry_meta = {}
            gen_abs._explicit_entry_ids = set()
            gen_abs._explicit_entry_methods = False
            gen_abs._indexed_rule_count = -1
            gen_abs._generic_rules_by_lang = {}
            gen_abs._unit_name_exact_by_lang = {}
            gen_abs._unit_name_substr_by_lang = {}
            gen_abs._load_settings()
            self.assertTrue(gen_abs.filter_rule_by_unit_info(u_a))
            self.assertFalse(gen_abs.filter_rule_by_unit_info(u_data))

            # Self-recursive private method is NOT dropped by prune_auto_entries
            saved = {}
            fake_loader = SimpleNamespace(
                convert_stmt_id_to_unit_id=lambda _mid: 1,
                get_method_internal_callees=lambda _mid: [SimpleNamespace(stmt_id=101)],
                get_stmt_gir=lambda _sid: SimpleNamespace(name="_walk"),
                convert_method_id_to_stmt_ids=lambda _mid: [1, 2, 3],
                convert_method_id_to_method_name=lambda _mid: "_walk",
                _entry_points_loader=SimpleNamespace(save=lambda eps, replace=False: saved.update(eps=eps, replace=replace)),
                export_entry_points=lambda: None,
            )
            gen_prune = EntryPointGenerator.__new__(EntryPointGenerator)
            gen_prune.options = SimpleNamespace(
                scope_files=["pkg/a.py"],
                auto_entry_on_scope=True,
                max_auto_entries=10,
            )
            gen_prune.loader = fake_loader
            gen_prune.entry_point_results = {10}
            gen_prune._auto_entry_meta = {10: ("_walk", "")}
            gen_prune._explicit_entry_ids = set()
            gen_prune.prune_auto_entries(fake_loader)
            self.assertEqual(gen_prune.entry_point_results, {10})

            # Pinned explicit entries stay monotonic and do NOT evict auto_kept entries within max_auto_entries
            saved2 = {}
            names = {1: "pub1", 2: "pub2", 3: "pub3", 4: "pub4", 5: "pub5", 6: "pub6"}
            loader2 = SimpleNamespace(
                convert_stmt_id_to_unit_id=lambda _mid: 1,
                get_method_internal_callees=lambda _mid: [],
                get_stmt_gir=lambda _sid: None,
                convert_method_id_to_stmt_ids=lambda _mid: [1, 2],
                convert_method_id_to_method_name=lambda mid: names[int(mid)],
                _entry_points_loader=SimpleNamespace(save=lambda eps, replace=False: saved2.update(eps=eps, replace=replace)),
                export_entry_points=lambda: None,
            )
            gen_cap = EntryPointGenerator.__new__(EntryPointGenerator)
            gen_cap.options = SimpleNamespace(scope_files=["pkg/a.py"], auto_entry_on_scope=True, max_auto_entries=3)
            gen_cap.loader = loader2
            gen_cap.entry_point_results = {1, 2, 3, 4, 5, 6}
            gen_cap._auto_entry_meta = {i: (n, "") for i, n in names.items()}
            gen_cap._explicit_entry_ids = {1, 2}
            gen_cap.prune_auto_entries(loader2)
            # 2 pinned + top 3 auto_kept = 5 total (adding pinned entries never evicts Stage-0 auto entries)
            self.assertEqual(len(gen_cap.entry_point_results), 5)
            self.assertTrue({1, 2}.issubset(gen_cap.entry_point_results))


if __name__ == "__main__":
    unittest.main()
