#!/usr/bin/env python3

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import networkx as nx
from pyarrow.lib import ArrowInvalid

from tests import _bootstrap  # noqa: F401

from lian.common_structs import SFGEdge, SFGNode
from lian.config.constants import SFG_EDGE_KIND, SFG_NODE_KIND
from lian.taint.rule_manager import Rule, RuleManager
from lian.taint.taint_analysis import PathFinder, TaintAnalysis, TaintRuleApplier
from lian.taint.taint_structs import TaintEnv


class TestTaintUnreadableSFG(unittest.TestCase):
    def _make_analysis(self, loader):
        lian = SimpleNamespace(loader=loader)
        options = SimpleNamespace(
            default_settings=str(Path(__file__).resolve().parents[2] / "default_settings"),
            quiet=False,
        )
        return TaintAnalysis(lian, options)

    def test_run_skips_unreadable_entry_point_and_continues(self):
        loader = SimpleNamespace(
            get_all_method_ids=lambda: [101, 202, 303],
            get_global_sfg_by_entry_point=lambda method_id: (
                (_ for _ in ()).throw(ArrowInvalid("File is too small"))
                if method_id == 202 else
                f"sfg-{method_id}"
            ),
        )
        analysis = self._make_analysis(loader)
        processed = []

        def fake_update_sfg(sfg):
            analysis.sfg = sfg

        analysis._update_sfg = fake_update_sfg
        analysis.find_sources = lambda: processed.append(("sources", analysis.current_entry_point)) or []
        analysis.find_sinks = lambda: processed.append(("sinks", analysis.current_entry_point)) or []
        analysis.find_flows = lambda sources, sinks: processed.append(("flows", analysis.current_entry_point)) or []

        with patch("builtins.print") as mock_print:
            result = analysis.run()

        self.assertIs(result, analysis)
        self.assertEqual(
            processed,
            [
                ("sources", 101), ("sinks", 101), ("flows", 101),
                ("sources", 303), ("sinks", 303), ("flows", 303),
            ],
        )
        printed = "\n".join(" ".join(str(arg) for arg in call.args) for call in mock_print.call_args_list)
        self.assertIn("Skip taint entry point 202", printed)
        self.assertIn("Skipped 1 entry points due to unreadable SFG bundles.", printed)

    def test_run_preserves_normal_taint_flow_path(self):
        loader = SimpleNamespace(
            get_all_method_ids=lambda: [11, 22],
            get_global_sfg_by_entry_point=lambda method_id: f"sfg-{method_id}",
        )
        analysis = self._make_analysis(loader)
        processed = []

        def fake_update_sfg(sfg):
            analysis.sfg = sfg

        analysis._update_sfg = fake_update_sfg
        analysis.find_sources = lambda: processed.append(("sources", analysis.current_entry_point)) or ["source"]
        analysis.find_sinks = lambda: processed.append(("sinks", analysis.current_entry_point)) or ["sink"]
        analysis.find_flows = lambda sources, sinks: processed.append(("flows", analysis.current_entry_point)) or []

        with patch("builtins.print") as mock_print:
            result = analysis.run()

        self.assertIs(result, analysis)
        self.assertEqual(
            processed,
            [
                ("sources", 11), ("sinks", 11), ("flows", 11),
                ("sources", 22), ("sinks", 22), ("flows", 22),
            ],
        )
        printed = "\n".join(" ".join(str(arg) for arg in call.args) for call in mock_print.call_args_list)
        self.assertNotIn("Skip taint entry point", printed)
        self.assertNotIn("Skipped 1 entry points", printed)


class TestTaintAnalysis(unittest.TestCase):
    def test_fast_load_source_code_rules_parity_and_fallback(self):
        from lian.config import config
        from lian.taint.rule_manager import RuleManager, SourceCodeRule
        from lian.util import util

        rm = RuleManager.__new__(RuleManager)
        cve_dir = Path(__file__).resolve().parents[2] / "benchmark_settings" / "cve_benchmarks"
        for path in (
            str(cve_dir / "source_from_code.yaml"),
            str(cve_dir / "sink_from_code.yaml"),
        ):
            fast_rules = []
            ok = rm._fast_load_source_code_rules(path, "test", fast_rules)
            self.assertTrue(ok, f"fast loader unexpectedly fell back on {path}")
            yaml_rules = []
            with open(path, "r", encoding="utf-8") as f:
                data = util.yaml_safe_load(f)
            for rule_group in (data or []):
                lang = rule_group["lang"]
                for rule in (rule_group.get("rules") or []):
                    yaml_rules.append(SourceCodeRule(
                        kind="test",
                        lang=lang,
                        unit_path=rule.get("unit_path", None),
                        line_num=rule.get("line_num", None),
                        symbol_name=rule.get("symbol_name", None),
                    ))
            self.assertEqual(fast_rules, yaml_rules, f"mismatch on {path}")

        # Non-standard YAML constructs must cleanly fall back to yaml_safe_load.
        bad_cases = [
            '- lang: python\n  rules:\n  - unit_path: "a\\"b.py"\n    line_num: 1\n    symbol_name: x\n',
            '- lang: python\n  rules:\n  - unit_path: a.py\n    line_num: 1\n    symbol_name: null\n',
            '- lang: python\n  rules:\n  - unit_path: a.py\n    line_num: 1\n    extra: foo\n',
            '- lang: python\n  rules:\n  - unit_path: a.py\n    line_num: abc\n    symbol_name: x\n',
        ]
        for content in bad_cases:
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
                tf.write(content)
                tmp_path = tf.name
            try:
                out = []
                self.assertFalse(rm._fast_load_source_code_rules(tmp_path, "test", out))
                self.assertEqual(out, [])
            finally:
                os.unlink(tmp_path)

    def test_apply_rules_from_code_indexed_matching(self):
        from lian.config.constants import SFG_NODE_KIND
        from lian.taint.rule_manager import SourceCodeRule
        from lian.taint.taint_analysis import TaintRuleApplier

        unit_paths = {1: "/repo/pkg/app.py", 2: "/repo/other/lib.py"}
        fake_loader = SimpleNamespace(
            convert_stmt_id_to_unit_id=lambda sid: sid,
            convert_module_id_to_module_info=lambda uid: SimpleNamespace(original_path=unit_paths[uid]) if uid in unit_paths else None,
        )
        fake_ta = SimpleNamespace(loader=fake_loader, sfg=None, rule_manager=None)
        applier = TaintRuleApplier(fake_ta)
        rules = [
            SourceCodeRule(kind="source", lang="python", unit_path="pkg/app.py", line_num=10, symbol_name="req"),
            SourceCodeRule(kind="source", lang="python", unit_path="", line_num=20, symbol_name="input("),
        ]
        make_node = lambda sid, line_no, op, ntype=SFG_NODE_KIND.STMT: SimpleNamespace(
            node_type=ntype, def_stmt_id=sid, line_no=line_no, operation=op
        )
        self.assertTrue(applier.apply_rules_from_code(make_node(1, 9, "x = req.args"), rules))
        self.assertFalse(applier.apply_rules_from_code(make_node(1, 10, "x = req.args"), rules))  # line mismatch
        self.assertFalse(applier.apply_rules_from_code(make_node(1, 9, "x = other"), rules))  # symbol mismatch
        self.assertFalse(applier.apply_rules_from_code(make_node(2, 9, "x = req.args"), rules))  # unit_path mismatch
        self.assertTrue(applier.apply_rules_from_code(make_node(2, 19, "y = input()"), rules))  # empty unit_path rule
        self.assertFalse(applier.apply_rules_from_code(make_node(1, 9, "x = req.args", SFG_NODE_KIND.SYMBOL), rules))

    def test_taint_env_allows_clearing_tag_with_zero(self):
        # 1. TaintEnv.set_symbol_tag allows clearing taint with 0
        env = TaintEnv()
        env.set_symbol_tag(10, 4)
        self.assertEqual(env.get_symbol_tag(10), 4)
        env.set_symbol_tag(10, 0)
        self.assertEqual(env.get_symbol_tag(10), 0)

    def test_rule_manager_custom_dir_skips_global_from_code_rules(self):
        # 2. RuleManager with custom default_settings dir does NOT load global benchmark *_from_code.yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "source.yaml"), "w", encoding="utf-8") as f:
                f.write("- lang: python\n  rules:\n  - operation: call_stmt\n    name: src_fn\n")
            rm = RuleManager(tmpdir)
            self.assertEqual(len(rm.all_sources), 1)
            self.assertEqual(rm.all_sources_from_code, [])
            self.assertEqual(rm.all_sinks_from_code, [])

    def test_state_inclusion_propagates_upward_without_sibling_leak_and_blocks_unreachable_and_sanitizer(self):
        # 3. STATE_INCLUSION propagates upward to parent container (for sink(obj)) but NOT down to sibling field obj.b
        sfg = nx.DiGraph()
        n_obj = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=0, node_id=100)
        n_a = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=2, index=1, node_id=101)
        n_b = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=3, index=2, node_id=102)
        sfg.add_edge(n_obj, n_a, weight=SFGEdge(edge_type=SFG_EDGE_KIND.STATE_INCLUSION, stmt_id=2))
        sfg.add_edge(n_obj, n_b, weight=SFGEdge(edge_type=SFG_EDGE_KIND.STATE_INCLUSION, stmt_id=3))

        fake_loader = SimpleNamespace(
            convert_stmt_id_to_unit_id=lambda _sid: 1,
            convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path="/repo/app.py"),
            convert_unit_id_to_lang_name=lambda _uid: "python",
        )
        fake_rm = SimpleNamespace(all_sources=[], all_sinks=[], all_propagations=[], all_sources_from_code=[], all_sinks_from_code=[])
        ta = TaintAnalysis.__new__(TaintAnalysis)
        ta.loader = fake_loader
        ta.options = SimpleNamespace(default_settings="")
        ta.rule_manager = fake_rm
        ta.sfg = sfg
        ta.taint_manager = TaintEnv()
        from lian.taint.taint_analysis import PathFinder, TaintRuleApplier
        ta.rule_applier = TaintRuleApplier(ta)
        ta.path_finder = PathFinder(ta)
        tag = ta.path_finder.propagate_taint(n_a)
        self.assertTrue(ta.taint_manager.get_state_tag(100) & tag)  # parent obj tainted
        self.assertEqual(ta.taint_manager.get_state_tag(102), 0)  # sibling obj.b NOT tainted

        # 4. reconstruct_define_use_path returns None instead of fabricating path when unreachable
        n_unreachable = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=99, index=-1, name="sink")
        sfg.add_node(n_unreachable)
        self.assertIsNone(ta.path_finder.reconstruct_define_use_path(n_a, n_unreachable))

        # 5. Sanitizer (unset=True) blocks propagation
        n_san = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=10, index=-1, name="call_stmt", stmt=SimpleNamespace(name="escape", operation="call_stmt", start_row=1, target="out", positional_args=[], named_args=None, packed_positional_args=None, packed_named_args=None))
        fake_rm.all_propagations = [Rule(kind="prop", lang="python", operation="call_stmt", name="escape", unset=True)]
        self.assertFalse(ta.rule_applier.apply_propagation_rules(n_san))

    def test_sink_rule_matching_handles_arg_positions_unit_path_and_vuln_type(self):
        sfg = nx.DiGraph()
        fake_loader = SimpleNamespace(
            convert_stmt_id_to_unit_id=lambda _sid: 1,
            convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path='/repo/app.py'),
            convert_unit_id_to_lang_name=lambda _uid: 'python',
        )
        fake_rm = SimpleNamespace(all_sources=[], all_sinks=[], all_propagations=[], all_sources_from_code=[], all_sinks_from_code=[])
        ta = TaintAnalysis.__new__(TaintAnalysis)
        ta.loader = fake_loader
        ta.options = SimpleNamespace(default_settings='')
        ta.rule_manager = fake_rm
        ta.sfg = sfg
        ta.taint_manager = TaintEnv()
        ta.rule_applier = TaintRuleApplier(ta)
        ta.path_finder = PathFinder(ta)
        # 6. get_sink_tag_by_rules handles %arg0, \%arg0, %arg5, unit_path scoping, and per-rule vuln_type
        n_sink = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=20, index=-1, name="call_stmt", stmt=SimpleNamespace(name="exec_sql", operation="call_stmt", start_row=2, target="r", positional_args=[], named_args=None, packed_positional_args=None, packed_named_args=None))
        n_arg0 = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=20, index=0, node_id=201, name="q")
        n_arg5 = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=20, index=1, node_id=206, name="extra")
        sfg.add_edge(n_arg0, n_sink, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=20, pos=1))
        sfg.add_edge(n_arg5, n_sink, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=20, pos=6))
        ta.taint_manager.set_symbol_tag(201, 0)
        ta.taint_manager.set_symbol_tag(206, 8)
        fake_rm.all_sinks = [
            Rule(kind="sink", lang="python", operation="call_stmt", name="exec_sql", target=["%arg0"], vuln_type="SQLI"),
            Rule(kind="sink", lang="python", operation="call_stmt", name="exec_sql", target=["%arg5"], vuln_type="CMDI"),
            Rule(kind="sink", lang="python", operation="call_stmt", name="exec_sql", target=["\\%arg5"], unit_path="/other.py", vuln_type="WRONG"),
        ]
        sink_tag, vtype = ta.rule_applier.get_sink_tag_by_rules(n_sink)
        self.assertEqual(sink_tag, 8)
        self.assertEqual(vtype, "CMDI")

    def test_standalone_taint_cli_exports_flows_and_sarif(self):

        from lian.main import Lian
        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")
            rules_dir = os.path.join(tmp, "rules")
            os.makedirs(proj)
            os.makedirs(rules_dir)
            with open(os.path.join(proj, "app.py"), "w", encoding="utf-8") as f:
                f.write("def main():\n    data = get_src()\n    run_sink(data)\n\nmain()\n")
            with open(os.path.join(rules_dir, "source.yaml"), "w", encoding="utf-8") as f:
                f.write("- lang: python\n  rules:\n    - operation: call_stmt\n      name: get_src\n")
            with open(os.path.join(rules_dir, "sink.yaml"), "w", encoding="utf-8") as f:
                f.write('- lang: python\n  rules:\n    - operation: call_stmt\n      name: run_sink\n      target: ["%arg0"]\n      vuln_type: CMDI\n')
            with patch.object(sys, "argv", ["lian", "semantic", "-l", "python", "--nomock", "-q", "-f", "-w", ws_root, proj]):
                Lian().run()
            real_ws = os.path.join(ws_root, "lian_workspace")
            with patch.object(sys, "argv", ["lian", "taint", "-l", "python", "--sarif", "-q", "--default-settings", rules_dir, "-w", real_ws]):
                Lian().run()
            flow_path = os.path.join(real_ws, "taint", "taint_data_flow.json")
            sarif_path = os.path.join(real_ws, "taint", "taint_results.sarif")
            self.assertTrue(os.path.isfile(flow_path))
            self.assertTrue(os.path.isfile(sarif_path))
            with open(flow_path, encoding="utf-8") as f:
                flows = json.load(f)
            with open(sarif_path, encoding="utf-8") as f:
                sarif = json.load(f)
            self.assertGreaterEqual(len(flows), 1)
            self.assertEqual(sarif.get("version"), "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CMDI")
            self.assertIn("codeFlows", sarif["runs"][0]["results"][0])

    def test_partial_container_symbol_bounce_does_not_leak_to_sibling_field(self):
        sfg = nx.DiGraph()
        sym_box = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=10, name="box")
        s_box = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=1, node_id=100)
        s_secret = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=2, index=2, node_id=101)
        s_clean = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=3, index=3, node_id=102)
        st_read_clean = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=4, index=-1, name="field_read")
        sym_clean_out = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=4, index=4, node_id=20, name="clean_out")

        sfg.add_edge(sym_box, s_box, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1))
        sfg.add_edge(s_box, s_secret, weight=SFGEdge(edge_type=SFG_EDGE_KIND.STATE_INCLUSION, stmt_id=2))
        sfg.add_edge(s_box, s_clean, weight=SFGEdge(edge_type=SFG_EDGE_KIND.STATE_INCLUSION, stmt_id=3))
        sfg.add_edge(sym_box, st_read_clean, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=4, pos=0))
        sfg.add_edge(st_read_clean, sym_clean_out, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=4))

        ta = TaintAnalysis.__new__(TaintAnalysis)
        ta.loader = SimpleNamespace(
            convert_stmt_id_to_unit_id=lambda _sid: 1,
            convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path="/repo/app.py"),
            convert_unit_id_to_lang_name=lambda _uid: "python",
        )
        ta.options = SimpleNamespace(default_settings="")
        ta.rule_manager = SimpleNamespace(all_sources=[], all_sinks=[], all_propagations=[], all_sources_from_code=[], all_sinks_from_code=[])
        ta.sfg = sfg
        ta.taint_manager = TaintEnv()
        ta.rule_applier = TaintRuleApplier(ta)
        ta.path_finder = PathFinder(ta)

        tag = ta.path_finder.propagate_taint(s_secret)
        self.assertTrue(ta.taint_manager.get_state_tag(100) & tag)
        self.assertTrue(ta.taint_manager.get_symbol_node_tag(sym_box) & tag)
        self.assertEqual(ta.taint_manager.get_state_tag(102), 0)
        self.assertEqual(ta.taint_manager.get_symbol_node_tag(sym_clean_out), 0)

    def test_per_def_symbol_taint_isolates_reassignment(self):
        sfg = nx.DiGraph()
        st_def1 = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=1, index=-1, name="assign_stmt")
        x_def1 = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=10, name="x")
        st_def2 = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=2, index=-1, name="assign_stmt")
        x_def2 = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=2, index=1, node_id=10, name="x")
        st_sink = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=3, index=-1, name="call_stmt")

        sfg.add_edge(st_def1, x_def1, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=1))
        sfg.add_edge(st_def2, x_def2, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=2))
        sfg.add_edge(x_def2, st_sink, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=3, pos=1))

        ta = TaintAnalysis.__new__(TaintAnalysis)
        ta.loader = SimpleNamespace(
            convert_stmt_id_to_unit_id=lambda _sid: 1,
            convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path="/repo/app.js"),
            convert_unit_id_to_lang_name=lambda _uid: "javascript",
        )
        ta.options = SimpleNamespace(default_settings="")
        ta.rule_manager = SimpleNamespace(all_sources=[], all_sinks=[], all_propagations=[], all_sources_from_code=[], all_sinks_from_code=[])
        ta.sfg = sfg
        ta.taint_manager = TaintEnv()
        ta.rule_applier = TaintRuleApplier(ta)
        ta.path_finder = PathFinder(ta)

        tag = ta.path_finder.propagate_taint(x_def1)
        self.assertTrue(ta.taint_manager.get_symbol_node_tag(x_def1) & tag)
        self.assertEqual(ta.taint_manager.get_symbol_node_tag(x_def2), 0)
        self.assertEqual(ta.get_symbol_with_states_tag(x_def2), 0)
        self.assertIsNone(ta.path_finder.reconstruct_define_use_path(x_def1, st_sink))

    def test_sarif_report_deduplicates_identical_flows(self):
        from lian.taint.taint_analysis import build_sarif_report

        dup_flow = {
            "vuln_type": "SQLI",
            "source_file_path": "/repo/app.py",
            "sink_file_path": "/repo/app.py",
            "source_line": 7,
            "sink_line": 11,
            "data_flow": [],
        }
        sarif = build_sarif_report([dup_flow, dict(dup_flow)])
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "SQLI")

    def test_rule_manager_layers_additional_settings_and_default_settings_valid(self):
        import yaml
        from lian.config import config

        # Every YAML file in repo default_settings/ must parse cleanly with no duplicate keys
        class _NoDupLoader(yaml.SafeLoader):
            pass

        def _construct_mapping(loader, node, deep=False):
            seen = set()
            for key_node, _ in node.value:
                key = loader.construct_object(key_node, deep=deep)
                if key in seen:
                    raise ValueError(f"Duplicate YAML key: {key!r}")
                seen.add(key)
            return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

        _NoDupLoader.add_constructor(
            yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
            _construct_mapping,
        )
        for name in ("entry.yaml", "source.yaml", "sink.yaml", "propagation.yaml", "icall.yaml"):
            path = os.path.join(config.DEFAULT_SETTINGS, name)
            with open(path, encoding="utf-8") as f:
                data = yaml.load(f, Loader=_NoDupLoader)
            self.assertIsNotNone(data, f"{name} parsed as None")

        # Layering additional_settings keeps baseline rules and appends custom rules
        with tempfile.TemporaryDirectory() as extra_dir:
            with open(os.path.join(extra_dir, "sink.yaml"), "w", encoding="utf-8") as f:
                f.write(
                    "- lang: python\n"
                    "  rules:\n"
                    "    - operation: call_stmt\n"
                    "      name: my_custom_sink\n"
                    '      target: ["%arg0"]\n'
                    "      vuln_type: custom_vuln\n"
                )
            rm = RuleManager(config.DEFAULT_SETTINGS, additional_settings=extra_dir)
            sink_names = {r.name for r in rm.all_sinks if r.lang == "python"}
            self.assertIn("os.system", sink_names)
            self.assertIn("my_custom_sink", sink_names)
            self.assertEqual(rm.all_sources_from_code, [])
            self.assertEqual(rm.all_sinks_from_code, [])


class TestBatch2TaintAuditFixes(unittest.TestCase):
    def _make_ta(self, sfg, rules_prop=None, unit_path="/repo/app.py"):
        fake_loader = SimpleNamespace(
            convert_stmt_id_to_unit_id=lambda _sid: 1,
            convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path=unit_path),
            convert_unit_id_to_lang_name=lambda _uid: "python",
        )
        fake_rm = SimpleNamespace(
            all_sources=[],
            all_sinks=[],
            all_propagations=rules_prop or [],
            all_sources_from_code=[],
            all_sinks_from_code=[],
        )
        ta = TaintAnalysis.__new__(TaintAnalysis)
        ta.loader = fake_loader
        ta.options = SimpleNamespace(default_settings="")
        ta.rule_manager = fake_rm
        ta.sfg = sfg
        ta.taint_manager = TaintEnv()
        ta.rule_applier = TaintRuleApplier(ta)
        ta.path_finder = PathFinder(ta)
        return ta

    def test_node_family_does_not_leak_across_redefinition_with_extra_instance(self):
        sfg = nx.DiGraph()
        def1 = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=10, index=-1, name="assign_stmt")
        x10 = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=10, index=0, node_id=500, name="x")
        def2 = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=20, index=-1, name="assign_stmt")
        x20_def = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=20, index=1, node_id=500, name="x")
        x20_extra = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=20, index=2, node_id=500, name="x", context=77)
        sfg.add_edge(def1, x10, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=10))
        sfg.add_edge(def2, x20_def, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=20))
        sfg.add_node(x20_extra)

        ta = self._make_ta(sfg)
        ta.path_finder.propagate_taint(x10)
        self.assertEqual(ta.taint_manager.get_symbol_node_tag(x20_def), 0)
        self.assertEqual(ta.taint_manager.get_symbol_node_tag(x20_extra), 0)

    def test_trace_parents_path_recovers_state_family_alias_flow(self):
        sfg = nx.DiGraph()
        n_tainted = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=10, name="t")
        s_field = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=2, index=1, node_id=101, name="secret")
        s_box_mut = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=2, index=2, node_id=100, name="box")
        s_box_orig = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=0, node_id=100, name="box")
        n_alias = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=3, index=0, node_id=11, name="alias")
        n_sink = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=4, index=-1, name="call_stmt")

        sfg.add_edge(n_tainted, s_field, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=2))
        sfg.add_edge(s_box_mut, s_field, weight=SFGEdge(edge_type=SFG_EDGE_KIND.STATE_INCLUSION, stmt_id=2))
        sfg.add_edge(n_alias, s_box_orig, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=3))
        sfg.add_edge(n_alias, n_sink, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=4))

        ta = self._make_ta(sfg)
        ta.path_finder.propagate_taint(n_tainted)
        flow = ta.path_finder.reconstruct_define_use_path(n_tainted, n_sink)
        self.assertIsNotNone(flow)
        self.assertEqual(flow.parent_to_sink[-1], n_sink)

    def test_sanitizer_blocks_interprocedural_bypass_and_respects_scope(self):
        sfg = nx.DiGraph()
        src_sym = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=1, name="u")
        call_san = SFGNode(
            node_type=SFG_NODE_KIND.STMT,
            def_stmt_id=2,
            index=-1,
            name="call_stmt",
            stmt=SimpleNamespace(
                name="escape",
                operation="call_stmt",
                start_row=1,
                target="out",
                positional_args=[],
                named_args=None,
                packed_positional_args=None,
                packed_named_args=None,
            ),
        )
        out_sym = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=2, index=1, node_id=2, name="out")
        param_sym = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=10, index=0, node_id=3, name="p", context=2)
        sfg.add_edge(src_sym, call_san, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=2))
        sfg.add_edge(call_san, out_sym, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=2))
        sfg.add_edge(src_sym, param_sym, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_FLOW, stmt_id=10))

        # Scoped to a different file -> must NOT block
        other_rule = Rule(kind="prop", lang="python", operation="call_stmt", name="escape", unit_name="other.py", unset=True)
        ta_other = self._make_ta(sfg, rules_prop=[other_rule], unit_path="/repo/app.py")
        self.assertTrue(ta_other.rule_applier.apply_propagation_rules(call_san))

        # Scoped to this file -> blocks both defined symbol and callee context flow
        match_rule = Rule(kind="prop", lang="python", operation="call_stmt", name="escape", unit_name="app.py", unset=True)
        ta = self._make_ta(sfg, rules_prop=[match_rule], unit_path="/repo/app.py")
        ta.path_finder.propagate_taint(src_sym)
        self.assertEqual(ta.taint_manager.get_symbol_node_tag(out_sym), 0)
        self.assertEqual(ta.taint_manager.get_symbol_node_tag(param_sym), 0)
        self.assertEqual(ta.get_symbol_with_states_tag(out_sym), 0)

    def test_partial_taint_derived_values_propagate_to_array_read_while_aliases_isolate(self):
        sfg = nx.DiGraph()
        s_secret = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=0, node_id=101, name="secret")
        s_box = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=1, node_id=100, name="box")
        sym_box = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=10, name="box")
        call_dumps = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=2, index=-1, name="call_stmt")
        sym_s = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=2, index=0, node_id=11, name="s")
        arr_read = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=3, index=-1, name="array_read")
        sym_c = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=3, index=0, node_id=12, name="c")

        # Alias identity(box) shares state_id=100 -> must stay partial (not taint clean field read)
        call_id = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=4, index=-1, name="call_stmt")
        sym_alias = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=4, index=0, node_id=13, name="alias")
        s_box_alias = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=4, index=2, node_id=100, name="box")
        fld_clean = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=5, index=-1, name="field_read")
        sym_clean = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=5, index=0, node_id=14, name="clean")

        sfg.add_edge(s_box, s_secret, weight=SFGEdge(edge_type=SFG_EDGE_KIND.STATE_INCLUSION, stmt_id=1))
        sfg.add_edge(sym_box, s_box, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1))
        sfg.add_edge(sym_box, call_dumps, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=2))
        sfg.add_edge(call_dumps, sym_s, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=2))
        sfg.add_edge(sym_s, arr_read, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=3))
        sfg.add_edge(arr_read, sym_c, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=3))
        sfg.add_edge(sym_box, call_id, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=4))
        sfg.add_edge(call_id, sym_alias, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=4))
        sfg.add_edge(sym_alias, s_box_alias, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=4))
        sfg.add_edge(sym_alias, fld_clean, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED, stmt_id=5))
        sfg.add_edge(fld_clean, sym_clean, weight=SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED, stmt_id=5))

        ta = self._make_ta(sfg)
        tag = ta.path_finder.propagate_taint(s_secret)
        self.assertTrue(ta.taint_manager.get_symbol_node_tag(sym_c) & tag)
        self.assertEqual(ta.taint_manager.get_symbol_node_tag(sym_clean), 0)

    def test_build_sarif_report_keeps_distinct_same_line_flows(self):
        from lian.taint.taint_analysis import build_sarif_report

        flows = [
            {"vuln_type": "code_injection", "source_file_path": "/a.py", "source_line": 1, "sink_file_path": "/a.py", "sink_line": 1, "source_stmt_id": 10, "sink_stmt_id": 11, "data_flow": []},
            {"vuln_type": "code_injection", "source_file_path": "/a.py", "source_line": 1, "sink_file_path": "/a.py", "sink_line": 1, "source_stmt_id": 12, "sink_stmt_id": 13, "data_flow": []},
            {"vuln_type": "code_injection", "source_file_path": "/a.py", "source_line": 1, "sink_file_path": "/a.py", "sink_line": 1, "source_stmt_id": 10, "sink_stmt_id": 11, "data_flow": []},
        ]
        report = build_sarif_report(flows)
        self.assertEqual(len(report["runs"][0]["results"]), 2)



if __name__ == "__main__":
    unittest.main()
