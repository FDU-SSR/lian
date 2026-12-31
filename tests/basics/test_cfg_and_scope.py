#!/usr/bin/env python3

import os
import tempfile
import unittest
from dataclasses import dataclass
from types import SimpleNamespace
from unittest.mock import patch

import networkx as nx

from tests import _bootstrap  # noqa: F401

from lian.common_structs import State, StmtStatus, Symbol, SymbolStateSpace
from lian.config.constants import CONTROL_FLOW_KIND, LIAN_SYMBOL_KIND
from lian.util import util
from lian.util.data_model import DataModel
from lian.util.gir_block import GIRBlockViewer


class TestCfgAndScope(unittest.TestCase):
    def test_cfg_yield_uses_block_local_index_even_after_prior_functions(self):
        import pandas as pd
        from lian.main import Lian
        from lian.basics.control_flow import ControlFlowAnalysis

        code = (
            "def helper(x):\n"
            "    y = x + 1\n"
            "    z = y * 2\n"
            "    return z\n"
            "\n"
            "def gen(a, b, c):\n"
            "    yield 1, 4\n"
            "    yield a, helper(c)\n"
            "    yield a + b\n"
        )
        with tempfile.TemporaryDirectory() as td:
            src_path = os.path.join(td, "sample.py")
            with open(src_path, "w", encoding="utf-8") as f:
                f.write(code)
            argv = ["", "semantic", "-f", "-q", "-l", "python", "--nomock", "-w", td, src_path]
            with patch("sys.argv", argv):
                Lian().run()
            ws = os.path.join(td, "lian_workspace")
            gir_df = pd.read_feather(os.path.join(ws, "frontend", "gir.bundle0"))
            cfg_df = pd.read_feather(os.path.join(ws, "semantic_p1", "cfg.bundle0"))

            gen_row = gir_df[(gir_df["operation"] == "method_decl") & (gir_df["name"] == "gen")].iloc[0]
            gen_cfg = cfg_df[cfg_df["method_id"] == int(gen_row["stmt_id"])]
            edges = set(zip(gen_cfg["src_stmt_id"].tolist(), gen_cfg["dst_stmt_id"].tolist(), gen_cfg["control_flow_type"].tolist()))
            nodes = {u for u, _, _ in edges} | {v for _, v, _ in edges}

            body_id = int(gen_row["body"])
            body_stmts = gir_df[gir_df["parent_stmt_id"] == body_id]
            yield_ids = body_stmts[body_stmts["operation"] == "yield_stmt"]["stmt_id"].astype(int).tolist()
            call_ids = body_stmts[body_stmts["operation"] == "call_stmt"]["stmt_id"].astype(int).tolist()
            add_ids = body_stmts[body_stmts["operation"] == "assign_stmt"]["stmt_id"].astype(int).tolist()

            self.assertEqual(len(yield_ids), 3)
            self.assertEqual(len(call_ids), 1)
            self.assertEqual(len(add_ids), 1)
            for sid in yield_ids + call_ids + add_ids:
                self.assertIn(sid, nodes, f"stmt {sid} dropped from generator CFG: {edges}")
            for yid in yield_ids:
                self.assertIn((yid, -1, 0), edges, f"yield {yid} missing exit edge")

    def test_cfg_empty_compound_decl_does_not_truncate_enclosing_block(self):
        from lian.basics.control_flow import ControlFlowAnalysis

        @dataclass
        class DeclStmt:
            stmt_id: int
            operation: str
            parameters: object = None
            init: object = None
            body: object = None
            static_init: object = None
            fields: object = None
            methods: object = None
            nested: object = None

        class StubLoader:
            def __init__(self):
                self.saved = None

            def get_method_cfg(self, method_id):
                return None

            def save_method_cfg(self, method_id, graph):
                self.saved = graph

        body = GIRBlockViewer([
            DeclStmt(10, "method_decl"),
            DeclStmt(11, "assign_stmt"),
        ])
        loader = StubLoader()
        cfg = ControlFlowAnalysis(loader, 1, GIRBlockViewer([]), body).analyze()
        self.assertTrue(cfg.has_edge(10, 11), f"expected edge 10->11, got {list(cfg.edges())}")
        self.assertTrue(cfg.has_edge(11, -1), f"expected edge 11->-1, got {list(cfg.edges())}")

    def test_cfg_reads_nested_decl_blocks_inside_parameter_decls(self):
        from lian.basics.control_flow import ControlFlowAnalysis
        from lian.util.gir_block import GIRBlockViewer

        param_rows = [
            {"operation": "parameter_decl", "stmt_id": 10, "name": "x"},
            {
                "operation": "class_decl",
                "stmt_id": 11,
                "name": "DefaultCls",
                "static_init": None,
                "init": None,
                "fields": None,
                "methods": 12,
                "nested": None,
            },
            {"operation": "block_start", "stmt_id": 12, "parent_stmt_id": 11},
            {"operation": "method_decl", "stmt_id": 13, "parent_stmt_id": 12, "name": "m"},
            {"operation": "block_end", "stmt_id": 12, "parent_stmt_id": 11},
        ]
        body_rows = [
            {"operation": "return_stmt", "stmt_id": 20, "name": "x"},
        ]
        fake_loader = SimpleNamespace(
            get_method_cfg=lambda _mid: None,
            save_method_cfg=lambda _mid, _cfg: None,
        )
        cfa = ControlFlowAnalysis(
            fake_loader, 1, GIRBlockViewer(DataModel(param_rows)), GIRBlockViewer(DataModel(body_rows))
        )
        cfg = cfa.analyze()
        self.assertIn(11, cfg)
        self.assertIn(13, cfg)

    def test_common_import_def_use_handles_none_name(self):
        from lian.basics.stmt_def_use_analysis import StmtDefUseAnalysis

        sdu = StmtDefUseAnalysis.__new__(StmtDefUseAnalysis)
        sdu.symbol_state_space = SymbolStateSpace()
        sdu.stmt_id_to_status = {}
        sdu.each_stmt_defined_states = set()
        sdu.all_symbol_ids = set()
        sdu.create_symbol_and_add_space = lambda *_a, **_kw: -1
        stmt = SimpleNamespace(alias=None, name=None, source=None)
        sdu.common_import_def_use(42, stmt, [-1])
        self.assertEqual(sdu.stmt_id_to_status[42].defined_symbol, -1)

    def test_cfg_loader_returns_digraph_with_edge_weights(self):
        import tempfile
        import networkx as nx
        from lian.config import schema
        from lian.config.constants import CONTROL_FLOW_KIND
        from lian.util import util
        from lian.util.loader.graph_loaders import CFGLoader

        with tempfile.TemporaryDirectory() as tmp:
            opts = SimpleNamespace()
            loader = CFGLoader(opts, schema.control_flow_graph_schema, f"{tmp}/cfg", 8, 4, max_rows=1000)
            g = nx.DiGraph()
            g.add_edge(10, 20, weight=CONTROL_FLOW_KIND.LOOP_BACK)
            loader.save(1, g)
            active = loader.get_item_by_id(1)
            self.assertIs(type(active), nx.DiGraph)
            self.assertEqual(util.get_graph_edge_weight(active, 10, 20), CONTROL_FLOW_KIND.LOOP_BACK)
            loader.export()
            disk = loader.get_item_by_id(1)
            self.assertIs(type(disk), nx.DiGraph)
            self.assertEqual(util.get_graph_edge_weight(disk, 10, 20), CONTROL_FLOW_KIND.LOOP_BACK)

    def test_language_aware_is_variable(self):
        # 1. Language-aware util.is_variable
        from lian.util import util as lian_util
        self.assertTrue(lian_util.is_variable("from", lang="java"))
        self.assertTrue(lian_util.is_variable("in", lang="javascript"))
        self.assertFalse(lian_util.is_variable("from", lang="python"))
        self.assertFalse(lian_util.is_variable("from"))
        self.assertFalse(lian_util.is_variable("None", lang="java"))

    def test_await_stmt_def_use_and_state_propagation(self):
        from lian.basics.stmt_def_use_analysis import StmtDefUseAnalysis
        from lian.core.stmt_states.basic_stmts import BasicStmtsMixin
        space = SymbolStateSpace()
        src_sym_idx = space.add(Symbol(stmt_id=1, symbol_id=10, name="fut"))
        dst_sym_idx = space.add(Symbol(stmt_id=2, symbol_id=11, name="res"))
        val_state_idx = space.add(State(stmt_id=1, value="42"))
        space[src_sym_idx].states = {val_state_idx}

        du = StmtDefUseAnalysis.__new__(StmtDefUseAnalysis)
        du.unit_lang = "rust"
        du.symbol_state_space = space
        du.stmt_id_to_status = {}
        du.frame = SimpleNamespace(defined_states={})
        du.each_stmt_defined_states = set()
        du.create_symbol_or_state_and_add_space = lambda sid, name, *a, **kw: src_sym_idx if name == "fut" else val_state_idx
        du.create_symbol_and_add_space = lambda sid, name, *a, **kw: dst_sym_idx
        saved_statuses = {}
        du.add_status_with_symbol_id_sync = lambda sid, stmt, st: saved_statuses.__setitem__(sid, st)
        du.empty_def_use = lambda sid, stmt: saved_statuses.__setitem__(sid, StmtStatus(sid))
        du.await_stmt_def_use(2, SimpleNamespace(stmt_id=2, operation="await_stmt", target="res", operand="fut"))
        self.assertEqual(saved_statuses[2].defined_symbol, dst_sym_idx)
        self.assertEqual(saved_statuses[2].used_symbols, [src_sym_idx])

        bs = BasicStmtsMixin()
        bs.frame = SimpleNamespace(symbol_state_space=space, stmt_counters={2: 1})
        bs.sfg = None
        bs.read_used_states = lambda idx, in_states: space[idx].states
        bs.await_stmt_state(2, SimpleNamespace(operation="await_stmt"), saved_statuses[2], set())
        self.assertEqual(space[dst_sym_idx].states, {val_state_idx})

    def test_control_flow_for_goto_and_try_catch(self):
        from lian.basics.control_flow import ControlFlowAnalysis
        for_rows = [
            {"stmt_id": 10, "operation": "for_stmt", "parent_stmt_id": 0, "init_body": 11, "condition_prebody": 12, "update_body": 13, "body": 14, "condition": "c"},
            {"stmt_id": 11, "operation": "block_start", "parent_stmt_id": 10},
            {"stmt_id": 15, "operation": "assign_stmt", "parent_stmt_id": 11},
            {"stmt_id": 11, "operation": "block_end", "parent_stmt_id": 10},
            {"stmt_id": 12, "operation": "block_start", "parent_stmt_id": 10},
            {"stmt_id": 17, "operation": "assign_stmt", "parent_stmt_id": 12},
            {"stmt_id": 12, "operation": "block_end", "parent_stmt_id": 10},
            {"stmt_id": 13, "operation": "block_start", "parent_stmt_id": 10},
            {"stmt_id": 19, "operation": "assign_stmt", "parent_stmt_id": 13},
            {"stmt_id": 13, "operation": "block_end", "parent_stmt_id": 10},
            {"stmt_id": 14, "operation": "block_start", "parent_stmt_id": 10},
            {"stmt_id": 21, "operation": "assign_stmt", "parent_stmt_id": 14},
            {"stmt_id": 14, "operation": "block_end", "parent_stmt_id": 10},
        ]
        saved_cfgs = {}
        cfa_loader = SimpleNamespace(get_method_cfg=lambda mid: None, save_method_cfg=lambda mid, g: saved_cfgs.__setitem__(mid, g))
        for_body = GIRBlockViewer(DataModel(for_rows))
        cfa = ControlFlowAnalysis(cfa_loader, 1, None, for_body)
        g = cfa.analyze()
        self.assertTrue(g.has_edge(17, 10))
        self.assertEqual(g[17][10]["weight"], CONTROL_FLOW_KIND.EMPTY)

        goto_rows = [
            {"stmt_id": 30, "operation": "goto_stmt", "parent_stmt_id": 0, "name": "L"},
            {"stmt_id": 31, "operation": "return_stmt", "parent_stmt_id": 0},
            {"stmt_id": 32, "operation": "label_stmt", "parent_stmt_id": 0, "name": "L"},
            {"stmt_id": 33, "operation": "return_stmt", "parent_stmt_id": 0},
        ]
        g2 = ControlFlowAnalysis(cfa_loader, 2, None, GIRBlockViewer(DataModel(goto_rows))).analyze()
        self.assertIn(32, g2)
        self.assertTrue(g2.has_edge(30, 32))

        try_rows = [
            {"stmt_id": 40, "operation": "try_stmt", "parent_stmt_id": 0, "body": 41, "catch_body": 42, "else_body": -1, "final_body": -1},
            {"stmt_id": 41, "operation": "block_start", "parent_stmt_id": 40},
            {"stmt_id": 43, "operation": "assign_stmt", "parent_stmt_id": 41},
            {"stmt_id": 41, "operation": "block_end", "parent_stmt_id": 40},
            {"stmt_id": 42, "operation": "block_start", "parent_stmt_id": 40},
            {"stmt_id": 45, "operation": "catch_stmt", "parent_stmt_id": 42, "body": 46},
            {"stmt_id": 46, "operation": "block_start", "parent_stmt_id": 45},
            {"stmt_id": 47, "operation": "assign_stmt", "parent_stmt_id": 46},
            {"stmt_id": 46, "operation": "block_end", "parent_stmt_id": 45},
            {"stmt_id": 42, "operation": "block_end", "parent_stmt_id": 40},
        ]
        g3 = ControlFlowAnalysis(cfa_loader, 3, None, GIRBlockViewer(DataModel(try_rows))).analyze()
        self.assertTrue(g3.has_edge(45, 47))

    def test_import_hierarchy_skips_unknown_kind_nodes(self):
        from lian.basics.import_hierarchy import ImportHierarchy
        ih = ImportHierarchy.__new__(ImportHierarchy)
        ih.symbol_id_to_symbol_node = {}
        ih.module_name_to_symbol_nodes = {}
        ih._delta_log = None
        ih.add_import_graph_edge = lambda *a, **kw: None
        ih.add_import_graph_node(LIAN_SYMBOL_KIND.UNKNOWN_KIND, -99, "missing_mod", 0, 1)
        self.assertNotIn("missing_mod", ih.module_name_to_symbol_nodes)
        self.assertIn(-99, ih.symbol_id_to_symbol_node)

    def test_js_var_decl_hoisting_preserves_closure_scope(self):
        from lian.events.default_event_handlers import add_var_decl
        from lian.events.handler_template import EventData
        # 3. add_var_decl.adjust_variable_decls for JS: closure mutation stays local, undeclared assigns hoist
        gir = [
            {"variable_decl": {"name": "x", "attrs": ["let"]}},
            {"assign_stmt": {"target": "x", "operand": "1"}},
            {
                "method_decl": {
                    "name": "inner",
                    "parameters": [],
                    "body": [
                        {"assign_stmt": {"target": "x", "operand": "2"}},
                        {"assign_stmt": {"target": "g", "operand": "3"}},
                    ],
                }
            },
        ]
        ev = EventData("javascript", 0, gir)
        add_var_decl.adjust_variable_decls(ev)
        top_global_names = {
            s["variable_decl"]["name"]
            for s in ev.out_data
            if isinstance(s, dict) and "variable_decl" in s and "global" in s["variable_decl"].get("attrs", [])
        }
        self.assertNotIn("x", top_global_names)
        self.assertIn("g", top_global_names)

    def test_graph_predecessors_and_successors_fast_path_and_fallback(self):
        for g in (nx.DiGraph(), nx.MultiDiGraph()):
            g.add_edge(1, 2)
            g.add_edge(1, 3)
            g.add_edge(2, 4)
            self.assertEqual(set(util.graph_successors(g, 1)), {2, 3})
            self.assertEqual(set(util.graph_predecessors(g, 2)), {1})
            self.assertEqual(util.graph_successors(g, 999), [])
            self.assertEqual(util.graph_predecessors(g, 999), [])

        class _CustomGraph:
            def __contains__(self, n):
                return n == 1
            def nodes(self):
                return {1, 2}
            def predecessors(self, n):
                return iter([10]) if n == 2 else iter([])
            def successors(self, n):
                return iter([20]) if n == 1 else iter([])

        cg = _CustomGraph()
        self.assertEqual(util.graph_predecessors(cg, 2), [10])
        self.assertEqual(util.graph_successors(cg, 1), [20])
        self.assertEqual(util.graph_successors(cg, 99), [])

    def test_cfg_label_scan_does_not_enter_nested_block(self):
        import pandas as pd
        from lian.basics.control_flow import ControlFlowAnalysis
        from lian.util.gir_block import GIRBlockViewer

        stmts = [
            {"stmt_id": 1, "operation": "block_start", "parent_stmt_id": -1},
            {"stmt_id": 2, "operation": "return_stmt", "parent_stmt_id": 1},
            {"stmt_id": 3, "operation": "if_stmt", "parent_stmt_id": 1, "then_body": 4, "else_body": 7},
            {"stmt_id": 4, "operation": "block_start", "parent_stmt_id": 3},
            {"stmt_id": 5, "operation": "label_stmt", "parent_stmt_id": 4, "name": "inner_lbl"},
            {"stmt_id": 4, "operation": "block_end", "parent_stmt_id": 3},
            {"stmt_id": 7, "operation": "block_start", "parent_stmt_id": 3},
            {"stmt_id": 8, "operation": "assign_stmt", "parent_stmt_id": 7, "target": "b", "operand": "1"},
            {"stmt_id": 7, "operation": "block_end", "parent_stmt_id": 3},
            {"stmt_id": 1, "operation": "block_end", "parent_stmt_id": -1},
        ]
        block = GIRBlockViewer(DataModel(stmts))
        cfa = ControlFlowAnalysis.__new__(ControlFlowAnalysis)
        cfa.cfg = SimpleNamespace(graph=nx.DiGraph())
        cfa.label = {"inner_lbl": 5}
        cfa.stmt_handlers = {
            "return_stmt": lambda *a: ([], -1),
            "if_stmt": lambda *a: ([], 8),
        }
        cfa.link_parent_stmts_to_current_stmt = lambda prev, cur: None
        cfa.analyze_block(block, 1)
        # Nested label_stmt (5) and block_end (6) must NOT be jumped to from outer return_stmt (2)
        self.assertNotIn(5, cfa.cfg.graph.nodes())
        self.assertNotIn(6, cfa.cfg.graph.nodes())

    def test_js_for_let_and_nested_var_hoist_not_promoted_to_global(self):
        from lian.events.default_event_handlers.add_var_decl import adjust_variable_decls
        from lian.events.handler_template import EventData
        from lian.config.constants import EVENT_KIND

        ir = [
            {
                "method_decl": {
                    "name": "f",
                    "parameters": [],
                    "body": [
                        {
                            "for_stmt": {
                                "init_body": [
                                    {"variable_decl": {"name": "i", "attrs": ["let"]}},
                                    {"assign_stmt": {"target": "i", "operand": "0"}},
                                ],
                                "condition_prebody": [],
                                "condition": "i",
                                "update_body": [{"assign_stmt": {"target": "i", "operand": "i"}}],
                                "body": [{"assign_stmt": {"target": "i", "operand": "2"}}],
                            }
                        },
                        {"assign_stmt": {"target": "x", "operand": "1"}},
                        {
                            "if_stmt": {
                                "condition": "true",
                                "then_body": [
                                    {"variable_decl": {"name": "x", "attrs": ["var"]}},
                                    {"assign_stmt": {"target": "x", "operand": "2"}},
                                ],
                                "else_body": [],
                            }
                        },
                        {"assign_stmt": {"target": "real_global", "operand": "3"}},
                    ],
                }
            }
        ]
        ev = EventData("javascript", EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, ir)
        adjust_variable_decls(ev)
        top_globals = {
            s["variable_decl"]["name"]
            for s in ev.out_data
            if isinstance(s, dict) and "variable_decl" in s and "global" in s["variable_decl"].get("attrs", [])
        }
        self.assertNotIn("i", top_globals)
        self.assertNotIn("x", top_globals)
        self.assertIn("real_global", top_globals)


class TestBatch3P1Optimizations(unittest.TestCase):
    def test_gir_block_viewer_from_split_parts_equivalence(self):
        from lian.util.data_model import DataModel
        from lian.util.gir_block import GIRBlockViewer

        params = DataModel([
            {"stmt_id": 1, "operation": "parameter_decl", "name": "a"},
        ])
        body = DataModel([
            {"stmt_id": 2, "operation": "block_start"},
            {"stmt_id": 3, "operation": "assign_stmt", "target": "x", "operand": "a"},
            {"stmt_id": 4, "operation": "return_stmt", "name": "x"},
            {"stmt_id": 2, "operation": "block_end"},
        ])
        va_ref = GIRBlockViewer(params)
        vb_ref = GIRBlockViewer(body)
        v_ref = GIRBlockViewer.from_parts(va_ref, vb_ref)

        v, va, vb = GIRBlockViewer.from_split_parts(params, body)
        self.assertEqual(v.get_all_stmt_ids(), v_ref.get_all_stmt_ids())
        self.assertEqual(va.get_all_stmt_ids(), va_ref.get_all_stmt_ids())
        self.assertEqual(vb.get_all_stmt_ids(), vb_ref.get_all_stmt_ids())
        self.assertEqual(v.get_block_stmt_ids(2), [3, 4])
        self.assertEqual(vb.get_block_stmt_ids(2), [3, 4])
        self.assertEqual([s.stmt_id for s in vb.read_block(2)], [3, 4])
        self.assertEqual([s.stmt_id for s in v.query_operation("assign_stmt")], [3])

        # Empty part_a / empty part_b / both empty
        empty_dm = DataModel([])
        v1, a1, b1 = GIRBlockViewer.from_split_parts(empty_dm, body)
        self.assertEqual(len(a1), 0)
        self.assertEqual(b1.get_all_stmt_ids(), [2, 3, 4])
        self.assertEqual(v1.get_all_stmt_ids(), [2, 3, 4])

        v2, a2, b2 = GIRBlockViewer.from_split_parts(params, empty_dm)
        self.assertEqual(a2.get_all_stmt_ids(), [1])
        self.assertEqual(len(b2), 0)
        self.assertEqual(v2.get_all_stmt_ids(), [1])

        v3, a3, b3 = GIRBlockViewer.from_split_parts(empty_dm, empty_dm)
        self.assertEqual((len(v3), len(a3), len(b3)), (0, 0, 0))

    def test_cfg_add_edge_row_fast_path(self):
        from lian.common_structs import CFGNode, ControlFlowGraph
        from lian.util.data_model import DataModel

        dm = DataModel([
            {"stmt_id": 10, "operation": "assign_stmt"},
            {"stmt_id": 11, "operation": "assign_stmt"},
            {"stmt_id": -2, "operation": "assign_stmt"},
        ])
        r10, r11, rneg = dm.access(0), dm.access(1), dm.access(2)
        cfg = ControlFlowGraph(1)
        cfg.add_edge(r10, r11, 1)
        cfg.add_edge(r10, r11, 9)  # duplicate must keep original weight
        cfg.add_edge(r10, r10, 2)  # self-loop ignored
        cfg.add_edge(rneg, r11, 3)  # negative src ignored
        cfg.add_edge(CFGNode(r11, 5), -1)  # CFGNode + int dst
        self.assertEqual(set(cfg.graph.edges(data="weight")), {(10, 11, 1), (11, -1, 5)})

    def test_is_variable_fast_path_edge_cases(self):
        from lian.util import util as lian_util

        for valid in ("%vv1", "@a", "$x", "_x", "foo", "as", "is"):
            self.assertTrue(lian_util.is_variable(valid), valid)
        for invalid in ("", None, 0, "0", '"abc"', "def", "class", "None", "True", "False"):
            self.assertFalse(lian_util.is_variable(invalid), repr(invalid))
        self.assertTrue(lian_util.is_variable("from", lang="cpp"))
        self.assertFalse(lian_util.is_variable("None", lang="cpp"))
        self.assertFalse(lian_util.is_variable("True", lang="cpp"))
        self.assertFalse(lian_util.is_variable("False", lang="cpp"))


if __name__ == "__main__":
    unittest.main()
