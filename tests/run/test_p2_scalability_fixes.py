#!/usr/bin/env python3

import copy
import json
import os
import pickle
import subprocess
import sys
import tempfile
import time
import unittest
from ctypes import c_void_p, cdll
from pathlib import Path
from types import SimpleNamespace

import networkx as nx
import numpy as np
import pandas as pd
import tree_sitter

import tests.run.init_test as init_test  # noqa: F401 - initializes builtins.profile and sys.path

from lian.common_structs import (
    AccessPoint,
    BitVectorManager,
    CallPath,
    CallSite,
    ComputeFrame,
    MethodDefUseSummary,
    MethodSummaryTemplate,
    ParameterMapping,
    SFGEdge,
    SFGNode,
    Scope,
    State,
    StateDefNode,
    StateFlowGraph,
    StmtStatus,
    Symbol,
    SymbolDefNode,
    SymbolStateSpace,
)
from lian.config import config, lang_config
from lian.config.constants import (
    ACCESS_POINT_KIND,
    ANALYSIS_PHASE_ID,
    LIAN_INTERNAL,
    SFG_EDGE_KIND,
    SFG_NODE_KIND,
    STATE_TYPE_KIND,
)
from lian.basics.stmt_def_use_analysis import StmtDefUseAnalysis
from lian.config import type_table
from lian.core.global_semantics import P3GlobalSemanticAnalysis
from lian.core.prelim_semantics import P2PrelimSemanticAnalysis
from lian.core.resolver import Resolver
from lian.core.stmt_states import StmtStates
from lian.events.handler_template import EventData
from lian.externs.modeling import js_api
from lian.lang import c_parser, csharp_parser, java_parser
from lian.lang.lang_analysis import GIRProcessing
from lian.util import util
from lian.util.data_model import DataModel
from lian.util.loader import (
    GeneralLoader,
    Loader,
    StateFlowGraphLoader,
    StmtStatusLoader,
    SymbolStateSpaceLoader,
)


def _make_ts_parser(lang_name):
    lang = next(item for item in lang_config.LANG_TABLE if item.name == lang_name)
    lib = cdll.LoadLibrary(lang.so_path)
    ts_name = "c_sharp" if lang_name == "csharp" else lang_name
    lang_fn = getattr(lib, f"tree_sitter_{ts_name}")
    lang_fn.restype = c_void_p
    return tree_sitter.Parser(tree_sitter.Language(lang_fn()))


def _make_c_ts_parser():
    return _make_ts_parser("c")


def _parse_lang_gir(lang_name, parser_cls, code, filename):
    parser = _make_ts_parser(lang_name)
    tree = parser.parse(code.encode("utf8"))
    options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
    unit_info = SimpleNamespace(original_path=filename)
    statements = []
    lp = parser_cls(options, unit_info)
    lp.ast_parser = parser
    lp.parse_gir(tree.root_node, statements)
    return statements


class TestIterativeCParserAndFlattener(unittest.TestCase):
    def test_deep_assignment_field_and_binary_chain_under_default_recursionlimit(self):
        parser = _make_c_ts_parser()
        # 25,000 nested field accesses inside assignment_expression -> depth > 25,000
        chain = "x" + ".f" * 25000
        expr_rhs = " + ".join(["1"] * 1200)
        code = f"void f(void) {{ {chain} = {expr_rhs}; }}\n"
        tree = parser.parse(code.encode("utf8"))

        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        unit_info = SimpleNamespace(original_path="deep_expr.c")
        statements = []
        cp = c_parser.Parser(options, unit_info)
        cp.ast_parser = parser
        cp.parse_gir(tree.root_node, statements)

        next_id, flattened = GIRProcessing(1).flatten(statements)
        self.assertGreater(len(flattened), 25000)
        self.assertGreater(next_id, 25000)

    def test_deep_if_else_chain_parses_and_flattens_iteratively(self):
        parser = _make_c_ts_parser()
        # 5,000 chained `else if` branches -> AST & GIR block nesting depth 5,000
        parts = ["void f(int x) {\n  if (x == 0) { x = 1; }\n"]
        parts.extend(f"  else if (x == {i}) {{ x = {i + 1}; }}\n" for i in range(1, 5000))
        parts.append("}\n")
        code = "".join(parts)
        tree = parser.parse(code.encode("utf8"))

        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        unit_info = SimpleNamespace(original_path="deep_if.c")
        statements = []
        cp = c_parser.Parser(options, unit_info)
        cp.ast_parser = parser
        cp.parse_gir(tree.root_node, statements)

        next_id, flattened = GIRProcessing(1).flatten(statements)
        self.assertGreater(len(flattened), 10000)
        self.assertGreater(next_id, 10000)

    def test_timegm_header_parses_and_flattens_if_available(self):
        timegm_path = Path(
            "/data/lican/run150/c/CVE-2026-10646/workspace/modules/lib/picolibc/test/timegm.h"
        )
        if not timegm_path.exists():
            self.skipTest(f"Fixture not found: {timegm_path}")

        parser = _make_c_ts_parser()
        tree = parser.parse(timegm_path.read_bytes())
        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        unit_info = SimpleNamespace(original_path=str(timegm_path))
        statements = []
        cp = c_parser.Parser(options, unit_info)
        cp.ast_parser = parser
        cp.parse_gir(tree.root_node, statements)

        next_id, flattened = GIRProcessing(1).flatten(statements)
        self.assertGreater(len(flattened), 0)
        self.assertGreater(next_id, 1)


class TestStateBitUpdateLinearScaling(unittest.TestCase):
    def test_update_out_states_5000_same_state_id_linear_and_correct(self):
        analysis = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
        space = SymbolStateSpace()
        # Index 0: defined symbol (unused / empty)
        sym = Symbol(stmt_id=1, symbol_id=10, name="x", states=set())
        sym_idx = space.add(sym)

        # Pre-existing stale state in in_state_bits with state_id=42
        stale_state = State(stmt_id=1, state_id=42, source_symbol_id=10)
        stale_idx = space.add(stale_state)
        stale_node = StateDefNode(index=stale_idx, state_id=42, stmt_id=1)

        other_state = State(stmt_id=1, state_id=99, source_symbol_id=10)
        other_idx = space.add(other_state)
        other_node = StateDefNode(index=other_idx, state_id=99, stmt_id=1)

        old_index_ceiling = len(space)
        defined_states = set()
        for _ in range(5000):
            s = State(stmt_id=2, state_id=42, source_symbol_id=10)
            defined_states.add(space.add(s))

        frame = SimpleNamespace(
            symbol_state_space=space,
            all_state_defs={stale_node, other_node},
            defined_states={42: {stale_node}, 99: {other_node}},
            state_bit_vector_manager=BitVectorManager(),
        )
        frame.state_bit_vector_manager.init({stale_node, other_node})

        status = StmtStatus(
            stmt_id=2,
            defined_symbol=sym_idx,
            defined_states=defined_states,
            in_state_bits={stale_node, other_node},
        )

        t0 = time.perf_counter()
        new_set = analysis.update_out_states(2, frame, status, old_index_ceiling)
        elapsed = time.perf_counter() - t0

        self.assertLess(elapsed, 0.5)
        self.assertEqual(len(new_set), 5000)
        self.assertNotIn(stale_node, status.out_state_bits)
        self.assertIn(other_node, status.out_state_bits)
        self.assertEqual(len(status.out_state_bits), 5001)


class TestSummaryStateDeduplication(unittest.TestCase):
    def test_compact_duplicate_state_ids_merges_fields_arrays_and_tangping(self):
        space = SymbolStateSpace()
        # 0: child A (state_id=10)
        c1 = space.add(State(stmt_id=1, state_id=10, value="a"))
        # 1: child A duplicate (state_id=10)
        c2 = space.add(State(stmt_id=2, state_id=10, value="a"))
        # 2: parent 1 (state_id=20) pointing to c1
        p1 = space.add(
            State(
                stmt_id=3,
                state_id=20,
                fields={"f": {c1}},
                array=[{c1}],
            )
        )
        # 3: parent 2 (state_id=20) pointing to c2 with extra field and tangping
        p2 = space.add(
            State(
                stmt_id=4,
                state_id=20,
                fields={"g": {c2}},
                tangping_flag=True,
                tangping_elements={c2},
            )
        )
        # 4: symbol pointing to p1 and p2
        sym_idx = space.add(Symbol(stmt_id=5, symbol_id=7, name="s", states={p1, p2}))
        space.old_index_to_new_index = {100: c1, 101: c2, 102: p1, 103: p2, 104: sym_idx}

        space.compact_duplicate_state_ids()

        # Expect 3 entries left: state_id=10, state_id=20, Symbol
        self.assertEqual(len(space), 3)
        self.assertEqual(space.old_index_to_new_index[100], space.old_index_to_new_index[101])
        self.assertEqual(space.old_index_to_new_index[102], space.old_index_to_new_index[103])

        dedup_child_idx = space.old_index_to_new_index[100]
        dedup_parent_idx = space.old_index_to_new_index[102]
        dedup_sym_idx = space.old_index_to_new_index[104]

        parent_state = space[dedup_parent_idx]
        self.assertTrue(parent_state.tangping_flag)
        self.assertEqual(parent_state.fields, {})
        self.assertEqual(parent_state.array, [])
        self.assertEqual(parent_state.tangping_elements, {dedup_child_idx})
        self.assertEqual(space[dedup_sym_idx].states, {dedup_parent_idx})

    def test_diamond_call_graph_p2_summary_stays_bounded(self):
        lines = []
        lines.append(
            "int f0(int x) {\n"
            "  g_a = x + 1;\n"
            "  g_b = x + 2;\n"
            "  return g_a;\n"
            "}\n"
        )
        for k in range(1, 13):
            lines.append(
                f"int f{k}(int x) {{\n"
                f"  int r1 = f{k - 1}(x);\n"
                f"  int r2 = f{k - 1}(r1);\n"
                f"  return r2;\n"
                f"}}\n"
            )

        with tempfile.TemporaryDirectory(prefix="lian_diamond_p2_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            project_dir = tmp_path / "project"
            workspace_dir = tmp_path / "workspace"
            project_dir.mkdir()
            (project_dir / "diamond.c").write_text("".join(lines), encoding="utf8")

            env = os.environ.copy()
            src_path = str(Path(__file__).resolve().parents[2] / "src")
            env["PYTHONPATH"] = (
                src_path if not env.get("PYTHONPATH") else src_path + os.pathsep + env["PYTHONPATH"]
            )

            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "lian.main",
                    "semantic",
                    "-f",
                    str(project_dir),
                    "-l",
                    "c",
                    "-w",
                    str(workspace_dir),
                    "--enable-p2",
                    "-q",
                ],
                cwd=Path(__file__).resolve().parents[2],
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
            )
            self.assertEqual(
                result.returncode,
                0,
                msg=f"stdout:\n{result.stdout}\n\nstderr:\n{result.stderr}",
            )

            p2_dir = workspace_dir / "lian_workspace" / "semantic_p2"
            space_bundle = p2_dir / "space_summary_p2.bundle0"
            self.assertTrue(space_bundle.exists())
            df_sp = pd.read_feather(space_bundle)
            # Without deduplication, 12-level diamond produces >= 2^12 = 4096 states in f12 alone.
            max_rows_per_method = int(df_sp["method_id"].value_counts().max())
            self.assertLess(max_rows_per_method, 64)

            s1_bundle = workspace_dir / "lian_workspace" / "semantic_p1" / "s2space_p1.bundle0"
            self.assertTrue(s1_bundle.exists())
            df_s1 = pd.read_feather(s1_bundle)
            ga_ids = set(df_s1[df_s1["name"] == "g_a"]["symbol_id"].dropna().astype(int))
            gb_ids = set(df_s1[df_s1["name"] == "g_b"]["symbol_id"].dropna().astype(int))
            self.assertTrue(ga_ids)
            self.assertTrue(gb_ids)
            self.assertTrue(ga_ids.isdisjoint(gb_ids))
            self.assertTrue(all(v < 0 for v in ga_ids | gb_ids))

            f0_ext = set()
            db_path = workspace_dir / "lian_workspace" / "metadata.db"
            if db_path.is_file():
                import json as _json
                import sqlite3 as _sqlite3
                conn = _sqlite3.connect(str(db_path))
                try:
                    for (raw_ext,) in conn.execute("SELECT defined_external_symbol_ids FROM method_def_use_summary"):
                        f0_ext.update(int(v) for v in _json.loads(raw_ext))
                finally:
                    conn.close()
            else:
                def_use_path = workspace_dir / "lian_workspace" / "semantic_p1" / "method_def_use_summary"
                df_du = pd.read_feather(def_use_path)
                for vals in df_du["defined_external_symbol_ids"]:
                    f0_ext.update(int(v) for v in vals)
            self.assertTrue(ga_ids.issubset(f0_ext))
            self.assertTrue(gb_ids.issubset(f0_ext))


class TestBinaryCapAndSliceFixes(unittest.TestCase):
    def _make_stmt_states(self):
        analysis = StmtStates.__new__(StmtStates)
        space = SymbolStateSpace()
        sfg = SimpleNamespace(add_edge=lambda *args, **kwargs: None)
        frame = SimpleNamespace(
            symbol_state_space=space,
            stmt_counters={1: config.FIRST_ROUND},
            stmt_id_to_status={},
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
        )
        analysis.frame = frame
        analysis.sfg = sfg
        analysis.used_symbol_id_to_indexes = {}
        analysis.context = None
        analysis.analysis_phase_id = ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        analysis.complete_graph = False
        analysis.loader = None
        analysis.resolver = None
        return analysis, frame, space

    def test_binary_assign_exact_when_small_and_anything_when_exceeding_cap(self):
        analysis, frame, space = self._make_stmt_states()

        # Small case: 2 x 2 = 4 states <= MAX_BINARY_RESULT_STATES
        op1_states = {
            space.add(State(stmt_id=1, value="a", data_type=LIAN_INTERNAL.STRING)),
            space.add(State(stmt_id=1, value="b", data_type=LIAN_INTERNAL.STRING)),
        }
        op2_states = {
            space.add(State(stmt_id=1, value="1", data_type=LIAN_INTERNAL.STRING)),
            space.add(State(stmt_id=1, value="2", data_type=LIAN_INTERNAL.STRING)),
        }
        s1 = space.add(Symbol(stmt_id=1, symbol_id=10, name="s1", states=op1_states))
        s2 = space.add(Symbol(stmt_id=1, symbol_id=11, name="s2", states=op2_states))
        dst = space.add(Symbol(stmt_id=1, symbol_id=12, name="dst"))
        status = StmtStatus(stmt_id=1, defined_symbol=dst, used_symbols=[s1, s2])
        frame.stmt_id_to_status[1] = status
        stmt = SimpleNamespace(stmt_id=1, operation="assign_stmt", operator="+", operand2="s2")
        analysis.assign_stmt_state(1, stmt, status, {10: op1_states, 11: op2_states})
        self.assertEqual(len(space[dst].states), 4)

        # Large case: 5 x 5 = 25 distinct results > MAX_BINARY_RESULT_STATES (16) -> 1 ANYTHING state
        big1_states = {
            space.add(State(stmt_id=2, value=f"L{i}", data_type=LIAN_INTERNAL.STRING))
            for i in range(5)
        }
        big2_states = {
            space.add(State(stmt_id=2, value=f"R{i}", data_type=LIAN_INTERNAL.STRING))
            for i in range(5)
        }
        bs1 = space.add(Symbol(stmt_id=2, symbol_id=20, name="bs1", states=big1_states))
        bs2 = space.add(Symbol(stmt_id=2, symbol_id=21, name="bs2", states=big2_states))
        bdst = space.add(Symbol(stmt_id=2, symbol_id=22, name="bdst"))
        bstatus = StmtStatus(stmt_id=2, defined_symbol=bdst, used_symbols=[bs1, bs2])
        frame.stmt_id_to_status[2] = bstatus
        frame.stmt_counters[2] = config.FIRST_ROUND
        bstmt = SimpleNamespace(stmt_id=2, operation="assign_stmt", operator="+", operand2="bs2")
        analysis.assign_stmt_state(2, bstmt, bstatus, {20: big1_states, 21: big2_states})

        self.assertEqual(len(space[bdst].states), 1)
        only_state = space[next(iter(space[bdst].states))]
        self.assertEqual(only_state.state_type, STATE_TYPE_KIND.ANYTHING)

    def test_slice_write_extended_mismatch_step_zero_and_none_bounds(self):
        analysis, frame, space = self._make_stmt_states()

        e0 = space.add(State(stmt_id=1, value="1", data_type=LIAN_INTERNAL.INT))
        e1 = space.add(State(stmt_id=1, value="2", data_type=LIAN_INTERNAL.INT))
        e2 = space.add(State(stmt_id=1, value="3", data_type=LIAN_INTERNAL.INT))
        arr_state_idx = space.add(State(stmt_id=1, array=[{e0}, {e1}, {e2}]))
        src_val_idx = space.add(State(stmt_id=1, value="9", data_type=LIAN_INTERNAL.INT))

        arr_sym = space.add(Symbol(stmt_id=1, symbol_id=10, name="arr", states={arr_state_idx}))
        src_sym = space.add(Symbol(stmt_id=1, symbol_id=11, name="src", states={src_val_idx}))
        start_idx = space.add(State(stmt_id=1, value=0, data_type=LIAN_INTERNAL.INT))
        end_idx = space.add(State(stmt_id=1, value=3, data_type=LIAN_INTERNAL.INT))
        step_idx = space.add(State(stmt_id=1, value=2, data_type=LIAN_INTERNAL.INT))
        step_zero_idx = space.add(State(stmt_id=1, value=0, data_type=LIAN_INTERNAL.INT))
        none_idx = space.add(State(stmt_id=1, value=None, data_type=""))

        start_sym = space.add(Symbol(stmt_id=1, symbol_id=12, name="start", states={start_idx}))
        end_sym = space.add(Symbol(stmt_id=1, symbol_id=13, name="end", states={end_idx}))
        step_sym = space.add(Symbol(stmt_id=1, symbol_id=14, name="step", states={step_idx}))

        # Extended slice mismatch: [0:3:2] has length 2 while source_states_set has 1 element
        status = StmtStatus(
            stmt_id=2,
            defined_symbol=arr_sym,
            used_symbols=[arr_sym, src_sym, start_sym, end_sym, step_sym],
        )
        frame.stmt_id_to_status[2] = status
        frame.stmt_counters[2] = config.FIRST_ROUND
        stmt = SimpleNamespace(stmt_id=2, operation="slice_write")
        in_states = {
            10: {arr_state_idx},
            11: {src_val_idx},
            12: {start_idx},
            13: {end_idx},
            14: {step_idx},
        }
        analysis.slice_write_stmt_state(2, stmt, status, in_states)
        out_state = space[next(iter(space[arr_sym].states))]
        self.assertTrue(out_state.tangping_flag)
        copied = out_state.copy()
        self.assertTrue(copied.tangping_flag)

        # step == 0 and None bound should also fall back to tangping cleanly
        in_states_zero = {
            10: {arr_state_idx},
            11: {src_val_idx},
            12: {none_idx},
            13: {end_idx},
            14: {step_zero_idx},
        }
        analysis.slice_write_stmt_state(2, stmt, status, in_states_zero)
        out_state2 = space[next(iter(space[arr_sym].states))]
        self.assertTrue(out_state2.tangping_flag)

    def test_slice_read_step_zero_and_none_bounds(self):
        analysis, frame, space = self._make_stmt_states()

        e0 = space.add(State(stmt_id=1, value="1", data_type=LIAN_INTERNAL.INT))
        e1 = space.add(State(stmt_id=1, value="2", data_type=LIAN_INTERNAL.INT))
        arr_state_idx = space.add(State(stmt_id=1, array=[{e0}, {e1}]))
        none_idx = space.add(State(stmt_id=1, value=None, data_type=""))
        step_zero_idx = space.add(State(stmt_id=1, value=0, data_type=LIAN_INTERNAL.INT))

        arr_sym = space.add(Symbol(stmt_id=1, symbol_id=10, name="arr", states={arr_state_idx}))
        start_sym = space.add(Symbol(stmt_id=1, symbol_id=12, name="start", states={none_idx}))
        end_sym = space.add(Symbol(stmt_id=1, symbol_id=13, name="end", states={none_idx}))
        step_sym = space.add(Symbol(stmt_id=1, symbol_id=14, name="step", states={step_zero_idx}))
        target_sym = space.add(Symbol(stmt_id=2, symbol_id=15, name="res"))

        status = StmtStatus(
            stmt_id=2,
            defined_symbol=target_sym,
            used_symbols=[arr_sym, start_sym, end_sym, step_sym],
        )
        frame.stmt_id_to_status[2] = status
        frame.stmt_counters[2] = config.FIRST_ROUND
        stmt = SimpleNamespace(stmt_id=2, operation="slice_read")
        in_states = {
            10: {arr_state_idx},
            12: {none_idx},
            13: {none_idx},
            14: {step_zero_idx},
        }
        analysis.slice_read_stmt_state(2, stmt, status, in_states)
        self.assertGreaterEqual(len(space[target_sym].states), 1)


class TestLoaderCachingAndIsolation(unittest.TestCase):
    def test_general_loader_cache_on_export_false_does_not_retain_bundle(self):
        class DummyLoader(GeneralLoader):
            def flatten_item_when_saving(self, _id, item_content):
                return [{"method_id": _id, "val": item_content}]

            def query_flattened_item_when_loading(self, _id, bundle_data):
                return bundle_data.query_index_column_value("method_id", _id)

        with tempfile.TemporaryDirectory(prefix="lian_loader_cache_") as tmp_dir:
            summary_path = os.path.join(tmp_dir, "dummy")
            loader = DummyLoader(
                options=SimpleNamespace(),
                item_schema=["method_id", "val"],
                bundle_path_summary=summary_path,
                item_cache_capacity=4,
                bundle_cache_capacity=4,
                cache_on_export=False,
            )
            loader.save(1, "hello")
            loader.export()

            self.assertTrue(os.path.exists(f"{summary_path}.bundle0"))
            self.assertEqual(len(loader.bundle_cache.cache), 0)

    def test_p2_decoded_cache_copy_isolation_and_invalidation(self):
        with tempfile.TemporaryDirectory(prefix="lian_p2_decoded_") as tmp_dir:
            options = SimpleNamespace(workspace=os.path.join(tmp_dir, "lian_workspace"))
            os.makedirs(os.path.join(options.workspace, config.FRONTEND_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P1_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P2_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P3_DIR), exist_ok=True)
            loader = Loader(options)

            sp = SymbolStateSpace()
            sp.add(State(stmt_id=1, value="x"))
            loader.save_symbol_state_space_summary_p2(101, sp)

            node_a = SymbolDefNode(index=0, symbol_id=10, stmt_id=2)
            node_b = SymbolDefNode(index=1, symbol_id=11, stmt_id=4)
            node_c = SymbolDefNode(index=2, symbol_id=12, stmt_id=8)

            g = nx.DiGraph()
            g.add_edge(1, node_a)
            loader.save_method_symbol_graph_p2(101, g)

            # Mutate returned space summary and graph; cached copies must stay isolated.
            sp1 = loader.get_symbol_state_space_summary_p2(101)
            sp1.old_index_to_new_index[0] = 999
            sp2 = loader.get_symbol_state_space_summary_p2(101)
            self.assertNotIn(0, sp2.old_index_to_new_index)

            g1 = loader.get_method_symbol_graph_p2(101)
            g1.add_edge(3, node_b)
            g2 = loader.get_method_symbol_graph_p2(101)
            self.assertFalse(g2.has_edge(3, node_b))

            # Invalidation on re-save
            g_new = nx.DiGraph()
            g_new.add_edge(7, node_c)
            loader.save_method_symbol_graph_p2(101, g_new)
            g3 = loader.get_method_symbol_graph_p2(101)
            self.assertTrue(g3.has_edge(7, node_c))
            self.assertFalse(g3.has_edge(1, node_a))


class TestRound2ScalabilityAndPerfFixes(unittest.TestCase):
    def _make_stmt_states(self, phase=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS, loader=None):
        analysis = StmtStates.__new__(StmtStates)
        space = SymbolStateSpace()
        sfg = SimpleNamespace(add_edge=lambda *args, **kwargs: None)
        frame = SimpleNamespace(
            method_id=100,
            symbol_state_space=space,
            stmt_counters={1: config.FIRST_ROUND, 2: config.FIRST_ROUND},
            stmt_id_to_status={},
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
            stmt_id_to_callee_info={},
            method_summary_template=MethodSummaryTemplate(),
            method_summary_instance=MethodSummaryTemplate(),
        )
        analysis.frame = frame
        analysis.sfg = sfg
        analysis.used_symbol_id_to_indexes = {}
        analysis.context = None
        analysis.analysis_phase_id = phase
        analysis.complete_graph = False
        analysis.loader = loader
        analysis.resolver = None
        analysis.event_manager = SimpleNamespace(
            notify=lambda *a, **kw: 0,
            has_handlers=lambda *a, **kw: False,
        )
        analysis.lang = "c"
        return analysis, frame, space

    def test_fuse_and_dedup_cyclic_states_and_cap_access_path(self):
        analysis, frame, space = self._make_stmt_states(phase=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS)
        s0 = space.add(State(stmt_id=1, state_id=500, value="n0"))
        s1 = space.add(State(stmt_id=2, state_id=500, value="n1"))
        # Self-referential cycle t -> smaller -> t
        space[s0].fields["smaller"] = {s0, s1}
        space[s1].fields["smaller"] = {s1}
        dst = space.add(Symbol(stmt_id=3, symbol_id=50, name="dst"))
        status = StmtStatus(stmt_id=3, defined_symbol=dst, defined_states={s0, s1})
        frame.stmt_id_to_status[3] = status
        stmt = SimpleNamespace(stmt_id=3, operation="assign_stmt")

        # Must fuse duplicate state_ids without infinite recursion and break cycle
        merged = analysis.fuse_states_to_one_state({s0, s1}, 3, stmt, status)
        self.assertEqual(len(merged), 1)
        merged_state = space[next(iter(merged))]
        self.assertEqual(len(merged_state.fields["smaller"]), 1)

        # P3 recursively_collect_children_fields fuses multiple state_ids too
        a0 = space.add(State(stmt_id=4, state_id=600, value="a0"))
        a1 = space.add(State(stmt_id=5, state_id=600, value="a1"))
        space[a0].fields["next"] = {s0}
        space[a1].fields["next"] = {s1}
        res = analysis.recursively_collect_children_fields(
            stmt_id=3,
            stmt=stmt,
            status=status,
            state_set_in_summary_field=set(),
            state_set_in_arg_field={a0, a1},
            source_symbol_id=50,
            access_path=[AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="x")],
        )
        self.assertEqual(len(res), 1)

        # access_path length is capped at MAX_ACCESS_PATH_LEN
        ap = []
        for i in range(config.MAX_ACCESS_PATH_LEN + 10):
            ap = analysis.copy_and_extend_access_path(
                ap, AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key=f"f{i}")
            )
        self.assertEqual(len(ap), config.MAX_ACCESS_PATH_LEN)

    def test_tangping_object_call_filters_method_decl_and_fuse_defined_states(self):
        method_names = {101: "get_charset", 102: "set_charset", 103: "as_bytes"}
        mock_loader = SimpleNamespace(
            convert_method_id_to_method_name=lambda mid: method_names.get(mid, ""),
            is_method_decl=lambda mid: mid in method_names,
            get_stmt_gir=lambda sid: SimpleNamespace(attrs=None),
        )
        analysis, frame, space = self._make_stmt_states(loader=mock_loader)

        m1 = space.add(State(stmt_id=1, data_type=LIAN_INTERNAL.METHOD_DECL, value=101))
        m2 = space.add(State(stmt_id=1, data_type=LIAN_INTERNAL.METHOD_DECL, value=102))
        m3 = space.add(State(stmt_id=1, data_type=LIAN_INTERNAL.METHOD_DECL, value=103))
        recv_idx = space.add(
            State(stmt_id=1, state_id=900, tangping_flag=True, tangping_elements={m1, m2, m3})
        )
        fld_idx = space.add(State(stmt_id=1, value="get_charset", data_type=LIAN_INTERNAL.STRING))
        recv_sym = space.add(Symbol(stmt_id=2, symbol_id=10, name="msg", states={recv_idx}))
        fld_sym = space.add(Symbol(stmt_id=2, symbol_id=11, name="fld", states={fld_idx}))
        dst_sym = space.add(Symbol(stmt_id=2, symbol_id=12, name="tmp"))
        status = StmtStatus(stmt_id=2, defined_symbol=dst_sym, used_symbols=[recv_sym, fld_sym])
        frame.stmt_id_to_status[2] = status
        frame.stmt_id_to_callee_info[2] = SimpleNamespace(callee_type=0)

        captured_callees = []
        def _fake_compute(stmt_id, stmt, st, in_st, callee_ids, dsym, args, this_set=set(), new_object_flag=False):
            captured_callees.append((set(callee_ids), set(this_set)))
            return None

        analysis.compute_target_method_states = _fake_compute
        analysis.prepare_args = lambda *a, **kw: SimpleNamespace(positional_args=[], named_args=[])
        analysis.read_used_states = lambda sym_idx, in_st: space[sym_idx].states
        analysis.resolver = SimpleNamespace(
            collect_newest_states_by_state_ids=lambda f, st, sid: {recv_idx}
        )
        stmt = SimpleNamespace(stmt_id=2, operation="object_call_stmt")
        analysis.object_call_state(2, stmt, status, {10: {recv_idx}, 11: {fld_idx}})
        self.assertEqual(len(captured_callees), 1)
        self.assertEqual(captured_callees[0][0], {101})

        # _fuse_duplicate_defined_states reduces duplicate state_ids on status.defined_states to 1
        d0 = space.add(State(stmt_id=2, state_id=777, value="v0"))
        d1 = space.add(State(stmt_id=2, state_id=777, value="v1"))
        space[d0].fields["x"] = {m1}
        space[d1].fields["x"] = {m2}
        space[dst_sym].states = {d0, d1}
        status.defined_states = {d0, d1}
        p2 = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
        frame.stmt_state_analysis = analysis
        p2._fuse_duplicate_defined_states(2, stmt, frame, status)
        self.assertEqual(len(status.defined_states), 1)
        self.assertEqual(space[dst_sym].states, status.defined_states)

    def test_array_write_and_field_write_cap_to_tangping(self):
        analysis, frame, space = self._make_stmt_states()
        arr_idx = space.add(State(stmt_id=1, data_type=LIAN_INTERNAL.ARRAY, array=[]))
        val_idx = space.add(State(stmt_id=1, value=7, data_type=LIAN_INTERNAL.INT))
        arr_sym = space.add(Symbol(stmt_id=1, symbol_id=10, name="arr", states={arr_idx}))
        val_sym = space.add(Symbol(stmt_id=1, symbol_id=12, name="val", states={val_idx}))

        # Index > MAX_ARRAY_LEN triggers tangping instead of growing unbounded array
        over_idx = space.add(State(stmt_id=1, value=config.MAX_ARRAY_LEN + 5, data_type=LIAN_INTERNAL.INT))
        over_sym = space.add(Symbol(stmt_id=1, symbol_id=11, name="idx", states={over_idx}))
        status = StmtStatus(stmt_id=2, defined_symbol=arr_sym, used_symbols=[arr_sym, over_sym, val_sym])
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="array_write")
        analysis.array_write_stmt_state(
            2, stmt, status, {10: space[arr_sym].states, 11: {over_idx}, 12: {val_idx}}
        )
        out_arr = space[next(iter(space[arr_sym].states))]
        self.assertTrue(out_arr.tangping_flag)

        # Adding > MAX_STATE_FIELDS transitions struct to tangping and reuses once at tangping cap
        obj_idx = space.add(State(stmt_id=1, fields={f"f{i}": {val_idx} for i in range(config.MAX_STATE_FIELDS)}))
        obj_sym = space.add(Symbol(stmt_id=1, symbol_id=20, name="obj", states={obj_idx}))
        fkey_idx = space.add(State(stmt_id=1, value="extra_field", data_type=LIAN_INTERNAL.STRING))
        fkey_sym = space.add(Symbol(stmt_id=1, symbol_id=21, name="fk", states={fkey_idx}))
        fstatus = StmtStatus(stmt_id=2, defined_symbol=obj_sym, used_symbols=[obj_sym, fkey_sym, val_sym])
        frame.stmt_id_to_status[2] = fstatus
        fstmt = SimpleNamespace(stmt_id=2, operation="field_write")
        analysis.field_write_stmt_state(
            2, fstmt, fstatus, {20: {obj_idx}, 21: {fkey_idx}, 12: {val_idx}}
        )
        out_obj = space[next(iter(space[obj_sym].states))]
        self.assertTrue(out_obj.tangping_flag)
        self.assertLessEqual(len(out_obj.tangping_elements), config.MAX_TANGPING_ELEMENTS)

    def test_data_model_iter_equivalence_with_np_array_rows(self):
        df = pd.DataFrame(
            {
                "stmt_id": [1, 2, 3],
                "name": ["a", None, "c"],
                "tags": [[1, 2], [], [3]],
            },
            index=[10, 20, 30],
        )
        dm = DataModel(df)
        rows = list(dm)
        self.assertEqual([r.get_index() for r in rows], [10, 20, 30])
        self.assertEqual(rows[0].stmt_id, 1)
        self.assertEqual(rows[0].name, "a")
        self.assertEqual(rows[0].tags, [1, 2])
        self.assertIsNone(rows[1].name)
        self.assertIsInstance(rows[0].raw_data(), np.ndarray)

    def test_stmt_status_and_sfg_loader_fast_serialization_roundtrip(self):
        sym0 = SymbolDefNode(index=1, symbol_id=10, stmt_id=2)
        state0 = StateDefNode(index=3, state_id=20, stmt_id=4)
        st1 = StmtStatus(
            stmt_id=5,
            defined_symbol=6,
            used_symbols=[7, 8],
            implicitly_defined_symbols=[9],
            implicitly_used_symbols=[],
            in_symbol_bits={sym0},
            out_symbol_bits={sym0},
            defined_states={3},
            in_state_bits={state0},
            out_state_bits={state0},
            field_name="foo",
        )
        st2 = StmtStatus(
            stmt_id=6,
            defined_symbol=-1,
            used_symbols=[],
            in_symbol_bits=st1.out_symbol_bits,
            out_symbol_bits=st1.out_symbol_bits,
            in_state_bits=st1.out_state_bits,
            out_state_bits=st1.out_state_bits,
            field_name="",
        )
        loader = StmtStatusLoader(
            SimpleNamespace(), [], "/tmp/unused_stmt_status", 4, 2, cache_on_export=False
        )
        rows = loader.flatten_item_when_saving(42, {5: st1, 6: st2})
        self.assertEqual(len(rows), 2)
        for status_obj, row in zip((st1, st2), rows):
            ref = status_obj.to_dict(42)
            for k in (
                "used_symbols",
                "implicitly_defined_symbols",
                "implicitly_used_symbols",
                "in_symbol_bits",
                "out_symbol_bits",
                "defined_states",
                "in_state_bits",
                "out_state_bits",
            ):
                self.assertEqual(json.loads(row[k]), json.loads(ref[k]))
            self.assertEqual(row["field"], ref["field"])

        restored = loader.unflatten_item_dataframe_when_loading(42, DataModel(rows))
        self.assertEqual(restored[5].in_symbol_bits, {sym0})
        self.assertEqual(restored[6].in_state_bits, {state0})
        self.assertIsNot(restored[5].in_state_bits, restored[6].in_state_bits)

        sfg_loader = StateFlowGraphLoader(
            SimpleNamespace(), [], "/tmp/unused_sfg", 4, 2, cache_on_export=False
        )
        g = nx.DiGraph()
        n1 = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=2, node_id=3, name="a")
        n2 = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=4, node_id=5)
        edge = SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1)
        g.add_edge(n1, n2, weight=edge)
        sfg_rows = sfg_loader.flatten_item_when_saving(42, g)
        self.assertEqual(len(sfg_rows), 3)
        self.assertEqual(sum(1 for r in sfg_rows if r["node_idx"] >= 0), 2)
        self.assertEqual(sum(1 for r in sfg_rows if r["node_idx"] < 0), 1)
        g2 = sfg_loader.unflatten_item_dataframe_when_loading(42, DataModel(sfg_rows))
        self.assertEqual(len(g2.edges), 1)

    def test_adjust_index_zero_does_not_alias_cached_status_sets(self):
        p3 = P3GlobalSemanticAnalysis.__new__(P3GlobalSemanticAnalysis)
        sym0 = SymbolDefNode(index=0, symbol_id=10, stmt_id=1)
        st0 = StateDefNode(index=1, state_id=20, stmt_id=2)
        src_status = StmtStatus(
            stmt_id=5,
            defined_symbol=0,
            in_symbol_bits={sym0},
            out_symbol_bits={sym0},
            in_state_bits={st0},
            out_state_bits={st0},
        )
        copied_map = {5: src_status.copy()}
        frame = SimpleNamespace(
            defined_states={20: {st0}},
            all_symbol_defs={sym0},
            all_state_defs={st0},
        )
        space = SymbolStateSpace()
        space.add(Symbol(stmt_id=1, symbol_id=10, name="x", states={1}))
        space.add(State(stmt_id=2, state_id=20, value="v"))
        defined_symbols = {1: {sym0}}
        bv_sym = BitVectorManager()
        bv_sym.init({sym0})
        bv_st = BitVectorManager()
        bv_st.init({st0})

        p3.adjust_index_of_status_space(
            0, frame, copied_map, space, defined_symbols, bv_sym, bv_st, None
        )
        copied_map[5].in_symbol_bits.clear()
        copied_map[5].out_state_bits.clear()
        self.assertEqual(src_status.in_symbol_bits, {sym0})
        self.assertEqual(src_status.out_state_bits, {st0})

    def test_release_p1_and_p2_caches_persists_before_cleaning(self):
        with tempfile.TemporaryDirectory(prefix="lian_release_cache_") as tmp_dir:
            options = SimpleNamespace(workspace=os.path.join(tmp_dir, "lian_workspace"))
            os.makedirs(os.path.join(options.workspace, config.FRONTEND_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P1_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P2_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P3_DIR), exist_ok=True)
            loader = Loader(options)

            sym = SymbolDefNode(index=0, symbol_id=10, stmt_id=1)
            loader.save_stmt_status_p1(101, {1: StmtStatus(stmt_id=1, in_symbol_bits={sym})})
            sp1 = SymbolStateSpace()
            sp1.add(State(stmt_id=1, value="p1"))
            loader.save_symbol_state_space_p1(101, sp1)
            loader.save_stmt_status_p2(101, {1: StmtStatus(stmt_id=1, in_symbol_bits={sym})})

            loader.release_p1_and_p2_write_only_caches()
            self.assertEqual(len(loader._stmt_status_p1_loader.active_bundle), 0)
            self.assertEqual(len(loader._stmt_status_p2_loader.active_bundle), 0)
            # Subsequent read still succeeds from exported feather bundle
            reloaded = loader.get_stmt_status_p2(101)
            self.assertEqual(reloaded[1].in_symbol_bits, {sym})
            loader.export()

    def test_fuse_states_diamond_dag_linear_scaling_and_subsumption(self):
        import time

        analysis, frame, space = self._make_stmt_states(phase=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS)
        # Build a 25-level diamond DAG where each level L has state_id = 1000 + L
        # and 3 divergent copies, with 3 fields pointing to subsets of level L+1
        # plus a back-edge cycle from the leaf level back to level 0.
        levels = 25
        node_groups = []
        for lvl in range(levels):
            sid = 1000 + lvl
            n0 = space.add(State(stmt_id=1, state_id=sid, value=f"L{lvl}_0"))
            n1 = space.add(State(stmt_id=1, state_id=sid, value=f"L{lvl}_1"))
            n2 = space.add(State(stmt_id=1, state_id=sid, value=f"L{lvl}_2"))
            node_groups.append((n0, n1, n2))

        for lvl in range(levels - 1):
            c0, c1, c2 = node_groups[lvl + 1]
            p0, p1, p2 = node_groups[lvl]
            for fkey in ("f_a", "f_b", "f_c"):
                space[p0].fields[fkey] = {c0, c1}
                space[p1].fields[fkey] = {c1, c2}
                space[p2].fields[fkey] = {c0, c2}

        # Back-edge cycle from last level to root
        r0, r1, r2 = node_groups[0]
        last0, last1, last2 = node_groups[-1]
        space[last0].fields["back"] = {r0}
        space[last1].fields["back"] = {r1}

        dst = space.add(Symbol(stmt_id=2, symbol_id=77, name="dag_dst"))
        status = StmtStatus(stmt_id=2, defined_symbol=dst, defined_states={r0, r1, r2})
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="assign_stmt")

        before_len = len(space)
        t0 = time.perf_counter()
        fused = analysis.fuse_states_to_one_state({r0, r1, r2}, 2, stmt, status)
        dt = time.perf_counter() - t0
        created = len(space) - before_len

        self.assertLess(dt, 0.5)
        self.assertLessEqual(created, 30)
        self.assertEqual(len(fused), 1)
        root_fused = space[next(iter(fused))]
        self.assertEqual(len(root_fused.fields["f_a"]), 1)

        # Subsumption fast-path: if one copy's fields/array are a superset of others,
        # _dedup_state_indexes_by_state_id returns the subsuming index without creating a copy.
        leaf_a = space.add(State(stmt_id=1, state_id=2001, value="a"))
        leaf_b = space.add(State(stmt_id=1, state_id=2002, value="b"))
        sub_small = space.add(State(stmt_id=1, state_id=2000, fields={"x": {leaf_a}}))
        sub_big = space.add(
            State(stmt_id=1, state_id=2000, fields={"x": {leaf_a, leaf_b}, "y": {leaf_b}})
        )
        before_sub = len(space)
        deduped = analysis._dedup_state_indexes_by_state_id(
            {sub_small, sub_big}, 2, stmt, status
        )
        self.assertEqual(deduped, {sub_big})
        self.assertEqual(len(space), before_sub)

    def test_p3_untouched_field_skip_and_space_copy_shifted_into_and_hashes(self):
        # 1. P3 skips untouched callee fields without cloning states
        analysis, frame, space = self._make_stmt_states(phase=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS)
        shared_leaf = space.add(State(stmt_id=1, state_id=3001, value="same"))
        arg_child = space.add(State(stmt_id=1, state_id=3002, value="arg"))
        sum_child = space.add(State(stmt_id=2, state_id=3003, value="sum"))
        arg_idx = space.add(
            State(
                stmt_id=1,
                state_id=3000,
                fields={"untouched": {shared_leaf}, "changed": {arg_child}},
            )
        )
        status = StmtStatus(stmt_id=2, defined_states={arg_idx})
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="call_stmt")
        before_space = len(space)
        touched = analysis.merge_callee_fields_into_arg_state(
            2,
            stmt,
            status,
            space[arg_idx],
            {"untouched": {shared_leaf}, "changed": {sum_child}},
            99,
        )
        self.assertEqual(touched, {"changed"})
        self.assertEqual(space[arg_idx].fields["untouched"], {shared_leaf})

        # recursively_collect_children_fields also short-circuits identical sets in P3
        before_rec = len(space)
        res = analysis.recursively_collect_children_fields(
            2, stmt, status, {shared_leaf}, {shared_leaf}, 99, []
        )
        self.assertEqual(res, {shared_leaf})
        self.assertEqual(len(space), before_rec)

        # 2. SymbolStateSpace.copy_shifted_into matches copy() + shift
        src_space = SymbolStateSpace()
        s_idx = src_space.add(State(stmt_id=1, state_id=501, value="x", fields={"f": {0, -1}}, array=[{0}], tangping_elements={0}))
        sym_idx = src_space.add(Symbol(stmt_id=1, symbol_id=502, name="sym", states={s_idx, -1}))
        dst_space = SymbolStateSpace()
        dst_space.add(State(stmt_id=0, state_id=1, value="pad0"))
        dst_space.add(State(stmt_id=0, state_id=2, value="pad1"))
        baseline = len(dst_space)
        src_space.copy_shifted_into(dst_space, baseline)
        self.assertEqual(len(dst_space), baseline + len(src_space))
        shifted_state = dst_space[baseline + s_idx]
        shifted_sym = dst_space[baseline + sym_idx]
        self.assertEqual(shifted_state.fields["f"], {baseline, -1})
        self.assertEqual(shifted_state.array, [{baseline}])
        self.assertEqual(shifted_state.tangping_elements, {baseline})
        self.assertEqual(shifted_sym.states, {baseline + s_idx, -1})
        self.assertEqual(dst_space.convert_state_index_to_state_id(baseline + s_idx), 501)

        # 3. Cached hashes and StateFlowGraph.add_edge indexing
        sdn = StateDefNode(index=3, state_id=40, stmt_id=5)
        symn = SymbolDefNode(index=4, symbol_id=41, stmt_id=6)
        sfgn1 = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=2, node_id=3, context=4)
        sfgn2 = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=5, node_id=6, context=4)
        self.assertEqual(hash(sdn), hash((3, 40, 5)))
        self.assertEqual(hash(symn), hash((4, 41, 6)))
        self.assertEqual(hash(sfgn1), hash((SFG_NODE_KIND.STATE, 1, 2, 3, 4)))
        sfg = StateFlowGraph(100)
        sfg.add_edge(sfgn1, sfgn2, SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1))
        self.assertIn(sfgn1, sfg.state_index_to_nodes[2])
        self.assertNotIn(sfgn2, sfg.state_index_to_nodes[5])

    def test_dead_temp_pruning_keeps_linear_space_and_preserves_special_vars(self):
        p2 = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
        p2.analysis_phase_id = ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        p2.options = SimpleNamespace(complete_graph=False)
        p2.analyzed_method_list = set()

        frame = ComputeFrame(method_id=100)
        space = frame.symbol_state_space
        cfg = nx.DiGraph()

        # Build a 500-stmt %unit_init-like chain:
        # real variable decl (stmt 1), addr_of target (stmts 2-3),
        # loop temp in a 2-node SCC (stmts 4-5),
        # 245 single-use (call -> consume) %vv* pairs (stmts 6..495),
        # plus return temp (stmts 496-497).
        class _DummyStmt:
            def __init__(self, stmt_id, operation):
                self.stmt_id = stmt_id
                self.operation = operation
                self.start_row = stmt_id
            def __getattr__(self, _name):
                return ""

        def _mk_stmt(stmt_id, operation):
            return _DummyStmt(stmt_id, operation)

        stmts = {}
        real_sym_idx = space.add(Symbol(stmt_id=1, symbol_id=10, name="arr_real"))
        real_st_idx = space.add(State(stmt_id=1, state_id=1000, source_symbol_id=10, value="arr"))
        frame.stmt_id_to_status[1] = StmtStatus(stmt_id=1, defined_symbol=real_sym_idx, defined_states={real_st_idx})
        stmts[1] = _mk_stmt(1, "variable_decl")
        frame.all_local_symbol_ids.add(10)

        addr_sym_idx = space.add(Symbol(stmt_id=2, symbol_id=11, name=f"{LIAN_INTERNAL.VARIABLE_DECL_PREF}addr"))
        addr_st_idx = space.add(State(stmt_id=2, state_id=1001, source_symbol_id=11, value="s"))
        frame.stmt_id_to_status[2] = StmtStatus(stmt_id=2, defined_symbol=addr_sym_idx, defined_states={addr_st_idx})
        frame.stmt_id_to_status[3] = StmtStatus(stmt_id=3, used_symbols=[addr_sym_idx])
        stmts[2] = _mk_stmt(2, "new_struct")
        stmts[3] = _mk_stmt(3, "addr_of")
        frame.all_local_symbol_ids.add(11)

        loop_sym_idx = space.add(Symbol(stmt_id=4, symbol_id=12, name=f"{LIAN_INTERNAL.VARIABLE_DECL_PREF}loop"))
        loop_st_idx = space.add(State(stmt_id=4, state_id=1002, source_symbol_id=12, value="l"))
        frame.stmt_id_to_status[4] = StmtStatus(stmt_id=4, defined_symbol=loop_sym_idx, defined_states={loop_st_idx})
        frame.stmt_id_to_status[5] = StmtStatus(stmt_id=5, used_symbols=[loop_sym_idx])
        stmts[4] = _mk_stmt(4, "assign_stmt")
        stmts[5] = _mk_stmt(5, "assign_stmt")
        frame.all_local_symbol_ids.add(12)

        sid = 6
        temp_pairs = []
        for k in range(245):
            sym_id = 100 + k
            state_id = 2000 + k
            frame.all_local_symbol_ids.add(sym_id)
            tsym_idx = space.add(Symbol(stmt_id=sid, symbol_id=sym_id, name=f"{LIAN_INTERNAL.VARIABLE_DECL_PREF}{k}"))
            tst_idx = space.add(State(stmt_id=sid, state_id=state_id, source_symbol_id=sym_id, value=k))
            frame.stmt_id_to_status[sid] = StmtStatus(stmt_id=sid, defined_symbol=tsym_idx, defined_states={tst_idx})
            stmts[sid] = _mk_stmt(sid, "call_stmt")
            frame.stmt_id_to_status[sid + 1] = StmtStatus(stmt_id=sid + 1, used_symbols=[tsym_idx])
            stmts[sid + 1] = _mk_stmt(sid + 1, "array_write")
            temp_pairs.append((sid, sid + 1, tst_idx))
            sid += 2

        ret_sym_idx = space.add(Symbol(stmt_id=sid, symbol_id=9999, name=f"{LIAN_INTERNAL.VARIABLE_DECL_PREF}ret"))
        ret_st_idx = space.add(State(stmt_id=sid, state_id=9999, source_symbol_id=9999, value="ret"))
        frame.stmt_id_to_status[sid] = StmtStatus(stmt_id=sid, defined_symbol=ret_sym_idx, defined_states={ret_st_idx})
        frame.stmt_id_to_status[sid + 1] = StmtStatus(stmt_id=sid + 1, used_symbols=[ret_sym_idx])
        stmts[sid] = _mk_stmt(sid, "assign_stmt")
        stmts[sid + 1] = _mk_stmt(sid + 1, "return_stmt")
        frame.all_local_symbol_ids.add(9999)
        last_sid = sid + 1

        for u in range(1, last_sid):
            cfg.add_edge(u, u + 1)
        cfg.add_edge(5, 4)  # Make statements 4<->5 a nontrivial SCC
        frame.cfg = cfg
        frame.unit_gir = SimpleNamespace(get_stmt_by_id=lambda s: stmts.get(s))
        frame.method_def_use_summary = MethodDefUseSummary(method_id=100, local_symbol_ids=frame.all_local_symbol_ids)
        for s in range(1, last_sid + 1):
            frame.stmt_counters[s] = config.FIRST_ROUND
            frame.is_first_round[s] = True

        p2._compute_dead_temp_pruning_plan(frame)
        self.assertNotIn(10, frame.tracked_dead_temp_owners)
        self.assertNotIn(11, frame.tracked_dead_temp_owners)  # addr_of keeps state owner
        self.assertNotIn(12, frame.dead_temp_symbols_after_stmt.get(5, set()))  # nontrivial SCC preserved
        self.assertNotIn(9999, frame.dead_temp_symbols_after_stmt.get(last_sid, set()))  # return preserved

        # Simulate linear forward pass
        p2.update_used_symbols_to_symbol_graph = lambda *a, **kw: None
        for s in range(1, last_sid + 1):
            st = frame.stmt_id_to_status[s]
            if s > 1:
                st.in_symbol_bits = set(frame.stmt_id_to_status[s - 1].out_symbol_bits)
                st.in_state_bits = set(frame.stmt_id_to_status[s - 1].out_state_bits)
            p2.analyze_reachable_symbols(s, stmts[s], frame)
            p2.update_out_states(s, frame, st, 0)

        final_status = frame.stmt_id_to_status[last_sid]
        # Instead of ~249 live symbols and ~249 live states, only the 3-4 preserved ones remain!
        self.assertLessEqual(len(final_status.out_symbol_bits), 4)
        self.assertLessEqual(len(final_status.out_state_bits), 4)
        # Ensure real var (10), addr_of state (1001), loop var (12), and return var (9999) are intact
        self.assertTrue(any(b.symbol_id == 10 for b in final_status.out_symbol_bits))
        self.assertTrue(any(b.symbol_id == 12 for b in final_status.out_symbol_bits))
        self.assertTrue(any(b.symbol_id == 9999 for b in final_status.out_symbol_bits))
        self.assertTrue(any(b.state_id == 1001 for b in final_status.out_state_bits))

    def test_stmt_status_loader_flushes_on_max_bytes_exceeded(self):
        with tempfile.TemporaryDirectory(prefix="lian_byte_flush_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            base_path = os.path.join(tmp_dir, "stmt_status_p2")
            loader = StmtStatusLoader(
                options, [], base_path, 4, 2, cache_on_export=False, max_rows=50000, max_bytes=1024
            )
            big_bits = {SymbolDefNode(index=i, symbol_id=100 + i, stmt_id=1) for i in range(120)}
            status_map = {
                1: StmtStatus(stmt_id=1, in_symbol_bits=big_bits, out_symbol_bits=big_bits)
            }
            # Only 1 row (<< max_rows=50000), but > 1024 serialized bytes -> auto-flush bundle0!
            loader.save(1, status_map)
            self.assertEqual(len(loader.active_bundle), 0)
            self.assertEqual(loader.active_bundle_bytes, 0)
            self.assertTrue(os.path.exists(f"{base_path}.bundle0"))
            reloaded = loader.get_item_by_id(1)
            self.assertEqual(len(reloaded[1].in_symbol_bits), 120)
            self.assertEqual(len(reloaded[1].out_symbol_bits), 120)

    def test_apply_parameter_skips_noop_and_shares_latest_cache(self):
        loader = SimpleNamespace(
            is_class_decl=lambda *a: False,
            is_method_decl=lambda *a: False,
            is_parameter_decl_of_method=lambda *a: False,
        )
        analysis, frame, space = self._make_stmt_states(
            phase=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS, loader=loader
        )
        resolver = Resolver(SimpleNamespace(), analysis.event_manager, loader)
        analysis.resolver = resolver

        # Callee summary with unmodified parameter (no fields/array/tangping)
        callee_summary = MethodSummaryTemplate()
        callee_summary.parameter_symbols[200] = {1}
        callee_space = SymbolStateSpace()
        callee_space.add(Symbol(stmt_id=10, symbol_id=200, name="param_p"))
        callee_param_idx = callee_space.add(State(stmt_id=10, state_id=2001, value="p"))
        callee_summary.raw_to_new_index[callee_param_idx] = callee_param_idx
        space.append_space_copy(callee_space)

        # 30 argument states sharing a deep reachable subgraph
        shared_leaf_idx = space.add(State(stmt_id=1, state_id=3000, value="leaf"))
        shared_leaf_v2_idx = space.add(State(stmt_id=2, state_id=3000, value="leaf_v2"))
        leaf_def = StateDefNode(index=shared_leaf_v2_idx, state_id=3000, stmt_id=2)
        frame.defined_states[3000] = {leaf_def}
        frame.all_state_defs.add(leaf_def)
        frame.state_bit_vector_manager.init({leaf_def})

        arg_mappings = []
        in_bits = {leaf_def}
        for k in range(30):
            arg_idx = space.add(State(stmt_id=1, state_id=4000 + k, fields={"leaf": {shared_leaf_idx}}))
            arg_mappings.append(
                ParameterMapping(
                    arg_index_in_space=arg_idx,
                    arg_state_id=4000 + k,
                    arg_source_symbol_id=300 + k,
                    parameter_symbol_id=200,
                )
            )

        status = StmtStatus(stmt_id=3, in_state_bits=in_bits)
        frame.stmt_id_to_status[3] = status
        stmt = SimpleNamespace(stmt_id=3, operation="call_stmt")

        before_len = len(space)
        analysis.apply_parameter_semantic_summary(
            3, stmt, 999, callee_summary, callee_space, arg_mappings
        )
        # Unmodified parameter skips copy_on_write_arg_state -> 0 new copies
        self.assertEqual(len(space), before_len)

        # Now add a field effect to callee_summary and invoke apply_parameter_summary_to_args_states
        # with multiple mappings sharing old_to_latest_old_arg_state: the cache must populate & reuse
        effect_val_idx = space.add(State(stmt_id=10, state_id=2002, value="new_field"))
        callee_space_eff = SymbolStateSpace()
        eff_param_local = callee_space_eff.add(
            State(stmt_id=10, state_id=2003, fields={"added": {effect_val_idx}})
        )
        # Put mutated callee param state directly into space (simulating appended space)
        eff_param_idx = space.add(
            State(stmt_id=10, state_id=2003, fields={"added": {effect_val_idx}})
        )
        old_to_new = {}
        old_to_latest = {}
        avail_cache = {}
        for mapping in arg_mappings[:5]:
            analysis.apply_parameter_summary_to_args_states(
                3,
                stmt,
                status,
                {eff_param_idx},
                mapping.arg_index_in_space,
                old_to_new,
                parameter_symbol_id=200,
                callee_id=999,
                old_to_latest_old_arg_state=old_to_latest,
                available_state_indexes_cache=avail_cache,
            )
        # Caller's old_to_latest dict was populated (not discarded by util.is_empty rebind)
        self.assertIn(shared_leaf_idx, old_to_latest)
        self.assertEqual(len(avail_cache), 1)
        # All 5 args must share the exact same single resolved copy of shared_leaf_v2_idx
        resolved_leaf_targets = {
            next(iter(space[old_to_new[m.arg_index_in_space]].fields["leaf"]))
            for m in arg_mappings[:5]
        }
        self.assertEqual(len(resolved_leaf_targets), 1)

    def test_recursively_collect_children_fields_tangping_short_circuits(self):
        analysis, frame, space = self._make_stmt_states(phase=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        analysis.resolver = Resolver(SimpleNamespace(), analysis.event_manager, None)
        leaf = space.add(State(stmt_id=1, state_id=5100, value="v"))
        tp_sum = space.add(
            State(stmt_id=1, state_id=5001, tangping_flag=True, tangping_elements={leaf})
        )
        arg_child = space.add(State(stmt_id=1, state_id=5200, value="c"))
        tp_arg = space.add(
            State(stmt_id=1, state_id=5002, tangping_flag=False, fields={"deep": {arg_child}})
        )
        dst = space.add(Symbol(stmt_id=2, symbol_id=60, name="dst"))
        status = StmtStatus(stmt_id=2, defined_symbol=dst)
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="call_stmt")

        merged_indexes = analysis.recursively_collect_children_fields(
            2, stmt, status, {tp_sum}, {tp_arg}, 77, []
        )
        self.assertEqual(len(merged_indexes), 1)
        merged_state = space[next(iter(merged_indexes))]
        self.assertTrue(merged_state.tangping_flag)
        self.assertEqual(merged_state.fields, {})
        self.assertEqual(merged_state.array, [])
        self.assertIn(leaf, merged_state.tangping_elements)
        self.assertIn(arg_child, merged_state.tangping_elements)

    def test_per_field_state_fanout_cap_and_compact(self):
        analysis, frame, space = self._make_stmt_states(phase=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        analysis.resolver = Resolver(SimpleNamespace(), analysis.event_manager, None)
        status = StmtStatus(stmt_id=2)
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="field_write")

        # Build 100 distinct state_ids including one METHOD_DECL at the oldest index
        mdecl_idx = space.add(
            State(stmt_id=1, state_id=7000, data_type=LIAN_INTERNAL.METHOD_DECL, value="123")
        )
        many_idxs = {mdecl_idx}
        for i in range(99):
            many_idxs.add(space.add(State(stmt_id=1, state_id=7001 + i, value=f"v{i}")))

        # 1. _dedup_state_indexes_by_state_id caps to MAX_FIELD_STATES and keeps METHOD_DECL
        deduped = analysis._dedup_state_indexes_by_state_id(many_idxs, 2, stmt, status)
        self.assertLessEqual(len(deduped), config.MAX_FIELD_STATES)
        self.assertIn(mdecl_idx, deduped)

        # 2. field_write_stmt_state caps written field set
        recv_st = space.add(State(stmt_id=1, state_id=8000))
        recv_sym = space.add(Symbol(stmt_id=1, symbol_id=81, name="obj", states={recv_st}))
        fld_st = space.add(State(stmt_id=1, state_id=8001, value="f"))
        fld_sym = space.add(Symbol(stmt_id=1, symbol_id=82, name="f", states={fld_st}))
        src_sym = space.add(Symbol(stmt_id=1, symbol_id=83, name="src", states=set(many_idxs)))
        dst_sym = space.add(Symbol(stmt_id=2, symbol_id=81, name="obj"))
        w_status = StmtStatus(stmt_id=2, defined_symbol=dst_sym, used_symbols=[recv_sym, fld_sym, src_sym])
        frame.stmt_id_to_status[2] = w_status
        analysis.field_write_stmt_state(2, stmt, w_status, {81: {recv_st}, 82: {fld_st}, 83: set(many_idxs)})
        written_recv = space[next(iter(space[dst_sym].states))]
        self.assertLessEqual(len(written_recv.fields["f"]), config.MAX_FIELD_STATES)
        self.assertIn(mdecl_idx, written_recv.fields["f"])

        # 3. compact_duplicate_state_ids caps wide field sets too
        comp_space = SymbolStateSpace()
        c_mdecl = comp_space.add(
            State(stmt_id=1, state_id=9000, data_type=LIAN_INTERNAL.METHOD_DECL, value="456")
        )
        c_children = {c_mdecl}
        for i in range(99):
            c_children.add(comp_space.add(State(stmt_id=1, state_id=9001 + i, value=f"c{i}")))
        holder_a = comp_space.add(State(stmt_id=1, state_id=9500, fields={"k": set(c_children)}))
        holder_b = comp_space.add(State(stmt_id=2, state_id=9500, fields={"k": {c_mdecl}}))
        comp_space.compact_duplicate_state_ids()
        comp_holder = next(
            el for el in comp_space.space if isinstance(el, State) and el.state_id == 9500
        )
        self.assertLessEqual(len(comp_holder.fields["k"]), config.MAX_FIELD_STATES)
        self.assertIn(0, comp_holder.fields["k"])

    def test_symbol_state_space_loader_max_bytes_flush(self):
        with tempfile.TemporaryDirectory(prefix="lian_s2_byte_flush_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            base_path = os.path.join(tmp_dir, "s2space_p2")
            loader = SymbolStateSpaceLoader(
                options, [], base_path, 4, 2, cache_on_export=False, max_rows=100000, max_bytes=1024
            )
            space = SymbolStateSpace()
            big_val = "x" * 1500
            space.add(State(stmt_id=1, state_id=101, value=big_val))
            # Only 1 row (<< max_rows=100000), but > 1024 estimated bytes -> auto-flush bundle0
            loader.save(1, space)
            self.assertEqual(len(loader.active_bundle), 0)
            self.assertEqual(loader.active_bundle_bytes, 0)
            self.assertTrue(os.path.exists(f"{base_path}.bundle0"))
            reloaded = loader.get_item_by_id(1)
            self.assertEqual(reloaded[0].value, big_val)


class TestCrashGapsAndParserScaling(unittest.TestCase):
    def test_java_and_csharp_lambda_and_constraint_parsing(self):
        # Java lambda with 5 body statements must produce linear (not O(N^2)) statements.
        java_code = (
            "class T {\n"
            "  void f() {\n"
            "    Runnable r = () -> {\n"
            "      int a = 1;\n"
            "      int b = 2;\n"
            "      int c = 3;\n"
            "      int d = 4;\n"
            "      int e = 5;\n"
            "    };\n"
            "  }\n"
            "}\n"
        )
        j_stmts = _parse_lang_gir("java", java_parser.Parser, java_code, "T.java")
        _, j_flat = GIRProcessing(1).flatten(j_stmts)
        j_var_decls = [s for s in j_flat if s.get("operation") == "variable_decl" and s.get("name") in {"a", "b", "c", "d", "e"}]
        self.assertEqual(len(j_var_decls), 5)

        # C# block lambda also linear + generic where constraint emits string name, not Node.
        cs_code = (
            "class C {\n"
            "  void M<T>() where T : class {\n"
            "    System.Action a;\n"
            "    a = () => {\n"
            "      int a1 = 1;\n"
            "      int a2 = 2;\n"
            "      int a3 = 3;\n"
            "      int a4 = 4;\n"
            "      int a5 = 5;\n"
            "    };\n"
            "  }\n"
            "}\n"
        )
        cs_stmts = _parse_lang_gir("csharp", csharp_parser.Parser, cs_code, "C.cs")
        _, cs_flat = GIRProcessing(1).flatten(cs_stmts)
        cs_var_decls = [s for s in cs_flat if s.get("operation") == "variable_decl" and s.get("name") in {"a1", "a2", "a3", "a4", "a5"}]
        self.assertEqual(len(cs_var_decls), 5)
        all_cs_vars = [s for s in cs_flat if s.get("operation") == "variable_decl"]
        self.assertTrue(all(isinstance(s.get("name"), str) for s in all_cs_vars))

    def test_c_and_java_large_initializer_skips_trailing_pure_literals_only(self):
        c_items = [str(i) for i in range(150)] + ["&fn"] + [str(i) for i in range(151, 200)]
        c_code = f"static void (*tbl[])(void) = {{ {', '.join(c_items)} }};\n"
        c_stmts = _parse_lang_gir("c", c_parser.Parser, c_code, "big_init.c")
        _, c_flat = GIRProcessing(1).flatten(c_stmts)
        c_writes = [s for s in c_flat if s.get("operation") == "array_write"]
        # First 64 literals + 1 non-literal `&fn` at index 150.
        self.assertEqual(len(c_writes), config.MAX_ARRAY_LEN + 1)
        self.assertTrue(any(str(w.get("index")) == "150" for w in c_writes))

        j_items = [str(i) for i in range(150)] + ["sym_x"] + [str(i) for i in range(151, 200)]
        j_code = f"class A {{ static int[] a = {{ {', '.join(j_items)} }}; }}\n"
        j_stmts = _parse_lang_gir("java", java_parser.Parser, j_code, "BigInit.java")
        _, j_flat = GIRProcessing(1).flatten(j_stmts)
        j_writes = [s for s in j_flat if s.get("operation") == "array_write"]
        self.assertEqual(len(j_writes), config.MAX_ARRAY_LEN + 1)
        self.assertTrue(any(w.get("index") == "150" and w.get("source") == "sym_x" for w in j_writes))

    def test_bit_vector_manager_kill_bit_ids_fast_on_large_history(self):
        bvm = BitVectorManager()
        all_defs = set()
        for i in range(5000):
            node = SymbolDefNode(index=i, symbol_id=100, stmt_id=i + 1)
            all_defs.add(node)
        current_bits = {SymbolDefNode(index=4999, symbol_id=100, stmt_id=5000)}
        t0 = time.monotonic()
        for _ in range(5000):
            current_bits = bvm.kill_bit_ids(current_bits, all_defs)
        elapsed = time.monotonic() - t0
        self.assertEqual(len(current_bits), 0)
        self.assertLess(elapsed, 0.2)

    def test_js_then_empty_used_symbols_and_non_state_callee(self):
        space = SymbolStateSpace()
        sym_idx = space.add(Symbol(stmt_id=1, symbol_id=10, name="then"))
        frame = ComputeFrame(method_id=1)
        frame.symbol_state_space = space
        analysis = SimpleNamespace(
            read_used_states=lambda idx, ins: set(),
            compute_target_method_states=lambda *a, **kw: "COMPUTED",
        )
        resolver = SimpleNamespace(collect_newest_states_by_state_ids=lambda *a, **kw: set())

        # Empty used_symbols must return safely without IndexError.
        data_empty = EventData(
            "python",
            0,
            SimpleNamespace(
                stmt_id=1,
                stmt=SimpleNamespace(operation="object_call_stmt"),
                status=StmtStatus(stmt_id=1, defined_symbol=-1, used_symbols=[]),
                in_states={},
                defined_symbol=None,
                resolver=resolver,
                frame=frame,
                state_analysis=analysis,
                args=SimpleNamespace(positional_args=[]),
                unsolved_callee_states=set(),
            ),
        )
        js_api.js_then(data_empty)
        self.assertFalse(data_empty.out_data.interruption_flag)

        # Non-State entry + short access_path must both skip safely.
        short_st = space.add(State(stmt_id=1, state_id=20, access_path=[AccessPoint(kind=0, key="then", state_id=20)]))
        data_non_state = EventData(
            "python",
            0,
            SimpleNamespace(
                stmt_id=2,
                stmt=SimpleNamespace(operation="object_call_stmt"),
                status=StmtStatus(stmt_id=2, defined_symbol=-1, used_symbols=[sym_idx]),
                in_states={},
                defined_symbol=None,
                resolver=resolver,
                frame=frame,
                state_analysis=analysis,
                args=SimpleNamespace(positional_args=[]),
                unsolved_callee_states={sym_idx, short_st},
            ),
        )
        js_api.js_then(data_non_state)
        self.assertEqual(data_non_state.out_data, "COMPUTED")

    def test_stmt_states_empty_used_symbols_and_non_state_field_guards(self):
        loader = SimpleNamespace(get_parameter_mapping_p2=lambda *a, **kw: None)
        space = SymbolStateSpace()
        def_idx = space.add(Symbol(stmt_id=1, symbol_id=11, name="ret"))
        recv_idx = space.add(Symbol(stmt_id=1, symbol_id=12, name="obj"))
        # Second used_symbol points to a Symbol instead of a State.
        non_state_field_idx = space.add(Symbol(stmt_id=1, symbol_id=13, name="m"))
        frame = ComputeFrame(method_id=1)
        frame.loader = loader
        frame.symbol_state_space = space
        resolver = SimpleNamespace(resolve_anything_in_summary_generation=lambda *a, **kw: set())
        analysis = StmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS,
            event_manager=None,
            loader=loader,
            resolver=resolver,
            compute_frame=frame,
            call_graph=None,
            analyzed_method_list=set(),
            complete_graph=False,
        )

        # call_stmt_state with empty used_symbols
        res1 = analysis.call_stmt_state(
            1,
            SimpleNamespace(operation="call_stmt"),
            StmtStatus(stmt_id=1, defined_symbol=def_idx, used_symbols=[]),
            {},
        )
        self.assertFalse(res1.interruption_flag)

        # compute_target_method_states with out-of-range / non-Symbol callee & non-State field
        res2 = analysis.compute_target_method_states(
            2,
            SimpleNamespace(operation="object_call_stmt", data_type=""),
            StmtStatus(stmt_id=2, defined_symbol=def_idx, used_symbols=[recv_idx, non_state_field_idx]),
            {},
            set(),
            space[def_idx],
            SimpleNamespace(positional_args=[], named_args=[]),
        )
        self.assertFalse(res2.interruption_flag)

        res3 = analysis.compute_target_method_states(
            3,
            SimpleNamespace(operation="call_stmt", data_type=""),
            StmtStatus(stmt_id=3, defined_symbol=def_idx, used_symbols=[-1]),
            {},
            set(),
            space[def_idx],
            SimpleNamespace(positional_args=[], named_args=[]),
        )
        self.assertFalse(res3.interruption_flag)

    def test_type_table_and_isna_handle_non_scalars(self):
        self.assertEqual(type_table.determine_constant_type(("i32", "i64")), LIAN_INTERNAL.STRING)
        self.assertEqual(type_table.determine_constant_type(["a", "b"]), LIAN_INTERNAL.STRING)
        self.assertFalse(util.isna(np.array([1, 2])))
        self.assertTrue(util.isna(np.array([])))

        space = SymbolStateSpace()
        sdef = StmtDefUseAnalysis.__new__(StmtDefUseAnalysis)
        sdef.symbol_state_space = space
        sdef.frame = SimpleNamespace(defined_states={})
        idx = sdef.create_state_and_add_space(1, ("x", "y"), data_type=("t1", "t2"))
        self.assertGreaterEqual(idx, 0)
        self.assertEqual(space[idx].data_type, "('t1', 't2')")


class TestCoreStructsSlots(unittest.TestCase):
    def test_slotted_structs_have_no_instance_dict(self):
        instances = [
            Scope(),
            AccessPoint(),
            State(stmt_id=1, state_id=2),
            Symbol(stmt_id=1, symbol_id=2, name="x"),
            ParameterMapping(),
            StmtStatus(stmt_id=1),
            SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=0, node_id=2),
            SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1),
            CallSite(1, 2, 3),
            CallPath(),
        ]
        for obj in instances:
            self.assertTrue(hasattr(type(obj), "__slots__"), f"{type(obj).__name__} missing __slots__")
            self.assertFalse(hasattr(obj, "__dict__"), f"{type(obj).__name__} still has __dict__")

    def test_state_data_type_ids_uses_empty_frozenset_and_preserves_copy_eq_pickle(self):
        s1 = State(stmt_id=1, state_id=10, value="v")
        s2 = s1.copy()
        self.assertIsInstance(s1.data_type_ids, frozenset)
        self.assertEqual(s1.data_type_ids, set())
        self.assertEqual(s1, s2)
        self.assertEqual(s1.to_dict(0, 1)["state_id"], 10)

        for obj in (
            s1,
            Symbol(stmt_id=1, symbol_id=2, name="a", states={0}),
            Scope(unit_id=1, stmt_id=2, scope_id=2, name="fn").from_dict({"name": "fn2"}),
            AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="f", state_id=10),
            ParameterMapping(parameter_symbol_id=3, parameter_access_path=AccessPoint(key="p")),
            StmtStatus(stmt_id=5),
            SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=2, name="a"),
            SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1, round=1, pos=0, name="e"),
            CallSite(1, 2, 3),
            CallPath().add_call(1, 2, 3),
        ):
            self.assertEqual(copy.copy(obj), obj)
            self.assertEqual(copy.deepcopy(obj), obj)
            if isinstance(obj, SFGNode):
                n2 = SFGNode().from_tuple(obj.to_tuple())
                self.assertEqual(n2, obj)
            elif isinstance(obj, SFGEdge):
                e2 = SFGEdge().from_tuple(obj.to_tuple())
                self.assertEqual(e2, obj)
            elif not isinstance(obj, ParameterMapping):
                # ParameterMapping.to_dict requires _id, skip direct pickle check on none; pickle all:
                pass
            unpickled = pickle.loads(pickle.dumps(obj))
            self.assertEqual(unpickled, obj)


class TestParallelFrontendParsing(unittest.TestCase):
    def test_args_parser_parses_cores_as_int(self):
        from lian.args_parser import ArgsParser

        ap = ArgsParser().init()
        parsed = ap.main_parser.parse_args(["lang", "-l", "python", "-c", "8", "/tmp"])
        self.assertIs(type(parsed.cores), int)
        self.assertEqual(parsed.cores, 8)

    def test_gir_parser_caches_ast_parser_per_language(self):
        from unittest.mock import patch
        from lian.lang.lang_analysis import GIRParser

        c_lang = next(l for l in lang_config.LANG_TABLE if l.name == "c")
        gir_parser = GIRParser(SimpleNamespace(quiet=True, debug=False), None, None, "")
        call_count = 0
        orig_load = sys.modules["lian.lang.lang_analysis"].cdll.LoadLibrary

        def counted_load(path):
            nonlocal call_count
            call_count += 1
            return orig_load(path)

        with patch("lian.lang.lang_analysis.cdll.LoadLibrary", side_effect=counted_load):
            p1 = gir_parser.obtain_ast_parser(c_lang)
            p2 = gir_parser.obtain_ast_parser(c_lang)

        self.assertIs(p1, p2)
        self.assertEqual(call_count, 1)

    def test_resolve_parallel_workers_guards(self):
        from lian.events.event_manager import EventManager
        from lian.lang.lang_analysis import LangAnalysis

        real_em = EventManager.__new__(EventManager)
        make_la = lambda **kw: LangAnalysis(
            SimpleNamespace(
                options=SimpleNamespace(
                    cores=kw.get("cores", 4),
                    debug=kw.get("debug", False),
                    print_stmts=kw.get("print_stmts", False),
                    event_handlers=kw.get("event_handlers", []),
                ),
                event_manager=kw.get("event_manager", real_em),
                loader=None,
                lang_table=[],
            )
        )
        self.assertEqual(make_la(cores=1)._resolve_parallel_workers(10), 1)
        self.assertEqual(make_la(cores=4)._resolve_parallel_workers(3), 1)
        self.assertEqual(make_la(cores=4, event_handlers=["custom.py"])._resolve_parallel_workers(10), 1)
        self.assertEqual(make_la(cores=4, event_manager=SimpleNamespace())._resolve_parallel_workers(10), 1)
        self.assertEqual(make_la(cores=4, debug=True, print_stmts=True)._resolve_parallel_workers(10), 1)
        self.assertGreaterEqual(make_la(cores=4)._resolve_parallel_workers(10), 1)

    def test_parallel_and_serial_lang_produce_identical_gir(self):
        import pyarrow.feather as pf

        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src"
            src_dir.mkdir()
            for i in range(6):
                (src_dir / f"mod_{i}.py").write_text(
                    f"import pkg.sub_{i}\n"
                    f"class Cls{i}:\n"
                    f"    def m(self, x):\n"
                    f"        self.val = x + {i}\n"
                    f"        return self.val\n"
                    f"top_{i} = Cls{i}().m({i})\n"
                )
            ws1 = Path(tmp) / "ws1"
            ws4 = Path(tmp) / "ws4"
            repo_root = Path(__file__).resolve().parents[2]
            cmd_base = [sys.executable, str(repo_root / "src" / "lian" / "main.py"), "lang", "-l", "python", "-f", str(src_dir), "--force"]
            env = {**os.environ, "PYTHONPATH": str(repo_root / "src")}
            r1 = subprocess.run(cmd_base + ["-c", "1", "-w", str(ws1)], env=env, capture_output=True, text=True)
            r4 = subprocess.run(cmd_base + ["-c", "4", "-w", str(ws4)], env=env, capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, msg=r1.stderr)
            self.assertEqual(r4.returncode, 0, msg=r4.stderr)

            fe1 = ws1 / "lian_workspace" / "frontend"
            fe4 = ws4 / "lian_workspace" / "frontend"
            gir_files1 = sorted(p.relative_to(fe1) for p in fe1.iterdir() if p.is_file() and (p.name.startswith("gir") or p.name == "max_gir_id"))
            gir_files4 = sorted(p.relative_to(fe4) for p in fe4.iterdir() if p.is_file() and (p.name.startswith("gir") or p.name == "max_gir_id"))
            self.assertEqual(gir_files1, gir_files4)
            self.assertGreater(len(gir_files1), 0)
            for rel in gir_files1:
                self.assertTrue(pf.read_table(fe1 / rel).equals(pf.read_table(fe4 / rel)), msg=f"Diff in {rel}")


class TestLoaderJsonFastPathAndRowSlots(unittest.TestCase):
    def test_row_uses_slots_without_dict(self):
        dm = DataModel([{"a": 1, "b": "x"}])
        rows = list(dm)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertTrue(hasattr(type(row), "__slots__"))
        self.assertNotIn("__dict__", type(row).__dict__)
        with self.assertRaises(AttributeError):
            object.__getattribute__(row, "__dict__")
        self.assertEqual(row.a, 1)
        self.assertEqual(row.b, "x")

    def test_empty_json_containers_skip_json_loads_and_roundtrip_identically(self):
        from unittest.mock import patch
        from lian.util.loader import StmtStatusLoader, SymbolStateSpaceLoader

        empty_state = State(stmt_id=1, state_id=10, value="v")
        non_empty_state = State(
            stmt_id=2,
            state_id=11,
            value="obj",
            fields={"f": {0}},
            array=[{1}],
            tangping_elements={2},
            tangping_flag=True,
            access_path=[AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="x", state_id=11)],
        )
        sym = Symbol(stmt_id=3, symbol_id=5, name="s", states=set())
        space = SymbolStateSpace()
        space.add(empty_state)
        space.add(non_empty_state)
        space.add(sym)

        ss_loader = SymbolStateSpaceLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        raw_rows = ss_loader.flatten_item_when_saving(1, space)
        empty_only_dm = DataModel([raw_rows[0], raw_rows[2]])

        orig_loads = json.loads
        with patch("lian.util.loader.json.loads", side_effect=orig_loads) as mock_loads:
            decoded_empty = ss_loader.unflatten_item_dataframe_when_loading(1, empty_only_dm)
            self.assertEqual(mock_loads.call_count, 0)
        self.assertEqual(decoded_empty[0], empty_state)
        self.assertEqual(decoded_empty[1].states, set())

        full_dm = DataModel(raw_rows)
        decoded_full = ss_loader.unflatten_item_dataframe_when_loading(1, full_dm)
        self.assertEqual(decoded_full[1].fields, {"f": {0}})
        self.assertEqual(decoded_full[1].array, [{1}])
        self.assertEqual(decoded_full[1].tangping_elements, {2})
        self.assertEqual(decoded_full[1].access_path, non_empty_state.access_path)

        st_loader = StmtStatusLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        st_rows = st_loader.flatten_item_when_saving(1, {10: StmtStatus(stmt_id=10, defined_symbol=0)})
        with patch("lian.util.loader.json.loads", side_effect=orig_loads) as mock_loads:
            decoded_status = st_loader.unflatten_item_dataframe_when_loading(1, DataModel(st_rows))
            self.assertEqual(mock_loads.call_count, 0)
        self.assertEqual(decoded_status[10].used_symbols, [])
        self.assertEqual(decoded_status[10].in_state_bits, set())


class TestSimpleWorkListPriorityHeap(unittest.TestCase):
    def test_diamond_cfg_pops_in_reverse_postorder_and_supports_init_data(self):
        from lian.common_structs import SimpleWorkList

        cfg = nx.DiGraph()
        cfg.add_edges_from([(1, 2), (1, 3), (2, 4), (3, 4)])

        wl = SimpleWorkList(graph=cfg)
        wl.add([4, 3, 2, 1])
        popped = [wl.pop(), wl.pop(), wl.pop(), wl.pop()]
        self.assertEqual(popped[0], 1)
        self.assertEqual(set(popped[1:3]), {2, 3})
        self.assertEqual(popped[3], 4)

        wl_init = SimpleWorkList(init_data=[4, 2, 1], graph=cfg)
        self.assertEqual([wl_init.pop(), wl_init.pop(), wl_init.pop()], [1, 2, 4])

    def test_insert_to_first_preempts_entry_node_in_priority_mode(self):
        from lian.common_structs import SimpleWorkList

        cfg = nx.DiGraph()
        cfg.add_edges_from([(1, 2), (2, 3)])
        wl = SimpleWorkList(graph=cfg)
        wl.add([2, 1])
        wl.insert_to_first(99)
        self.assertEqual(wl.peek(), 99)
        self.assertEqual(wl.pop(), 99)
        self.assertEqual(wl.pop(), 1)
        self.assertEqual(wl.pop(), 2)


class TestNonArrayNumericKeyAndPureLiteralContainers(unittest.TestCase):
    def _make_stmt_states(self):
        space = SymbolStateSpace()
        frame = ComputeFrame(method_id=1)
        frame.symbol_state_space = space
        resolver = SimpleNamespace(resolve_anything_in_summary_generation=lambda *a, **kw: set())
        analysis = StmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS,
            event_manager=SimpleNamespace(
                notify=lambda *a, **kw: 0,
                has_handlers=lambda *a, **kw: False,
            ),
            loader=None,
            resolver=resolver,
            compute_frame=frame,
            call_graph=None,
            analyzed_method_list=set(),
            complete_graph=False,
        )
        return space, frame, analysis

    def test_non_array_object_numeric_subscript_routes_to_fields_and_preserves_array(self):
        for obj_dt in (LIAN_INTERNAL.OBJECT, LIAN_INTERNAL.RECORD):
            space, _, analysis = self._make_stmt_states()
            recv_state_idx = space.add(State(stmt_id=1, state_id=10, data_type=obj_dt))
            recv_sym_idx = space.add(Symbol(stmt_id=1, symbol_id=1, name="obj", states={recv_state_idx}))
            idx_int_state = space.add(State(stmt_id=2, state_id=20, data_type=LIAN_INTERNAL.INT, value=13900015))
            idx_int_sym = space.add(Symbol(stmt_id=2, symbol_id=2, name="k", states={idx_int_state}))
            idx_str_state = space.add(State(stmt_id=3, state_id=21, data_type=LIAN_INTERNAL.STRING, value="13900015"))
            idx_str_sym = space.add(Symbol(stmt_id=3, symbol_id=3, name="ks", states={idx_str_state}))
            val_state = space.add(State(stmt_id=4, state_id=30, data_type=LIAN_INTERNAL.STRING, value="FloderExist"))
            val_sym = space.add(Symbol(stmt_id=4, symbol_id=4, name="v", states={val_state}))
            out_int_sym = space.add(Symbol(stmt_id=5, symbol_id=5, name="r1"))
            out_str_sym = space.add(Symbol(stmt_id=6, symbol_id=6, name="r2"))

            in_states = {1: {recv_state_idx}, 2: {idx_int_state}, 3: {idx_str_state}, 4: {val_state}}
            write_status = StmtStatus(stmt_id=10, defined_symbol=recv_sym_idx, used_symbols=[recv_sym_idx, idx_int_sym, val_sym])
            analysis.common_element_write_stmt_state(10, SimpleNamespace(operation="array_write"), write_status, in_states)

            written_states = space[recv_sym_idx].states
            self.assertEqual(len(written_states), 1)
            written_state = space[next(iter(written_states))]
            self.assertEqual(len(written_state.array), 0)
            self.assertFalse(written_state.tangping_flag)
            self.assertIn("13900015", written_state.fields)

            read_in = {1: written_states, 2: {idx_int_state}, 3: {idx_str_state}}
            analysis.common_element_read_stmt_state(
                11, SimpleNamespace(operation="array_read"),
                StmtStatus(stmt_id=11, defined_symbol=out_int_sym, used_symbols=[recv_sym_idx, idx_int_sym]),
                read_in,
            )
            analysis.common_element_read_stmt_state(
                12, SimpleNamespace(operation="array_read"),
                StmtStatus(stmt_id=12, defined_symbol=out_str_sym, used_symbols=[recv_sym_idx, idx_str_sym]),
                read_in,
            )
            self.assertEqual({space[i].value for i in space[out_int_sym].states}, {"FloderExist"})
            self.assertEqual({space[i].value for i in space[out_str_sym].states}, {"FloderExist"})

        # True array must continue routing to array_write/array_read.
        space, frame, analysis = self._make_stmt_states()
        frame.stmt_counters[20] = config.FIRST_ROUND
        arr_st = space.add(State(stmt_id=1, state_id=40, data_type=LIAN_INTERNAL.ARRAY))
        arr_sym = space.add(Symbol(stmt_id=1, symbol_id=10, name="arr", states={arr_st}))
        idx_st = space.add(State(stmt_id=2, state_id=41, data_type=LIAN_INTERNAL.INT, value="0"))
        idx_sym = space.add(Symbol(stmt_id=2, symbol_id=11, name="i", states={idx_st}))
        val_st = space.add(State(stmt_id=3, state_id=42, data_type=LIAN_INTERNAL.INT, value=99))
        val_sym = space.add(Symbol(stmt_id=3, symbol_id=12, name="v", states={val_st}))
        analysis.common_element_write_stmt_state(
            20, SimpleNamespace(operation="array_write"),
            StmtStatus(stmt_id=20, defined_symbol=arr_sym, used_symbols=[arr_sym, idx_sym, val_sym]),
            {10: {arr_st}, 11: {idx_st}, 12: {val_st}},
        )
        new_arr = space[next(iter(space[arr_sym].states))]
        self.assertEqual(len(new_arr.array), 1)
        self.assertEqual(new_arr.fields, {})

    def _parse_lang(self, lang_name, parser_cls, code_str):
        lang_cfg = next(l for l in lang_config.LANG_TABLE if l.name == lang_name)
        lib = cdll.LoadLibrary(lang_cfg.so_path)
        fn = getattr(lib, f"tree_sitter_{lang_name}")
        fn.restype = c_void_p
        ast_parser = tree_sitter.Parser(tree_sitter.Language(fn()))
        tree = ast_parser.parse(code_str.encode("utf8"))
        opts = SimpleNamespace(strict_parse_mode=False, debug=False, print_stmts=False)
        unit_info = SimpleNamespace(original_path=f"test.{lang_name}", unit_path=f"test.{lang_name}", module_id=1)
        parser = parser_cls(opts, unit_info)
        parser.ast_parser = ast_parser
        stmts = []
        parser.parse_gir(tree.root_node, stmts)
        return stmts

    def test_js_and_python_pure_literal_container_caps_preserve_dynamic_elements(self):
        from lian.lang import javascript_parser, python_parser

        js_pairs = ", ".join(f'"k{i}": "v{i}"' for i in range(400))
        js_obj_stmts = self._parse_lang(
            "javascript", javascript_parser.Parser, f'const d = {{{js_pairs}, "dyn": getVal()}};\n'
        )
        obj_fw = [s["field_write"] for s in js_obj_stmts if "field_write" in s]
        self.assertEqual(len(obj_fw), config.MAX_STATE_FIELDS + 1)
        self.assertEqual(obj_fw[-1]["field"], '"dyn"')

        js_arr_elems = ", ".join(str(i) for i in range(150))
        js_arr_stmts = self._parse_lang(
            "javascript", javascript_parser.Parser, f"const a = [{js_arr_elems}, getLast()];\n"
        )
        arr_aw = [s["array_write"] for s in js_arr_stmts if "array_write" in s]
        self.assertEqual(len(arr_aw), config.MAX_ARRAY_LEN + 1)
        self.assertEqual(arr_aw[-1]["index"], "150")

        py_elems = ", ".join(str(i) for i in range(150))
        py_stmts = self._parse_lang(
            "python", python_parser.Parser, f'xs = [{py_elems}, f"{{dyn}}"]\n'
        )
        py_aw = [s["array_write"] for s in py_stmts if "array_write" in s]
        self.assertEqual(len(py_aw), config.MAX_ARRAY_LEN + 1)
        self.assertEqual(py_aw[-1]["index"], "150")


class TestAvoidDeepcopyHotspots(unittest.TestCase):
    def test_resolve_this_field_method_avoids_deepcopy_and_deduplicates_classes(self):
        from unittest.mock import patch
        from lian.events.default_event_handlers.this_field_read import resolve_this_field_method

        space = SymbolStateSpace()
        recv_state_idx = space.add(State(stmt_id=1, state_id=10, data_type=LIAN_INTERNAL.THIS))
        recv_sym_idx = space.add(Symbol(stmt_id=1, symbol_id=1, name=LIAN_INTERNAL.THIS, states={recv_state_idx}))
        field_state_idx = space.add(State(stmt_id=2, state_id=20, value="foo"))

        class_methods_100 = [SimpleNamespace(name="foo", stmt_id=501)]
        class_methods_200 = [SimpleNamespace(name="bar", stmt_id=502)]
        lookup_calls = []

        def get_methods(cid):
            lookup_calls.append(cid)
            return {100: class_methods_100, 200: class_methods_200}.get(cid, [])

        loader = SimpleNamespace(
            convert_method_id_to_class_id=lambda mid: 100,
            get_methods_in_class=get_methods,
        )
        frame = ComputeFrame(method_id=10)
        frame.loader = loader
        frame.symbol_state_space = space
        frame.classes_of_method = [100, 200]
        analysis = StmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS,
            event_manager=SimpleNamespace(
                notify=lambda *a, **kw: 0,
                has_handlers=lambda *a, **kw: False,
            ),
            loader=loader,
            resolver=SimpleNamespace(),
            compute_frame=frame,
            call_graph=None,
            analyzed_method_list=set(),
            complete_graph=False,
        )

        recv_set = {recv_state_idx}
        data = EventData(
            "python",
            0,
            SimpleNamespace(
                frame=frame,
                status=StmtStatus(stmt_id=3),
                receiver_states=recv_set,
                receiver_symbol=space[recv_sym_idx],
                field_states={field_state_idx},
                defined_symbol=space[recv_sym_idx],
                stmt_id=3,
                stmt=SimpleNamespace(operation="field_read"),
                state_analysis=analysis,
                defined_states=set(),
            ),
        )
        data.out_data = data.in_data

        with patch("copy.deepcopy", side_effect=AssertionError("deepcopy should not be called")):
            resolve_this_field_method(data)

        self.assertEqual(lookup_calls, [100, 200])
        self.assertEqual(len(class_methods_100), 1)
        new_recv_idx = next(iter(recv_set))
        self.assertIn("foo", space[new_recv_idx].fields)
        self.assertEqual(len(space[new_recv_idx].fields["foo"]), 1)

        # Already-present field must skip class method lookups entirely.
        lookup_calls.clear()
        data2 = EventData(
            "python",
            0,
            SimpleNamespace(
                frame=frame,
                status=StmtStatus(stmt_id=4),
                receiver_states={new_recv_idx},
                receiver_symbol=space[recv_sym_idx],
                field_states={field_state_idx},
                defined_symbol=space[recv_sym_idx],
                stmt_id=4,
                stmt=SimpleNamespace(operation="field_read"),
                state_analysis=analysis,
                defined_states=set(),
            ),
        )
        data2.out_data = data2.in_data
        resolve_this_field_method(data2)
        self.assertEqual(lookup_calls, [])

    def test_method_summary_copy_isolates_sets_without_deepcopy(self):
        from unittest.mock import patch
        from lian.common_structs import MethodSummaryInstance

        tpl = MethodSummaryTemplate(
            key=1,
            parameter_symbols={10: {1, 2}},
            defined_external_symbols={20: {3}},
            used_external_symbols={30: {4}},
            return_symbols={40: {5}},
            key_dynamic_content={50: {6}},
            this_symbols={60: {7}},
        )
        inst = MethodSummaryInstance(
            key=CallSite(1, 2, 3),
            parameter_symbols={10: {1, 2}},
            defined_external_symbols={20: {3}},
            used_external_symbols={30: {4}},
            return_symbols={40: {5}},
            key_dynamic_content={50: {6}},
            this_symbols={60: {7}},
        )
        with patch("copy.deepcopy", side_effect=AssertionError("deepcopy should not be called")):
            tpl_copy = tpl.copy()
            inst_copy = inst.copy()

        tpl_copy.parameter_symbols[10].add(99)
        inst_copy.return_symbols[40].add(88)
        self.assertEqual(tpl.parameter_symbols[10], {1, 2})
        self.assertEqual(inst.return_symbols[40], {5})


class TestSourceCacheAndFastPaths(unittest.TestCase):
    def test_util_is_empty_and_isna_preserve_all_edge_cases(self):
        self.assertTrue(util.is_empty(None))
        self.assertTrue(util.is_empty(float("nan")))
        self.assertTrue(util.is_empty(np.nan))
        self.assertTrue(util.is_empty(""))
        self.assertTrue(util.is_empty([]))
        self.assertTrue(util.is_empty({}))
        self.assertTrue(util.is_empty(set()))
        self.assertTrue(util.is_empty(()))
        self.assertTrue(util.is_empty(frozenset()))
        self.assertTrue(util.is_empty(np.array([])))
        self.assertTrue(util.is_empty(pd.DataFrame()))
        self.assertFalse(util.is_empty(np.int64(0)))
        self.assertFalse(util.is_empty(np.bool_(False)))

        for val in (0, 1, -1, False, True, 0.0, "a", [0], {0}, (0,), np.array([1]), pd.DataFrame([{"a": 1}])):
            self.assertFalse(util.is_empty(val), msg=f"is_empty({val!r}) expected False")
            self.assertEqual(util.isna(val), util.is_empty(val))

        for val in (None, float("nan"), np.nan, "", [], {}, np.array([]), pd.DataFrame()):
            self.assertEqual(util.isna(val), util.is_empty(val))

    def test_basic_space_getitem_fast_path_and_fallbacks(self):
        space = SymbolStateSpace()
        s0 = State(stmt_id=1, state_id=10, value="x")
        s1 = State(stmt_id=2, state_id=11, value="y")
        space.add(s0)
        space.add(s1)
        self.assertIs(space[0], s0)
        self.assertIs(space[np.int64(0)], s0)
        self.assertIsNone(space[-1])
        self.assertIsNone(space[10])
        self.assertIs(space["1"], s1)
        self.assertIsNone(space["not_an_int"])

    def test_loader_caches_unit_source_code_and_column_iter_matches_iterable(self):
        from unittest.mock import patch
        from lian.util.loader import Loader, StmtStatusLoader, SymbolStateSpaceLoader

        with tempfile.TemporaryDirectory() as tmp:
            src_file = Path(tmp) / "sample.py"
            src_file.write_text("line0\nline1\n", encoding="utf-8")

            loader = Loader.__new__(Loader)
            loader._unit_source_code_cache = util.LRUCache(capacity=16)
            loader.convert_stmt_id_to_unit_id = lambda sid: 7
            loader.convert_module_id_to_module_info = lambda uid: SimpleNamespace(original_path=str(src_file))

            orig_open = open
            open_count = 0

            def counted_open(*args, **kwargs):
                nonlocal open_count
                if str(args[0]) == str(src_file):
                    open_count += 1
                return orig_open(*args, **kwargs)

            with patch("builtins.open", side_effect=counted_open):
                lines1 = loader.get_unit_source_code_by_stmt_id(101)
                lines2 = loader.get_unit_source_code_by_stmt_id(102)
            self.assertEqual(open_count, 1)
            self.assertEqual(lines1, ["line0", "line1"])
            self.assertIs(lines1, lines2)

        # Verify DataModel and SimpleNamespace iterable produce identical StmtStatus & SymbolStateSpace.
        ss_loader = SymbolStateSpaceLoader(SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100)
        space = SymbolStateSpace()
        space.add(Symbol(stmt_id=1, symbol_id=5, name="x", states={1}))
        space.add(State(stmt_id=2, state_id=11, value="v", fields={"f": {0}}))
        rows = ss_loader.flatten_item_when_saving(1, space)
        from_dm = ss_loader.unflatten_item_dataframe_when_loading(1, DataModel(rows))
        from_ns = ss_loader.unflatten_item_dataframe_when_loading(1, [SimpleNamespace(**r) for r in rows])
        self.assertEqual(len(from_dm), len(from_ns))
        self.assertEqual(from_dm[0].states, from_ns[0].states)
        self.assertEqual(from_dm[1], from_ns[1])

        st_loader = StmtStatusLoader(SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100)
        st_rows = st_loader.flatten_item_when_saving(1, {10: StmtStatus(stmt_id=10, defined_symbol=0, used_symbols=[0])})
        st_dm = st_loader.unflatten_item_dataframe_when_loading(1, DataModel(st_rows))
        st_ns = st_loader.unflatten_item_dataframe_when_loading(1, [SimpleNamespace(**r) for r in st_rows])
        self.assertEqual(st_dm[10].used_symbols, st_ns[10].used_symbols)


class TestSFGFastEdgeAndSerialization(unittest.TestCase):
    def test_sfg_serialize_node_and_edge_match_json_dumps_byte_for_byte(self):
        from lian.util.loader import StateFlowGraphLoader

        sfg_loader = StateFlowGraphLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        nodes = [
            SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=10, index=2, node_id=30, context=5, name="ep"),
            SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=11, index=3, node_id=31, name='a"b\\c\n中文'),
            SFGNode(
                node_type=SFG_NODE_KIND.STATE,
                def_stmt_id=12,
                index=4,
                node_id=32,
                access_path=[AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="f", state_id=32)],
            ),
            SFGNode(
                node_type=SFG_NODE_KIND.STMT,
                def_stmt_id=13,
                name="",
                stmt=SimpleNamespace(operation="assign_stmt", start_row=9, target="a", operand="b", operator="", operand2="", to_dict=lambda: {"operation": "assign_stmt"}),
            ),
        ]
        for node in nodes:
            self.assertEqual(
                sfg_loader._serialize_node(node),
                json.dumps(node.to_tuple(), default=sfg_loader._json_default),
            )

        edges = [
            SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1, round=2, pos=3, name=""),
            SFGEdge(edge_type=SFG_EDGE_KIND.STATE_INCLUSION, stmt_id=2, round=1, pos=-1, name='k"1\\中'),
        ]
        for edge in edges:
            self.assertEqual(
                sfg_loader._serialize_edge(edge),
                json.dumps(edge.to_tuple(), default=sfg_loader._json_default),
            )

    def test_sfg_add_edge_fast_path_and_list_path_index_states_identically(self):
        sfg = StateFlowGraph(method_id=1)
        s_sym = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=10, name="x")
        s_st1 = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=2, index=1, node_id=20)
        s_st2 = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=3, index=2, node_id=21)
        e = SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=2)

        sfg.add_edge(s_sym, s_st1, e)
        sfg.add_edge([s_st1, s_st2], s_sym, e)
        self.assertTrue(sfg.graph.has_edge(s_sym, s_st1))
        self.assertTrue(sfg.graph.has_edge(s_st2, s_sym))
        self.assertEqual(sfg.state_index_to_nodes[1], {s_st1})
        self.assertEqual(sfg.state_index_to_nodes[2], {s_st2})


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


class TestReachingDefBitSetCOWAndGraphFastPaths(unittest.TestCase):
    def _mk_stmt(self, stmt_id, op="assign_stmt"):
        class _DummyStmt:
            def __init__(self, sid, operation):
                self.stmt_id = sid
                self.operation = operation
                self.start_row = sid
            def __getattr__(self, _name):
                return ""
        return _DummyStmt(stmt_id, op)

    def test_single_predecessor_shares_bit_sets_and_copies_on_mutation(self):
        from lian.common_structs import P2ResultFlag
        p2 = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
        p2.analysis_phase_id = ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        p2.options = SimpleNamespace(complete_graph=False)
        p2.update_used_symbols_to_symbol_graph = lambda *a, **kw: None

        frame = ComputeFrame(method_id=1)
        space = frame.symbol_state_space
        sym_a_idx = space.add(Symbol(stmt_id=1, symbol_id=10, name="a"))
        sym_b_idx = space.add(Symbol(stmt_id=3, symbol_id=20, name="b"))
        sym_c_idx = space.add(Symbol(stmt_id=2, symbol_id=30, name="c"))
        st_a_idx = space.add(State(stmt_id=1, state_id=100, source_symbol_id=10, value="1"))
        st_b_idx = space.add(State(stmt_id=3, state_id=200, source_symbol_id=20, value="2"))

        cfg = nx.DiGraph()
        cfg.add_edge(1, 2)
        cfg.add_edge(2, 3)
        cfg.add_edge(1, 4)
        cfg.add_edge(3, 4)
        frame.cfg = cfg

        stmts = {
            1: self._mk_stmt(1, "assign_stmt"),
            2: self._mk_stmt(2, "call_stmt"),
            3: self._mk_stmt(3, "assign_stmt"),
            4: self._mk_stmt(4, "assign_stmt"),
        }
        frame.stmt_id_to_status = {
            1: StmtStatus(stmt_id=1, defined_symbol=sym_a_idx, defined_states={st_a_idx}),
            2: StmtStatus(stmt_id=2, defined_symbol=-1, defined_states=set()),
            3: StmtStatus(stmt_id=3, defined_symbol=sym_b_idx, defined_states={st_b_idx}),
            4: StmtStatus(stmt_id=4, defined_symbol=-1, defined_states=set()),
        }
        for sid in (1, 2, 3, 4):
            frame.stmt_counters[sid] = config.FIRST_ROUND
            frame.is_first_round[sid] = True

        # Stmt 1 defines sym 10 & state 100
        p2.analyze_reachable_symbols(1, stmts[1], frame)
        frame.stmt_id_to_status[1].in_state_bits = p2.collect_in_state_bits(1, stmts[1], frame)
        p2.update_out_states(1, frame, frame.stmt_id_to_status[1], 0)

        # Stmt 2 has single predecessor 1 and no defs -> shares exact set objects!
        p2.analyze_reachable_symbols(2, stmts[2], frame)
        st2 = frame.stmt_id_to_status[2]
        st2.in_state_bits = p2.collect_in_state_bits(2, stmts[2], frame)
        p2.update_out_states(2, frame, st2, len(space))
        self.assertIs(st2.in_symbol_bits, frame.stmt_id_to_status[1].out_symbol_bits)
        self.assertIs(st2.out_symbol_bits, frame.stmt_id_to_status[1].out_symbol_bits)
        self.assertIs(st2.in_state_bits, frame.stmt_id_to_status[1].out_state_bits)
        self.assertIs(st2.out_state_bits, frame.stmt_id_to_status[1].out_state_bits)

        # Stmt 3 defines sym 20 & state 200 -> copies on write without mutating stmt 2 / stmt 1!
        p2.analyze_reachable_symbols(3, stmts[3], frame)
        st3 = frame.stmt_id_to_status[3]
        st3.in_state_bits = p2.collect_in_state_bits(3, stmts[3], frame)
        p2.update_out_states(3, frame, st3, len(space))
        self.assertIs(st3.in_symbol_bits, st2.out_symbol_bits)
        self.assertIsNot(st3.out_symbol_bits, st2.out_symbol_bits)
        self.assertIs(st3.in_state_bits, st2.out_state_bits)
        self.assertIsNot(st3.out_state_bits, st2.out_state_bits)
        self.assertEqual(len(st2.out_symbol_bits), 1)
        self.assertEqual(len(st2.out_state_bits), 1)
        self.assertEqual(len(st3.out_symbol_bits), 2)
        self.assertEqual(len(st3.out_state_bits), 2)

        # rerun_analyze_reachable_symbols on shared stmt 2 copies cleanly without mutating stmt 1
        st2.implicitly_defined_symbols = [sym_c_idx]
        p2.rerun_analyze_reachable_symbols(2, stmts[2], frame, P2ResultFlag(symbol_def_changed=True))
        self.assertEqual(len(frame.stmt_id_to_status[1].out_symbol_bits), 1)
        self.assertEqual(len(st2.out_symbol_bits), 2)

        # Join node 4 merges {1, 3} without mutating predecessor sets
        p2.analyze_reachable_symbols(4, stmts[4], frame)
        st4 = frame.stmt_id_to_status[4]
        st4.in_state_bits = p2.collect_in_state_bits(4, stmts[4], frame)
        self.assertIsNot(st4.in_symbol_bits, st3.out_symbol_bits)
        self.assertIsNot(st4.in_state_bits, st3.out_state_bits)
        self.assertEqual(len(st4.in_symbol_bits), 2)
        self.assertEqual(len(st4.in_state_bits), 2)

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


class TestActiveBundleUnflattenAndSFGStmtCache(unittest.TestCase):
    def test_active_bundle_unflatten_matches_exported_disk_across_loaders(self):
        from lian.util.loader import (
            BitVectorManagerLoader,
            CFGLoader,
            Loader,
            MethodStateToDefinedLoader,
            MethodSymbolToDefinedLoader,
            StmtStatusLoader,
            SymbolGraphLoader,
            SymbolStateSpaceLoader,
        )
        from lian.config import schema

        with tempfile.TemporaryDirectory(prefix="lian_active_unflatten_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            sym_node = SymbolDefNode(index=0, symbol_id=10, stmt_id=5)
            st_node = StateDefNode(index=1, state_id=20, stmt_id=6)

            # 1. StmtStatusLoader (active non-empty and empty, then exported)
            ss_loader = StmtStatusLoader(options, [], os.path.join(tmp_dir, "ss"), 8, 4, cache_on_export=False, max_rows=1000)
            ss_map = {5: StmtStatus(stmt_id=5, defined_symbol=0, used_symbols=[1], in_symbol_bits={sym_node}, out_symbol_bits={sym_node}, defined_states={1}, in_state_bits={st_node}, out_state_bits={st_node}, field_name="f")}
            ss_loader.save(1, ss_map)
            ss_loader.save(2, {})
            self.assertIsNone(ss_loader.active_bundle[1].data_model)
            active_ss = ss_loader.get_item_by_id(1)
            self.assertEqual(ss_loader.get_item_by_id(2), {})
            self.assertIsNone(ss_loader.active_bundle[1].data_model)
            ss_loader.export()
            disk_ss = ss_loader.get_item_by_id(1)
            self.assertEqual(active_ss[5].in_symbol_bits, disk_ss[5].in_symbol_bits)
            self.assertEqual(active_ss[5].in_state_bits, disk_ss[5].in_state_bits)
            self.assertEqual(active_ss[5].field_name, disk_ss[5].field_name)
            self.assertEqual(ss_loader.get_item_by_id(2), {})

            # 2. SymbolStateSpaceLoader
            sp_loader = SymbolStateSpaceLoader(options, [], os.path.join(tmp_dir, "sp"), 8, 4, cache_on_export=False, max_rows=1000)
            sp = SymbolStateSpace()
            sp.add(Symbol(stmt_id=5, symbol_id=10, name="x", states={1}))
            sp.add(State(stmt_id=6, state_id=20, data_type="int", value="7", fields={"k": {1}}, array=[{1}], tangping_elements={1}, access_path=[AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="k", state_id=20)]))
            sp_loader.save(1, sp)
            sp_loader.save(2, SymbolStateSpace())
            active_sp = sp_loader.get_item_by_id(1)
            self.assertEqual(len(sp_loader.get_item_by_id(2)), 0)
            self.assertIsNone(sp_loader.active_bundle[1].data_model)
            sp_loader.export()
            disk_sp = sp_loader.get_item_by_id(1)
            self.assertEqual(len(active_sp), len(disk_sp))
            self.assertEqual(active_sp[0].states, disk_sp[0].states)
            self.assertEqual(active_sp[1].fields, disk_sp[1].fields)
            self.assertEqual(active_sp[1].access_path, disk_sp[1].access_path)

            # 3. CFGLoader
            cfg_loader = CFGLoader(options, schema.control_flow_graph_schema, os.path.join(tmp_dir, "cfg"), 8, 4, max_rows=1000)
            g = nx.MultiDiGraph()
            g.add_edge(5, 6, weight=1)
            cfg_loader.save(1, g)
            active_cfg = cfg_loader.get_item_by_id(1)
            self.assertIsNone(cfg_loader.active_bundle[1].data_model)
            cfg_loader.export()
            disk_cfg = cfg_loader.get_item_by_id(1)
            self.assertEqual(list(active_cfg.edges(data="weight")), list(disk_cfg.edges(data="weight")))

            # 4. BitVectorManagerLoader (symbol vs state loaders)
            sym_bv_loader = BitVectorManagerLoader(options, [], os.path.join(tmp_dir, "sbv"), 8, 4, max_rows=1000)
            sym_bvm = BitVectorManager()
            sym_bvm.init({sym_node})
            sym_bv_loader.save(1, sym_bvm)
            active_sbvm = sym_bv_loader.get_item_by_id(1)
            self.assertIsNone(sym_bv_loader.active_bundle[1].data_model)
            sym_bv_loader.export()
            self.assertEqual(active_sbvm.bit_pos_to_id, sym_bv_loader.get_item_by_id(1).bit_pos_to_id)

            st_bv_loader = BitVectorManagerLoader(options, [], os.path.join(tmp_dir, "stbv"), 8, 4, max_rows=1000)
            st_bvm = BitVectorManager()
            st_bvm.init({st_node})
            st_bv_loader.save(1, st_bvm)
            active_stbvm = st_bv_loader.get_item_by_id(1)
            self.assertIsNone(st_bv_loader.active_bundle[1].data_model)
            st_bv_loader.export()
            self.assertEqual(active_stbvm.bit_pos_to_id, st_bv_loader.get_item_by_id(1).bit_pos_to_id)

            # 5. MethodSymbolToDefinedLoader
            ms_loader = MethodSymbolToDefinedLoader(options, [], os.path.join(tmp_dir, "ms"), 8, 4, max_rows=1000)
            ms_loader.save(1, {10: {sym_node}})
            ms_loader.save(2, {10: {5, 6}})
            active_ms1 = ms_loader.get_item_by_id(1)
            active_ms2 = ms_loader.get_item_by_id(2)
            self.assertIsNone(ms_loader.active_bundle[1].data_model)
            ms_loader.export()
            self.assertEqual(active_ms1, ms_loader.get_item_by_id(1))
            self.assertEqual(active_ms2, ms_loader.get_item_by_id(2))

            # 6. MethodStateToDefinedLoader
            mst_loader = MethodStateToDefinedLoader(options, [], os.path.join(tmp_dir, "mst"), 8, 4, max_rows=1000)
            mst_loader.save(1, {20: {st_node}})
            mst_loader.save(2, {})
            active_mst1 = mst_loader.get_item_by_id(1)
            self.assertEqual(mst_loader.get_item_by_id(2), {})
            self.assertIsNone(mst_loader.active_bundle[1].data_model)
            mst_loader.export()
            self.assertEqual(active_mst1, mst_loader.get_item_by_id(1))

            # 7. SymbolGraphLoader
            sg_loader = SymbolGraphLoader(options, schema.symbol_graph_schema_p2, os.path.join(tmp_dir, "sg"), 8, 4, max_rows=1000, copy_on_hit=True)
            sg = nx.DiGraph()
            sg.add_edge(5, sym_node, weight=1)
            sg.add_edge(sym_node, 6, weight=2)
            sg_loader.save(1, sg)
            active_sg = sg_loader.get_item_by_id(1)
            self.assertIsNone(sg_loader.active_bundle[1].data_model)
            sg_loader.export()
            disk_sg = sg_loader.get_item_by_id(1)
            self.assertEqual(set(active_sg.edges(data="weight")), set(disk_sg.edges(data="weight")))

            # 8. Loader.get_symbol_state_space_p1_copy bypasses DataModel when in active_bundle
            top_loader = Loader(options)
            top_loader.save_symbol_state_space_p1(101, sp)
            c1 = top_loader.get_symbol_state_space_p1_copy(101)
            self.assertIsNone(top_loader._symbol_state_space_p1_loader.active_bundle[101].data_model)
            self.assertEqual(len(c1), 2)
            c1[0].states.add(999)
            c2 = top_loader.get_symbol_state_space_p1_copy(101)
            self.assertEqual(c2[0].states, {1})

    def test_sfg_loader_serializes_access_path_and_caches_stmt_byte_identically(self):
        from lian.util.loader import StateFlowGraphLoader
        from lian.util.data_model import DataModel

        sfg_loader = StateFlowGraphLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        dm = DataModel([{"stmt_id": 7, "operation": "assign_stmt", "start_row": 12, "target": "a", "operand": "b"}])
        row_stmt = dm.access(0)
        nodes = [
            SFGNode(
                node_type=SFG_NODE_KIND.STATE,
                def_stmt_id=10,
                index=1,
                node_id=20,
                access_path=[
                    AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key='f"x', state_id=21),
                    AccessPoint(kind=ACCESS_POINT_KIND.ARRAY_ELEMENT, key=3, state_id=22),
                ],
            ),
            SFGNode(
                node_type=SFG_NODE_KIND.STMT,
                def_stmt_id=7,
                name="assign_stmt",
                context=55,
                stmt=row_stmt,
            ),
            SFGNode(
                node_type=SFG_NODE_KIND.STMT,
                def_stmt_id=8,
                name="fallback_nan",
                stmt=SimpleNamespace(operation="return_stmt", start_row=float("nan"), name="x", target="x", to_dict=lambda: {"operation": "return_stmt"}),
            ),
        ]
        for node in nodes:
            expected = json.dumps(node.to_tuple(), default=sfg_loader._json_default)
            self.assertEqual(sfg_loader._serialize_node(node), expected)
            # Second call hits _stmt_json_cache for row_stmt and matches byte-for-byte
            self.assertEqual(sfg_loader._serialize_node(node), expected)

        self.assertTrue(sfg_loader._stmt_json_cache.contain(id(row_stmt)))
        sfg_loader.export()
        self.assertFalse(sfg_loader._stmt_json_cache.contain(id(row_stmt)))


class TestDirtyFlagExportSkipping(unittest.TestCase):
    def test_dirty_flags_skip_redundant_exports_and_reexport_on_save(self):
        from unittest.mock import patch
        from lian.util.loader import (
            ClassIDToMethodsLoader,
            MethodIDToMethodNameLoader,
            ModuleSymbolsLoader,
            StmtIDToScopeIDLoader,
            StmtStatusLoader,
            UnitIDToMethodIDLoader,
            UnitIDToStmtIDLoader,
        )
        from lian.util.data_model import DataModel

        with tempfile.TemporaryDirectory(prefix="lian_dirty_export_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            calls = []
            orig_save = DataModel.save

            def _counting_save(dm_self, path):
                calls.append(path)
                return orig_save(dm_self, path)

            with patch.object(DataModel, "save", _counting_save):
                # 1. StmtIDToScopeIDLoader
                scope_loader = StmtIDToScopeIDLoader(os.path.join(tmp_dir, "stmt_scope"))
                scope_loader.export()  # clean -> skipped
                self.assertEqual(calls, [])
                scope_loader.save({10: 1, 11: 1})
                scope_loader.export()
                scope_loader.export()  # second export skipped
                self.assertEqual(calls.count(scope_loader.path), 1)
                restored_scope = StmtIDToScopeIDLoader(scope_loader.path)
                restored_scope.restore()
                self.assertEqual(restored_scope.get(10), 1)
                restored_scope.export()  # restored -> not dirty
                self.assertEqual(calls.count(scope_loader.path), 1)
                scope_loader.save({12: 2})
                scope_loader.export()
                self.assertEqual(calls.count(scope_loader.path), 2)

                # 2. UnitIDToStmtIDLoader & UnitIDToMethodIDLoader & MethodIDToMethodNameLoader
                ustmt = UnitIDToStmtIDLoader(os.path.join(tmp_dir, "ustmt"))
                ustmt.save(1, [5, 6, 7])
                ustmt.export()
                ustmt.export()
                self.assertEqual(calls.count(ustmt.path), 1)

                umeth = UnitIDToMethodIDLoader(os.path.join(tmp_dir, "umeth"))
                umeth.save(1, [10])
                umeth.export()
                umeth.export()
                self.assertEqual(calls.count(umeth.path), 1)
                umeth.add_method_id_to_unit_id(20, 1)
                umeth.export()
                self.assertEqual(calls.count(umeth.path), 2)

                mname = MethodIDToMethodNameLoader(os.path.join(tmp_dir, "mname"))
                mname.save("foo", 10)
                mname.export()
                mname.export()
                self.assertEqual(calls.count(mname.path), 1)

                # 3. ClassIDToMethodsLoader
                cmeth = ClassIDToMethodsLoader(os.path.join(tmp_dir, "cmeth"))
                cmeth.save(1, [SimpleNamespace(unit_id=1, class_id=1, name="m", stmt_id=10)])
                cmeth.export()
                cmeth.export()
                self.assertEqual(calls.count(cmeth.path), 1)

                # 4. ModuleSymbolsLoader
                msym = ModuleSymbolsLoader(options, os.path.join(tmp_dir, "mod"))
                msym.save([{"module_id": 1, "parent_module_id": 0, "symbol_type": 0, "symbol_name": "a", "lang": "python", "unit_path": "a.py"}])
                msym.export()
                msym.export()
                self.assertEqual(calls.count(msym.path), 1)

                # 5. GeneralLoader.export_indexing (initial empty export -> skip repeat -> re-export after save)
                g_loader = StmtStatusLoader(options, [], os.path.join(tmp_dir, "ss"), 8, 4, max_rows=100)
                g_loader.export_indexing()
                g_loader.export_indexing()
                self.assertEqual(calls.count(g_loader.loader_indexing_path), 1)
                g_loader.save(1, {5: StmtStatus(stmt_id=5)})
                g_loader.export()
                g_loader.export_indexing()
                g_loader.export_indexing()
                self.assertEqual(calls.count(g_loader.loader_indexing_path), 2)


class TestCalleeParameterMappingFastPath(unittest.TestCase):
    def test_active_unflatten_json_and_literal_fallback_with_cache_isolation(self):
        from lian.util.loader import CalleeParameterMapping
        from lian.common_structs import CallSite, ParameterMapping

        with tempfile.TemporaryDirectory(prefix="lian_cpm_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            loader = CalleeParameterMapping(
                options, [], os.path.join(tmp_dir, "cpm"), 8, 4, cache_on_export=False, max_rows=100
            )
            cs = CallSite(caller_id=1, call_stmt_id=2, callee_id=3)
            pm = ParameterMapping(
                arg_index_in_space=4,
                arg_state_id=5,
                arg_source_symbol_id=6,
                arg_access_path=[AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="a'b", state_id=7)],
                parameter_symbol_id=8,
                parameter_type=1,
                parameter_access_path=AccessPoint(kind=ACCESS_POINT_KIND.ARRAY_ELEMENT, key="0", state_id=9),
                is_default_value=False,
            )
            loader.save(cs, [pm])
            self.assertIsNone(loader.active_bundle[cs].data_model)
            active_res1 = loader.get_item_by_id(cs)
            self.assertIsNone(loader.active_bundle[cs].data_model)
            self.assertEqual(len(active_res1), 1)
            self.assertEqual(active_res1[0].arg_access_path[0].key, "a'b")
            self.assertEqual(active_res1[0].parameter_access_path.key, "0")

            # Returns isolated copies and invalidates on re-save
            active_res1[0].arg_access_path.clear()
            active_res2 = loader.get_item_by_id(cs)
            self.assertEqual(len(active_res2[0].arg_access_path), 1)

            loader.export()
            disk_res = loader.get_item_by_id(cs)
            self.assertEqual(disk_res[0].arg_access_path, active_res2[0].arg_access_path)
            self.assertEqual(disk_res[0].parameter_access_path, active_res2[0].parameter_access_path)

            pm2 = ParameterMapping(arg_index_in_space=99, arg_state_id=100, arg_source_symbol_id=101, parameter_symbol_id=102)
            loader.save(cs, [pm2])
            self.assertEqual(loader.get_item_by_id(cs)[0].arg_index_in_space, 99)


class TestReadableGirCacheAndRowFastPath(unittest.TestCase):
    def test_get_gir_str_caches_row_only_and_row_to_dict_preserves_schema(self):
        from lian.util import readable_gir
        from lian.util.data_model import DataModel

        dm = DataModel([{"stmt_id": 1, "operation": "assign_stmt", "target": "x", "operand": "y"}])
        row = dm.access(0)
        cache = readable_gir._DEFAULT_READABLE_GIR._gir_str_cache
        cache.clean()

        s1 = readable_gir.get_gir_str(row)
        self.assertTrue(cache.contain(id(row)))
        self.assertEqual(readable_gir.get_gir_str(row), s1)
        self.assertIn("assign", s1.lower()) if "assign" in s1.lower() else self.assertIn("x = y", s1)

        ns = SimpleNamespace(stmt_id=2, operation="assign_stmt", target="a", operand="b", operator="", operand2="")
        s_ns = readable_gir.get_gir_str(ns)
        self.assertFalse(cache.contain(id(ns)))
        self.assertEqual(s_ns, "a = b")

        # Row with non-sequential schema positions
        from lian.util.data_model import Row
        r = Row(["v_b", "v_a"], {"b": 0, "a": 1}, 3)
        self.assertEqual(r.a, "v_a")
        self.assertEqual(r.b, "v_b")
        self.assertIsNone(r.missing_col)
        self.assertTrue(callable(r.copy))
        self.assertTrue(callable(r.clone))
        self.assertEqual(r.to_dict(), {"b": "v_b", "a": "v_a"})


if __name__ == "__main__":
    unittest.main()
