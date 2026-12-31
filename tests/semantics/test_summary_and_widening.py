#!/usr/bin/env python3

import copy
import os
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

from tests import _bootstrap  # noqa: F401

from lian.common_structs import (
    AccessPoint,
    Argument,
    BitVectorManager,
    CallGraph,
    CallPath,
    CallSite,
    ComputeFrame,
    ComputeFrameStack,
    DeferredIndexUpdate,
    MethodCallArguments,
    MethodDeclParameters,
    MethodDefUseSummary,
    MethodSummaryInstance,
    MethodSummaryTemplate,
    P2ResultFlag,
    ParameterMapping,
    PathManager,
    SFGEdge,
    SFGNode,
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
    SUMMARY_GENERAL_SYMBOL_ID,
)
from lian.core.global_semantics import P3GlobalSemanticAnalysis
from lian.core.global_stmt_states import GlobalStmtStates
from lian.core.prelim_semantics import P2PrelimSemanticAnalysis
from lian.core.resolver import Resolver
from lian.core.stmt_states import StmtStates
from lian.events.default_event_handlers import this_field_read, this_field_write
from lian.events.event_manager import EventManager
from lian.events.handler_template import EventData
from lian.lang import c_parser
from lian.util.data_model import DataModel
from lian.util.loader import Loader
from lian.util.loader.basic_loaders import ClassIDToMembersLoader


def _make_event_manager():
    return EventManager(
        SimpleNamespace(
            default_settings="",
            additional_settings="",
            event_handlers=[],
            lang=["typescript"],
            quiet=True,
        )
    )


def _make_stmt_states(phase=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS, loader=None):
    space = SymbolStateSpace()
    if loader is not None and not hasattr(loader, "convert_method_id_to_unit_id"):
        loader.convert_method_id_to_unit_id = lambda _mid: -1
        loader.convert_unit_id_to_lang_name = lambda _uid: "typescript"
    frame = ComputeFrame(method_id=100, space=space, loader=loader)
    em = _make_event_manager()
    resolver = Resolver(SimpleNamespace(), em, loader)
    sa = StmtStates(
        analysis_phase_id=phase,
        event_manager=em,
        loader=loader,
        resolver=resolver,
        compute_frame=frame,
        call_graph=None,
    )
    frame.stmt_state_analysis = sa
    return sa, frame, space


class TestCP2AddrOf(unittest.TestCase):
    def test_addr_of_parameter_does_not_crash_in_p2(self):
        with tempfile.TemporaryDirectory(prefix="lian_c_p2_addr_of_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            project_dir = tmp_path / "project"
            workspace_dir = tmp_path / "workspace"
            project_dir.mkdir()
            (project_dir / "addr_of.c").write_text(
                "void callee(int *p) {}\n"
                "void f(int n) { callee(&n); }\n",
                encoding="utf8",
            )

            env = os.environ.copy()
            src_path = str(Path(__file__).resolve().parents[2] / "src")
            env["PYTHONPATH"] = (
                src_path
                if not env.get("PYTHONPATH")
                else src_path + os.pathsep + env["PYTHONPATH"]
            )

            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "lian.main",
                    "run",
                    str(project_dir),
                    "-l",
                    "c",
                    "-w",
                    str(workspace_dir),
                    "-f",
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

    def test_yank_anonymous_struct_array_does_not_crash_in_p2(self):
        with tempfile.TemporaryDirectory(prefix="lian_c_p2_yank_") as tmp_dir:
            workspace_dir = Path(tmp_dir) / "workspace"
            repo_root = Path(__file__).resolve().parents[2]

            env = os.environ.copy()
            src_path = str(repo_root / "src")
            env["PYTHONPATH"] = (
                src_path
                if not env.get("PYTHONPATH")
                else src_path + os.pathsep + env["PYTHONPATH"]
            )

            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "lian.main",
                    "run",
                    str(repo_root / "tests" / "fixtures" / "c_cases" / "yank.c"),
                    "-l",
                    "c",
                    "-w",
                    str(workspace_dir),
                    "-f",
                    "--enable-p2",
                    "-q",
                ],
                cwd=repo_root,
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

    def test_struct_field_write_does_not_crash_in_p2(self):
        with tempfile.TemporaryDirectory(prefix="lian_c_p2_mem_write_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            project_dir = tmp_path / "project"
            workspace_dir = tmp_path / "workspace"
            project_dir.mkdir()
            (project_dir / "mem_write.c").write_text(
                "typedef struct Node {\n"
                "    struct Node *next;\n"
                "} Node;\n"
                "\n"
                "void link(Node *p, Node *q) {\n"
                "    p->next = q;\n"
                "}\n",
                encoding="utf8",
            )

            env = os.environ.copy()
            src_path = str(Path(__file__).resolve().parents[2] / "src")
            env["PYTHONPATH"] = (
                src_path
                if not env.get("PYTHONPATH")
                else src_path + os.pathsep + env["PYTHONPATH"]
            )

            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "lian.main",
                    "run",
                    str(project_dir),
                    "-l",
                    "c",
                    "-w",
                    str(workspace_dir),
                    "-f",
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


class TestThisFieldSnapshotIsolation(unittest.TestCase):
    def _make_this_loader(self, tmpdir):
        members_dir = os.path.join(tmpdir, "class_members")
        os.makedirs(members_dir, exist_ok=True)
        loader_impl = ClassIDToMembersLoader(SimpleNamespace(quiet=True), [], members_dir, 32, 8)
        wrapper = SimpleNamespace(
            convert_method_id_to_class_id=lambda _mid: 500,
            convert_class_id_to_members=lambda cid: loader_impl.get_item_by_id(cid) or {},
            save_class_id_to_members=lambda cid, m: loader_impl.save(cid, m),
            convert_method_id_to_method_name=lambda _mid: "",
            get_methods_in_class=lambda _cid: (),
        )
        return loader_impl, members_dir, wrapper

    def test_cross_entry_snapshot_roundtrip_and_intra_entry_flow_sensitivity(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            loader_impl, members_dir, wrapper = self._make_this_loader(tmpdir)

            # Entry A: large space so written index (12) exceeds Entry B space size
            sa_a, frame_a, space_a = _make_stmt_states(ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS, wrapper)
            for pad in range(10):
                space_a.add(State(stmt_id=1, value=f"pad{pad}"))
            child_idx = space_a.add(State(stmt_id=2, value="nested_secret", data_type=LIAN_INTERNAL.STRING))
            tainted_idx = space_a.add(
                State(
                    stmt_id=3,
                    source_symbol_id=99,
                    value="entryA_secret",
                    data_type=LIAN_INTERNAL.STRING,
                    fields={"token": {child_idx}},
                    access_path=[AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="src", state_id=1)],
                )
            )
            # Cycle in fields should not crash snapshot builder
            space_a[tainted_idx].fields["self_ref"] = {tainted_idx}
            this_a = space_a.add(State(stmt_id=1, data_type=LIAN_INTERNAL.THIS))
            fld_a = space_a.add(State(stmt_id=1, value="secret", data_type=LIAN_INTERNAL.STRING))
            recv_sym_a = space_a.add(Symbol(stmt_id=1, symbol_id=1, name=LIAN_INTERNAL.THIS, states={this_a}))
            dst_sym_a = space_a.add(Symbol(stmt_id=4, symbol_id=2, name="dst"))
            status_a = StmtStatus(stmt_id=4, defined_symbol=dst_sym_a)
            this_field_write.write_to_this_class(
                EventData(
                    "typescript",
                    0,
                    {
                        "frame": frame_a,
                        "status": status_a,
                        "receiver_states": {this_a},
                        "receiver_symbol": space_a[recv_sym_a],
                        "field_states": {fld_a},
                        "defined_symbol": space_a[dst_sym_a],
                        "stmt_id": 4,
                        "stmt": SimpleNamespace(operation="field_write"),
                        "state_analysis": sa_a,
                        "source_states": {tainted_idx},
                        "defined_states": set(),
                    },
                )
            )
            loader_impl.export()
            loader_impl.export_indexing()

            # Reload from Feather in fresh loader simulating a separate process / entry
            loader_reloaded = ClassIDToMembersLoader(SimpleNamespace(quiet=True), [], members_dir, 32, 8)
            loader_reloaded.restore_indexing()
            wrapper_b = SimpleNamespace(
                convert_method_id_to_class_id=lambda _mid: 500,
                convert_class_id_to_members=lambda cid: loader_reloaded.get_item_by_id(cid) or {},
                save_class_id_to_members=lambda cid, m: loader_reloaded.save(cid, m),
                convert_method_id_to_method_name=lambda _mid: "",
                get_methods_in_class=lambda _cid: (),
            )

            # Entry B: smaller space (len < 12)
            sa_b, frame_b, space_b = _make_stmt_states(ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS, wrapper_b)
            this_b = space_b.add(State(stmt_id=10, data_type=LIAN_INTERNAL.THIS))
            fld_b = space_b.add(State(stmt_id=10, value="secret", data_type=LIAN_INTERNAL.STRING))
            recv_sym_b = space_b.add(Symbol(stmt_id=10, symbol_id=1, name=LIAN_INTERNAL.THIS, states={this_b}))
            dst_sym_b = space_b.add(Symbol(stmt_id=11, symbol_id=20, name="out"))
            status_b = StmtStatus(stmt_id=11, defined_symbol=dst_sym_b)
            frame_b.stmt_id_to_status[11] = status_b

            ev_read = EventData(
                "typescript",
                0,
                {
                    "frame": frame_b,
                    "status": status_b,
                    "receiver_states": {this_b},
                    "receiver_symbol": space_b[recv_sym_b],
                    "field_states": {fld_b},
                    "defined_symbol": space_b[dst_sym_b],
                    "stmt_id": 11,
                    "state_analysis": sa_b,
                    "defined_states": set(),
                },
                out_data=SimpleNamespace(),
            )
            this_field_read.read_from_this_class(ev_read)
            rebuilt = ev_read.out_data.defined_states
            self.assertEqual(len(rebuilt), 1)
            rebuilt_idx = next(iter(rebuilt))
            self.assertEqual(space_b[rebuilt_idx].value, "entryA_secret")
            self.assertIn("token", space_b[rebuilt_idx].fields)
            child_rebuilt = next(iter(space_b[rebuilt_idx].fields["token"]))
            self.assertEqual(space_b[child_rebuilt].value, "nested_secret")

            # Intra-entry flow-sensitive overwrite within Entry B returns latest value
            v2_idx = space_b.add(State(stmt_id=12, value="entryB_override", data_type=LIAN_INTERNAL.STRING))
            status_b_w = StmtStatus(stmt_id=12, defined_symbol=dst_sym_b)
            this_field_write.write_to_this_class(
                EventData(
                    "typescript",
                    0,
                    {
                        "frame": frame_b,
                        "status": status_b_w,
                        "receiver_states": {this_b},
                        "receiver_symbol": space_b[recv_sym_b],
                        "field_states": {fld_b},
                        "defined_symbol": space_b[dst_sym_b],
                        "stmt_id": 12,
                        "stmt": SimpleNamespace(operation="field_write"),
                        "state_analysis": sa_b,
                        "source_states": {v2_idx},
                        "defined_states": set(),
                    },
                )
            )
            ev_read2 = EventData(
                "typescript",
                0,
                {
                    "frame": frame_b,
                    "status": status_b,
                    "receiver_states": {this_b},
                    "receiver_symbol": space_b[recv_sym_b],
                    "field_states": {fld_b},
                    "defined_symbol": space_b[dst_sym_b],
                    "stmt_id": 13,
                    "state_analysis": sa_b,
                    "defined_states": set(),
                },
                out_data=SimpleNamespace(),
            )
            this_field_read.read_from_this_class(ev_read2)
            self.assertEqual(ev_read2.out_data.defined_states, {v2_idx})


class TestP3IsolationAdaptiveReuseAndWidening(unittest.TestCase):
    def _make_global_stmt_states(self, space, entry_summaries=None, entry_last_summary=None, method_names=None, loader_get_summary=None):
        frame = ComputeFrame(method_id=10, space=space)
        frame.call_site_analyze_counter = {}
        frame.context_analyze_counter = {}
        frame.call_path = CallPath()
        frame.frame_stack = ComputeFrameStack().add(frame)
        method_names = method_names or {}
        loader = SimpleNamespace(
            convert_method_id_to_method_name=lambda mid: method_names.get(mid, f"fn_{mid}"),
            get_method_decl_parameters=lambda _mid: MethodDeclParameters(),
            get_method_def_use_summary=lambda _mid: None,
            save_parameter_mapping_p3=lambda _cs, _m: None,
            get_method_summary_instance=loader_get_summary or (lambda _cid: None),
            is_method_decl=lambda mid: mid in method_names or mid == 999,
            is_class_decl=lambda _mid: False,
        )
        em = _make_event_manager()
        resolver = Resolver(SimpleNamespace(), em, loader)
        gs = GlobalStmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS,
            event_manager=em,
            loader=loader,
            resolver=resolver,
            compute_frame=frame,
            path_manager=PathManager(),
            caller_unknown_callee_edge={},
            entry_summary_instances=entry_summaries if entry_summaries is not None else {},
            entry_last_summary=entry_last_summary if entry_last_summary is not None else {},
        )
        return gs, frame

    def test_budget_exceeded_never_reads_cross_entry_summary_and_call_site_allows_second_round(self):
        self.assertEqual(config.MAX_ANALYSIS_ROUND_FOR_CALL_SITE, 2)

        # 1. Verify MAX_ANALYSIS_ROUND_FOR_CALL_SITE = 2 allows expanding a call site twice in an entry
        space = SymbolStateSpace()
        gs, frame = self._make_global_stmt_states(space)
        dst = space.add(Symbol(stmt_id=50, symbol_id=1, name="dst"))
        status = StmtStatus(stmt_id=50, defined_symbol=dst, used_symbols=[dst])
        args = MethodCallArguments()
        stmt = SimpleNamespace(operation="call_stmt")
        cs = CallSite(10, 50, 200)
        # First round expanded once and applied once -> counter == 2
        frame.call_site_analyze_counter[cs] = 2
        flag = gs.compute_target_method_states(50, stmt, status, {}, {200}, space[dst], args)
        self.assertTrue(flag.interruption_flag)
        self.assertEqual(flag.interruption_data.callee_ids, [200])

        # 2. Verify budget_exceeded does NOT fall back to cross-entry loader summary
        stale_summary = MethodSummaryInstance(CallSite(999, 1, 200))
        loader_calls = []
        gs2, frame2 = self._make_global_stmt_states(
            space,
            entry_summaries={},
            entry_last_summary={},
            loader_get_summary=lambda cid: loader_calls.append(cid) or stale_summary,
        )
        gs2.apply_callee_semantic_summary = lambda *a, **kw: self.fail("Should not apply cross-entry summary!")
        saved_budget = config.ENABLE_CONTEXT_BUDGET
        saved_max = config.MAX_METHOD_CONTEXT
        try:
            config.ENABLE_CONTEXT_BUDGET = True
            config.MAX_METHOD_CONTEXT = 0
            flag2 = gs2.compute_target_method_states(51, stmt, status, {}, {200}, space[dst], args)
            self.assertFalse(flag2.interruption_flag)
            self.assertEqual(loader_calls, [])
        finally:
            config.ENABLE_CONTEXT_BUDGET = saved_budget
            config.MAX_METHOD_CONTEXT = saved_max

    def test_context_budget_exempts_callback_arguments_and_timeout_guardrail_triggers(self):
        space = SymbolStateSpace()
        cb_state = space.add(State(stmt_id=1, data_type=LIAN_INTERNAL.METHOD_DECL, value=999))
        non_cb_state = space.add(State(stmt_id=2, data_type=LIAN_INTERNAL.INT, value="42"))
        summary_inst = MethodSummaryInstance(CallSite(10, 1, 300))

        gs, frame = self._make_global_stmt_states(
            space,
            entry_summaries={},
            entry_last_summary={300: summary_inst},
            method_names={300: "high_freq_helper"},
        )
        dst = space.add(Symbol(stmt_id=60, symbol_id=1, name="dst"))
        status = StmtStatus(stmt_id=60, defined_symbol=dst, used_symbols=[dst])
        stmt = SimpleNamespace(operation="call_stmt")

        applied = []
        gs.apply_callee_semantic_summary = lambda *a, **kw: applied.append(True)

        saved_budget = config.ENABLE_CONTEXT_BUDGET
        saved_max = config.MAX_METHOD_CONTEXT
        try:
            config.ENABLE_CONTEXT_BUDGET = True
            config.MAX_METHOD_CONTEXT = 0
            # Without callable arg under context budget -> reuses same-entry summary without interruption
            plain_args = MethodCallArguments(positional_args=[{Argument(index_in_space=non_cb_state)}])
            flag_plain = gs.compute_target_method_states(60, stmt, status, {}, {300}, space[dst], plain_args)
            self.assertFalse(flag_plain.interruption_flag)
            self.assertEqual(len(applied), 1)

            # With callable arg -> exempted from budget, interrupts for context-sensitive analysis
            cb_args = MethodCallArguments(positional_args=[{Argument(index_in_space=cb_state)}])
            flag_cb = gs.compute_target_method_states(61, stmt, status, {}, {300}, space[dst], cb_args)
            self.assertTrue(flag_cb.interruption_flag)
            self.assertEqual(flag_cb.interruption_data.callee_ids, [300])
        finally:
            config.ENABLE_CONTEXT_BUDGET = saved_budget
            config.MAX_METHOD_CONTEXT = saved_max

        # Entry wall-clock timeout guardrail check
        p3 = P3GlobalSemanticAnalysis.__new__(P3GlobalSemanticAnalysis)
        p3.entry_summary_instances = {}
        p3.entry_last_summary = {}
        p3._entry_start_time = time.monotonic() - (config.MAX_ENTRY_SECONDS + 5)
        p3._entry_budget_reported = False
        self.assertTrue(p3._entry_budget_exhausted(1, space))

    def test_semantic_widening_preserves_fields_and_tangping_retains_new_writes(self):
        sa, frame, space = _make_stmt_states(ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        dst = space.add(Symbol(stmt_id=1, symbol_id=10, name="dst"))
        status = StmtStatus(stmt_id=2, defined_symbol=dst)
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="field_write")

        mdecl_idx = space.add(State(stmt_id=1, data_type=LIAN_INTERNAL.METHOD_DECL, value=888))
        many = {mdecl_idx}
        for i in range(80):
            leaf = space.add(State(stmt_id=1, value=f"leaf_{i}", data_type=LIAN_INTERNAL.STRING))
            many.add(
                space.add(
                    State(
                        stmt_id=1,
                        value=f"val_{i}",
                        data_type=LIAN_INTERNAL.STRING,
                        fields={f"k{i}": {leaf}},
                    )
                )
            )

        widened = sa.widen_state_indexes(many, config.MAX_FIELD_STATES, 2, stmt, status)
        self.assertLessEqual(len(widened), config.MAX_FIELD_STATES)
        self.assertIn(mdecl_idx, widened)
        # Oldest regular state's field k0 must still be preserved inside widened states
        all_preserved_fields = set()
        for idx in widened:
            all_preserved_fields.update(space[idx].fields.keys())
        self.assertIn("k0", all_preserved_fields)
        self.assertIn("k79", all_preserved_fields)

        # Tangping object already at MAX_TANGPING_ELEMENTS still accepts new writes without dropping them
        tp_elems = {space.add(State(stmt_id=1, value=f"old_{i}")) for i in range(config.MAX_TANGPING_ELEMENTS)}
        arr_idx = space.add(
            State(stmt_id=1, state_id=9001, data_type=LIAN_INTERNAL.ARRAY, tangping_flag=True, tangping_elements=tp_elems)
        )
        new_src = space.add(State(stmt_id=2, value="fresh_taint", data_type=LIAN_INTERNAL.STRING, fields={"secret": {mdecl_idx}}))
        arr_sym = space.add(Symbol(stmt_id=1, symbol_id=20, name="arr", states={arr_idx}))
        src_sym = space.add(Symbol(stmt_id=2, symbol_id=21, name="src", states={new_src}))
        idx_sym = space.add(Symbol(stmt_id=2, symbol_id=22, name="idx"))
        w_status = StmtStatus(stmt_id=3, defined_symbol=arr_sym, used_symbols=[arr_sym, idx_sym, src_sym])
        frame.stmt_id_to_status[3] = w_status
        frame.stmt_counters[3] = config.FIRST_ROUND
        sa.array_write_stmt_state(
            3, SimpleNamespace(stmt_id=3, operation="array_write"), w_status,
            {20: {arr_idx}, 22: set(), 21: {new_src}},
        )
        out_arr = space[next(iter(space[arr_sym].states))]
        self.assertTrue(out_arr.tangping_flag)
        self.assertLessEqual(len(out_arr.tangping_elements), config.MAX_TANGPING_ELEMENTS)
        retained_vals_or_fields = {
            space[i].value for i in out_arr.tangping_elements if isinstance(space[i], State)
        }
        retained_fields = set()
        for i in out_arr.tangping_elements:
            if isinstance(space[i], State):
                retained_fields.update(space[i].fields.keys())
        self.assertTrue("fresh_taint" in retained_vals_or_fields or "secret" in retained_fields)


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


class TestSummaryAndWidening(unittest.TestCase):
    def _mk_stmt(self, stmt_id, op="assign_stmt"):
        class _DummyStmt:
            def __init__(self, sid, operation):
                self.stmt_id = sid
                self.operation = operation
                self.start_row = sid

            def __getattr__(self, _name):
                return ""

        return _DummyStmt(stmt_id, op)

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

    def test_fuse_states_reentry_and_lazy_subsuming_copy(self):
        analysis = StmtStates.__new__(StmtStates)
        space = SymbolStateSpace()
        frame = SimpleNamespace(
            method_id=1,
            symbol_state_space=space,
            stmt_counters={1: config.FIRST_ROUND},
            stmt_id_to_status={},
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
            stmt_id_to_callee_info={},
            method_summary_template=MethodSummaryTemplate(),
            method_summary_instance=MethodSummaryTemplate(),
        )
        analysis.frame = frame
        analysis.sfg = None
        analysis.used_symbol_id_to_indexes = {}
        analysis.context = None
        analysis.analysis_phase_id = ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        analysis.complete_graph = False
        analysis.loader = None
        analysis.resolver = None
        analysis.event_manager = SimpleNamespace(notify=lambda *a, **kw: 0)
        analysis.lang = "c"

        # Case 1: re-entering _memo with fused_idx not in state_list updates merged_inputs
        v_leaf = space.add(State(stmt_id=1, state_id=9, value="v"))
        s0 = space.add(State(stmt_id=1, state_id=10, value="a", fields={"f0": {v_leaf}}))
        s1 = space.add(State(stmt_id=1, state_id=10, value="b", fields={"f1": {v_leaf}}))
        s2 = space.add(State(stmt_id=1, state_id=10, value="c", fields={"f2": {v_leaf}}))
        dst = space.add(Symbol(stmt_id=2, symbol_id=11, name="dst"))
        status = StmtStatus(stmt_id=2, defined_symbol=dst, defined_states=set())
        stmt = SimpleNamespace(stmt_id=2, operation="assign_stmt")
        memo = {}
        fused1 = analysis.fuse_states_to_one_state({s0, s1}, 2, stmt, status, _memo=memo)
        fused_idx = next(iter(fused1))
        self.assertNotIn(fused_idx, {s0, s1})
        fused2 = analysis.fuse_states_to_one_state({s0, s2}, 2, stmt, status, _memo=memo)
        self.assertEqual(fused2, fused1)
        self.assertEqual(memo[10][1], {s0, s1, s2})

        # Case 2: borrowed subsuming state is lazily copied when new to_merge arrives
        leaf = space.add(State(stmt_id=1, state_id=20, value="leaf"))
        extra = space.add(State(stmt_id=1, state_id=21, value="extra"))
        sub_only = space.add(State(stmt_id=1, state_id=30, fields={"a": {leaf}}))
        sup_state = space.add(State(stmt_id=1, state_id=30, fields={"a": {leaf}, "b": {leaf}}))
        new_branch = space.add(State(stmt_id=1, state_id=30, fields={"c": {extra}}))
        memo_sub = {}
        res_sub = analysis.fuse_states_to_one_state({sub_only, sup_state}, 2, stmt, status, _memo=memo_sub)
        self.assertEqual(res_sub, {sup_state})
        res_expanded = analysis.fuse_states_to_one_state({sub_only, new_branch}, 2, stmt, status, _memo=memo_sub)
        self.assertNotEqual(res_expanded, {sup_state})
        self.assertNotIn("c", space[sup_state].fields)
        expanded_state = space[next(iter(res_expanded))]
        self.assertIn("c", expanded_state.fields)

    def test_multi_round_compute_stmt_states_keeps_old_defined_states(self):
        from lian.core.prelim_semantics.analyzer import P2PrelimSemanticAnalysis as _P2A
        # 2. Multi-round compute_stmt_states keeps old_status_defined_states when not continue_flag
        analyzer = _P2A.__new__(_P2A)
        space = SymbolStateSpace()
        def_sym_idx = space.add(Symbol(stmt_id=10, symbol_id=10, name="x"))
        def_state = State(stmt_id=10, state_id=100, source_symbol_id=10, value="orig")
        def_state_idx = space.add(def_state)
        space[def_sym_idx].states = {def_state_idx}
        upstream_state_node = StateDefNode(index=99, state_id=999, stmt_id=1)
        def_state_node = StateDefNode(index=def_state_idx, state_id=100, stmt_id=10)
        status = StmtStatus(
            stmt_id=10,
            defined_symbol=def_sym_idx,
            defined_states={def_state_idx},
            in_state_bits=set(),
            out_state_bits={def_state_node},
        )
        sym_graph = nx.DiGraph()
        sym_graph.add_node(10)
        frame = SimpleNamespace(
            symbol_state_space=space,
            symbol_graph=SimpleNamespace(graph=sym_graph),
            stmt_id_to_status={10: status},
            method_summary_template=SimpleNamespace(),
            defined_states={100: {def_state_node}},
            all_state_defs={def_state_node},
            state_bit_vector_manager=BitVectorManager(),
            tracked_dead_temp_owners=set(),
            temp_owner_to_state_ids={},
            dead_temp_state_owners_after_stmt={},
            latest_source_cache={},
        )
        analyzer.collect_in_state_bits = lambda sid, st, fr: {upstream_state_node}
        analyzer.get_used_symbol_indexes = lambda sid, fr, st: set()
        analyzer.group_used_symbol_id_to_indexes = lambda idxs, fr: {}
        analyzer.group_in_states = lambda sid, st, idxs, fr, status_: {}
        analyzer.complete_in_states_and_check_continue_flag = lambda *a, **k: False

        analyzer.compute_stmt_states(10, SimpleNamespace(operation="assign_stmt"), frame)
        self.assertIn(upstream_state_node, status.out_state_bits)
        self.assertIn(def_state_node, status.out_state_bits)
        self.assertEqual(status.defined_states, {def_state_idx})

    def test_fuse_states_to_one_state_deep_chain_no_recursion_error(self):
        analysis = StmtStates.__new__(StmtStates)
        space = SymbolStateSpace()
        frame = SimpleNamespace(
            method_id=1,
            symbol_state_space=space,
            stmt_counters={1: config.FIRST_ROUND},
            stmt_id_to_status={},
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
            stmt_id_to_callee_info={},
            method_summary_template=MethodSummaryTemplate(),
            method_summary_instance=MethodSummaryTemplate(),
        )
        analysis.frame = frame
        analysis.sfg = SimpleNamespace(add_edge=lambda *a, **kw: None)
        analysis.used_symbol_id_to_indexes = {}
        analysis.context = None
        analysis.analysis_phase_id = ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        analysis.complete_graph = False
        analysis.loader = None
        analysis.resolver = None
        analysis.event_manager = SimpleNamespace(notify=lambda *a, **kw: 0)
        analysis.lang = "c"

        prev_pair = None
        for depth in range(1200):
            sid = 1000 + depth
            a = space.add(State(stmt_id=1, state_id=sid, value=f"a{depth}"))
            b = space.add(State(stmt_id=1, state_id=sid, value=f"b{depth}"))
            if prev_pair is not None:
                space[prev_pair[0]].fields["next"] = {a}
                space[prev_pair[1]].fields["next"] = {b}
            prev_pair = (a, b)

        dst = space.add(Symbol(stmt_id=2, symbol_id=10, name="dst"))
        status = StmtStatus(stmt_id=2, defined_symbol=dst, defined_states={0, 1})
        stmt = SimpleNamespace(stmt_id=2, operation="assign_stmt")
        memo = {}
        fused = analysis.fuse_states_to_one_state({0, 1}, 2, stmt, status, _memo=memo)
        self.assertEqual(len(fused), 1)
        self.assertIn(1000, memo)
        fused_idx, merged_inputs = memo[1000]
        self.assertIsInstance(fused_idx, int)
        self.assertEqual(merged_inputs, {0, 1})

    def test_state_bit_update_ignores_historical_defs(self):
        analysis = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
        frame = SimpleNamespace(
            all_state_defs=set(),
            defined_states={},
            state_bit_vector_manager=BitVectorManager(),
        )
        old = StateDefNode(index=1, state_id=10, stmt_id=1)
        other = StateDefNode(index=2, state_id=99, stmt_id=1)
        historical = StateDefNode(index=100, state_id=10, stmt_id=50)
        frame.all_state_defs.update({old, historical})
        frame.defined_states[10] = {old, historical}
        new = StateDefNode(index=3, state_id=10, stmt_id=2)
        bits = {old, other}
        result = analysis.update_current_state_bit(new, frame, bits, {3, 4})
        newer = StateDefNode(index=4, state_id=10, stmt_id=2)
        result = analysis.update_current_state_bit(newer, frame, result, {3, 4})

        self.assertIn(new, result)
        self.assertIn(newer, result)
        self.assertIn(other, result)
        self.assertNotIn(old, result)
        self.assertNotIn(historical, result)

    def test_fuse_and_widen_cyclic_tangping_no_recursion_error(self):
        space = SymbolStateSpace()
        analysis = StmtStates.__new__(StmtStates)
        analysis.frame = SimpleNamespace(
            symbol_state_space=space,
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
        )
        analysis.sfg = None
        analysis.context = None
        n = config.MAX_TANGPING_ELEMENTS + 15
        indices = []
        for i in range(n):
            idx = space.add(State(stmt_id=1, state_id=5000 + i, value=f"v{i}", data_type=LIAN_INTERNAL.STRING))
            indices.append(idx)
        for i, idx in enumerate(indices):
            space[idx].tangping_flag = True
            space[idx].tangping_elements = set(indices)
        # Merge two copies of the outer state whose tangping_elements exceed MAX_TANGPING_ELEMENTS and cycle.
        s0 = space.add(State(stmt_id=1, state_id=9000, tangping_flag=True, tangping_elements=set(indices)))
        s1 = space.add(State(stmt_id=2, state_id=9000, tangping_flag=True, tangping_elements=set(indices)))
        status = StmtStatus(stmt_id=3)
        res = analysis.fuse_states_to_one_state({s0, s1}, 3, SimpleNamespace(operation="assign_stmt"), status)
        self.assertEqual(len(res), 1)
        fused_state = space[next(iter(res))]
        self.assertLessEqual(len(fused_state.tangping_elements), config.MAX_TANGPING_ELEMENTS)

    def test_summary_builder_handles_none_exit_stmt_without_crash(self):
        import networkx as nx
        from lian.common_structs import MethodDefUseSummary, MethodSummaryTemplate
        from lian.core.prelim_semantics import P2PrelimSemanticAnalysis
        from lian.util.gir_block import GIRBlockViewer

        p2 = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
        p2.analysis_phase_id = ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        p2.resolver = SimpleNamespace(retrieve_latest_states=lambda *_a, **_kw: set())
        p2.loader = SimpleNamespace(
            save_symbol_state_space_summary_p2=lambda *_a, **_kw: None,
            save_method_summary_template=lambda *_a, **_kw: None,
        )
        cfg = nx.DiGraph()
        cfg.add_edge(1, 999)
        space = SymbolStateSpace()
        frame = SimpleNamespace(
            method_id=10,
            cfg=cfg,
            unit_gir=GIRBlockViewer(DataModel([{"operation": "assign_stmt", "stmt_id": 1}])),
            stmt_id_to_status={1: StmtStatus(stmt_id=1), 999: StmtStatus(stmt_id=999)},
            method_def_use_summary=MethodDefUseSummary(method_id=10),
            symbol_state_space=space,
            symbol_bit_vector_manager=BitVectorManager(),
            state_bit_vector_manager=BitVectorManager(),
            external_symbol_id_to_initial_state_index={},
        )
        p2.generate_and_save_analysis_summary(frame, MethodSummaryTemplate(key=10))

    def test_state_copy_selective_containers_and_fuse_subsumption_fast_path(self):
        space = SymbolStateSpace()
        analysis = StmtStates.__new__(StmtStates)
        analysis.frame = SimpleNamespace(
            symbol_state_space=space,
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
        )
        analysis.sfg = None
        analysis.context = None

        leaf = space.add(State(stmt_id=1, state_id=3001, value="v"))
        s0 = space.add(State(stmt_id=1, state_id=3000, fields={"a": {leaf}}, array=[{leaf}], tangping_elements={leaf}))
        c_no_cont = space[s0].copy(2, copy_containers=False)
        self.assertEqual(c_no_cont.fields, {})
        self.assertEqual(c_no_cont.array, [])
        self.assertEqual(c_no_cont.tangping_elements, set())
        c_no_fields = space[s0].copy(2, copy_fields=False)
        self.assertEqual(c_no_fields.fields, {})
        self.assertEqual(c_no_fields.array, [{leaf}])

        s1 = space.add(State(stmt_id=2, state_id=3000, fields={"a": {leaf}, "b": {leaf}}))
        status = StmtStatus(stmt_id=3)
        stmt = SimpleNamespace(operation="assign_stmt")
        before = len(space)
        fused = analysis.fuse_states_to_one_state({s0, s1}, 3, stmt, status)
        # s1 subsumes s0 only when all containers of s0 are subsets; s0 had array/tangping so fusion allocates
        self.assertEqual(len(fused), 1)
        self.assertGreater(len(space), before)

        s_sub = space.add(State(stmt_id=4, state_id=3010, fields={"a": {leaf}}))
        s_sup = space.add(State(stmt_id=5, state_id=3010, fields={"a": {leaf}, "b": {leaf}}))
        before_sub = len(space)
        fused_sub = analysis.fuse_states_to_one_state({s_sub, s_sup}, 6, stmt, status)
        self.assertEqual(fused_sub, {s_sup})
        self.assertEqual(len(space), before_sub)

    def test_p3_same_entry_input_signature_memo_reuses_identical_and_isolates_diff_or_callback(self):
        from lian.common_structs import (
            Argument,
            CallPath,
            CallSite,
            ComputeFrame,
            ComputeFrameStack,
            MethodCallArguments,
            MethodDeclParameters,
            MethodSummaryInstance,
            PathManager,
        )
        from lian.core.global_stmt_states import GlobalStmtStates
        from lian.core.resolver import Resolver
        from lian.events.event_manager import EventManager

        space = SymbolStateSpace()
        arg1 = space.add(State(stmt_id=1, state_id=4001, data_type="int", value="10"))
        arg2 = space.add(State(stmt_id=2, state_id=4002, data_type="int", value="10"))
        cb = space.add(State(stmt_id=3, state_id=4003, data_type=LIAN_INTERNAL.METHOD_DECL, value=888))

        frame = ComputeFrame(method_id=10, space=space)
        frame.call_site_analyze_counter = {}
        frame.context_analyze_counter = {}
        frame.call_path = CallPath()
        frame.frame_stack = ComputeFrameStack().add(frame)

        loader = SimpleNamespace(
            convert_method_id_to_method_name=lambda mid: f"fn_{mid}",
            get_method_decl_parameters=lambda _mid: MethodDeclParameters(),
            get_method_def_use_summary=lambda _mid: None,
            convert_method_id_to_stmt_ids=lambda _mid: (),
            get_method_internal_callees=lambda _mid: (),
            get_stmt_gir=lambda _sid: None,
            save_parameter_mapping_p3=lambda _cs, _m: None,
            get_method_summary_instance=lambda _cid: None,
            is_method_decl=lambda mid: mid == 888,
            is_class_decl=lambda _mid: False,
        )
        em = EventManager(SimpleNamespace(lang=["python"], event_handlers=[], default_settings="", additional_settings=""))
        resolver = Resolver(SimpleNamespace(), em, loader)
        entry_memo = {}
        entry_summaries = {}
        gs = GlobalStmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS,
            event_manager=em,
            loader=loader,
            resolver=resolver,
            compute_frame=frame,
            path_manager=PathManager(),
            caller_unknown_callee_edge={},
            entry_summary_instances=entry_summaries,
            entry_last_summary={},
            entry_context_memo=entry_memo,
        )
        dst = space.add(Symbol(stmt_id=10, symbol_id=1, name="dst"))
        status = StmtStatus(stmt_id=10, defined_symbol=dst, used_symbols=[dst])
        stmt = SimpleNamespace(operation="call_stmt")
        args1 = MethodCallArguments(positional_args=[{Argument(index_in_space=arg1, state_id=4001)}])
        args2 = MethodCallArguments(positional_args=[{Argument(index_in_space=arg2, state_id=4002)}])
        args_cb = MethodCallArguments(positional_args=[{Argument(index_in_space=cb, state_id=4003)}])

        # First call misses memo and interrupts for expansion, recording pending signature
        flag1 = gs.compute_target_method_states(10, stmt, status, {}, {200}, space[dst], args1)
        self.assertTrue(flag1.interruption_flag)
        cs1 = CallSite(10, 10, 200)
        sig1 = frame._pending_callee_sigs[cs1]
        cached_inst = MethodSummaryInstance(cs1)
        entry_memo[sig1] = (cached_inst, None)

        # Second call with identical input signature reuses summary without interruption
        applied = []
        gs.apply_callee_semantic_summary = lambda *a, **kw: applied.append(a[2])
        flag2 = gs.compute_target_method_states(11, stmt, status, {}, {200}, space[dst], args1)
        self.assertFalse(flag2.interruption_flag)
        self.assertEqual(applied, [200])

        # Different input state_id must NOT reuse sig1
        flag3 = gs.compute_target_method_states(12, stmt, status, {}, {200}, space[dst], args2)
        self.assertTrue(flag3.interruption_flag)

        # Callback argument must NOT hit memo
        flag4 = gs.compute_target_method_states(13, stmt, status, {}, {200}, space[dst], args_cb)
        self.assertTrue(flag4.interruption_flag)

    def test_p2_apply_callee_summary_skips_formal_roots_and_scalar_leaves_preserves_containers(self):
        callee_space = SymbolStateSpace()
        idx_leaf_scalar = callee_space.add(State(stmt_id=1, state_id=901, data_type=LIAN_INTERNAL.INT, value="7"))
        idx_leaf_unsolved = callee_space.add(State(stmt_id=2, state_id=902, state_type=STATE_TYPE_KIND.UNSOLVED))
        idx_inner_scalar = callee_space.add(State(stmt_id=3, state_id=908, data_type=LIAN_INTERNAL.INT, value="9"))
        idx_nested_container = callee_space.add(
            State(stmt_id=4, state_id=903, data_type=LIAN_INTERNAL.OBJECT, fields={"k": {idx_inner_scalar}})
        )
        idx_leaf_anything = callee_space.add(State(stmt_id=5, state_id=904, state_type=STATE_TYPE_KIND.ANYTHING))
        idx_leaf_shadowed = callee_space.add(State(stmt_id=6, state_id=905, data_type=LIAN_INTERNAL.INT, value="1"))
        idx_param_root = callee_space.add(
            State(
                stmt_id=7,
                state_id=900,
                data_type=LIAN_INTERNAL.OBJECT,
                fields={
                    "x": {idx_leaf_scalar},
                    "u": {idx_leaf_unsolved},
                    "c": {idx_nested_container},
                    "a": {idx_leaf_anything},
                    "s": {idx_leaf_shadowed},
                },
            )
        )
        idx_ret = callee_space.add(State(stmt_id=8, state_id=906, data_type=LIAN_INTERNAL.INT, value="42"))
        idx_ext = callee_space.add(State(stmt_id=9, state_id=907, data_type=LIAN_INTERNAL.INT, value="99"))

        callee_summary = MethodSummaryTemplate(key=200)
        callee_summary.parameter_symbols[50] = {idx_param_root}
        callee_summary.return_symbols[SUMMARY_GENERAL_SYMBOL_ID.RETURN_SYMBOL_ID] = {idx_ret}
        callee_summary.defined_external_symbols[60] = {idx_ext}

        caller_space = SymbolStateSpace()
        caller_arg_state = caller_space.add(State(stmt_id=10, state_id=800, data_type=LIAN_INTERNAL.OBJECT))
        caller_dst = caller_space.add(Symbol(stmt_id=11, symbol_id=1, name="dst"))
        caller_arg_sym = caller_space.add(Symbol(stmt_id=12, symbol_id=2, name="arg0", states={caller_arg_state}))

        frame = ComputeFrame(method_id=10, space=caller_space)
        frame.defined_states[905] = {StateDefNode(index=caller_arg_state, state_id=905, stmt_id=10)}
        frame.frame_stack = ComputeFrameStack().add(frame)

        pm = [
            ParameterMapping(
                arg_index_in_space=caller_arg_state,
                arg_source_symbol_id=2,
                arg_state_id=800,
                parameter_symbol_id=50,
                parameter_type=LIAN_INTERNAL.PARAMETER_DECL,
            )
        ]
        loader = SimpleNamespace(
            get_parameter_mapping_p2=lambda _cs: pm,
            is_method_decl=lambda _mid: False,
            is_class_decl=lambda _mid: False,
            is_parameter_decl_of_method=lambda *_a: False,
        )
        em = EventManager(SimpleNamespace(lang=["c"], event_handlers=[], default_settings="", additional_settings=""))
        resolver = Resolver(SimpleNamespace(), em, loader)
        ss = StmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS,
            event_manager=em,
            loader=loader,
            resolver=resolver,
            compute_frame=frame,
            call_graph=CallGraph(),
        )
        status = StmtStatus(stmt_id=20, defined_symbol=caller_dst, used_symbols=[caller_arg_sym])
        frame.stmt_id_to_status[20] = status
        stmt = SimpleNamespace(operation="call_stmt")

        ss.apply_callee_semantic_summary(
            20, stmt, 200, MethodCallArguments(), callee_summary, callee_space.copy()
        )
        defined_sids = {
            caller_space[i].state_id for i in status.defined_states if isinstance(caller_space[i], State)
        }
        self.assertIn(800, defined_sids)   # updated caller arg copy
        self.assertIn(903, defined_sids)   # nested container
        self.assertIn(904, defined_sids)   # ANYTHING leaf
        self.assertIn(905, defined_sids)   # shadows caller tracked state_id
        self.assertIn(906, defined_sids)   # return state
        self.assertIn(907, defined_sids)   # external defined state
        self.assertNotIn(900, defined_sids)  # callee formal parameter root
        self.assertNotIn(901, defined_sids)  # unshadowed scalar leaf
        self.assertNotIn(902, defined_sids)  # unshadowed unsolved leaf

    def test_append_space_copy_mutate_source_false_and_readonly_summary_get(self):
        with tempfile.TemporaryDirectory(prefix="lian_ro_summary_") as tmp_dir:
            options = SimpleNamespace(workspace=os.path.join(tmp_dir, "ws"))
            for sub in (
                config.FRONTEND_DIR,
                config.SEMANTIC_P1_DIR,
                config.SEMANTIC_P2_DIR,
                config.SEMANTIC_P3_DIR,
            ):
                os.makedirs(os.path.join(options.workspace, sub), exist_ok=True)
            loader = Loader(options)

            src = SymbolStateSpace()
            leaf_idx = src.add(State(stmt_id=1, state_id=701, data_type=LIAN_INTERNAL.INT, value="5"))
            box_idx = src.add(State(stmt_id=2, state_id=702, fields={"v": {leaf_idx}}))
            sym_idx = src.add(Symbol(stmt_id=3, symbol_id=10, name="x", states={box_idx}))
            loader.save_symbol_state_space_summary_p2(101, src)

            ro = loader.get_symbol_state_space_summary_p2(101, copy_on_hit=False)
            dst = SymbolStateSpace()
            dst.add(State(stmt_id=0, state_id=1, value="pad"))
            mapping = dst.append_space_copy(ro, mutate_source=False)

            self.assertEqual(mapping, {0: 1, 1: 2, 2: 3})
            self.assertEqual(ro.old_index_to_new_index, {})
            self.assertEqual(dst[mapping[box_idx]].fields, {"v": {mapping[leaf_idx]}})
            self.assertEqual(dst[mapping[sym_idx]].states, {mapping[box_idx]})

            iso = loader.get_symbol_state_space_summary_p2(101)
            iso.old_index_to_new_index[0] = 999
            self.assertNotIn(0, loader.get_symbol_state_space_summary_p2(101).old_index_to_new_index)

    def test_reachability_prunes_immutable_primitives_and_builder_temps(self):
        import networkx as nx
        from lian.common_structs import ComputeFrame, StmtStatus, MethodDefUseSummary
        from lian.config.constants import LIAN_INTERNAL, STATE_TYPE_KIND
        from lian.core.prelim_semantics import P2PrelimSemanticAnalysis

        p2 = object.__new__(P2PrelimSemanticAnalysis)
        space = SymbolStateSpace()
        arr_sym = Symbol(stmt_id=1, symbol_id=50, name="arr")
        arr_sym_idx = space.add(arr_sym)
        arr_state = State(stmt_id=1, state_id=500, source_symbol_id=50, data_type=LIAN_INTERNAL.ARRAY)
        arr_state_idx = space.add(arr_state)
        arr_sym.states = {arr_state_idx}

        alias_sym = Symbol(stmt_id=2, symbol_id=51, name="alias")
        alias_sym_idx = space.add(alias_sym)

        cfg = nx.DiGraph()
        stmt_id_to_status = {}
        gir_rows = []
        ceilings = {}
        # 60 straight-line builder blocks: %vv_i = new struct; field_write %vv_i.f = c_i; array_write arr[i] = %vv_i
        sid = 10
        prev_sid = None
        for i in range(60):
            s_alloc = sid
            s_fwrite = sid + 1
            s_awrite = sid + 2
            s_prim = sid + 3
            sid += 4

            vv = Symbol(stmt_id=s_alloc, symbol_id=1000 + i, name=f"%vv{i}")
            vv_idx = space.add(vv)
            ceilings[s_alloc] = space.get_length()
            vv_state = State(stmt_id=s_alloc, state_id=2000 + i, source_symbol_id=1000 + i, data_type=LIAN_INTERNAL.RECORD)
            vv_state_idx = space.add(vv_state)
            vv.states = {vv_state_idx}
            stmt_id_to_status[s_alloc] = StmtStatus(stmt_id=s_alloc, defined_symbol=vv_idx, defined_states={vv_state_idx})
            gir_rows.append({"stmt_id": s_alloc, "operation": "new_struct"})

            ceilings[s_fwrite] = space.get_length()
            vv_mut_idx = space.add(State(stmt_id=s_fwrite, state_id=2000 + i, source_symbol_id=1000 + i, data_type=LIAN_INTERNAL.RECORD))
            prim = State(stmt_id=s_fwrite, state_id=3000 + i, state_type=STATE_TYPE_KIND.REGULAR, data_type=LIAN_INTERNAL.INT, value=str(i))
            prim_idx = space.add(prim)
            stmt_id_to_status[s_fwrite] = StmtStatus(
                stmt_id=s_fwrite,
                used_symbols=[vv_idx],
                implicitly_defined_symbols=[vv_idx],
                defined_states={vv_mut_idx, prim_idx},
            )
            gir_rows.append({"stmt_id": s_fwrite, "operation": "field_write"})

            ceilings[s_awrite] = space.get_length()
            arr_mut_idx = space.add(State(stmt_id=s_awrite, state_id=500, source_symbol_id=50, data_type=LIAN_INTERNAL.ARRAY))
            stmt_id_to_status[s_awrite] = StmtStatus(
                stmt_id=s_awrite,
                used_symbols=[arr_sym_idx, vv_idx],
                implicitly_defined_symbols=[arr_sym_idx],
                defined_states={arr_mut_idx},
            )
            gir_rows.append({"stmt_id": s_awrite, "operation": "array_write"})

            ceilings[s_prim] = space.get_length()
            psym = Symbol(stmt_id=s_prim, symbol_id=4000 + i, name=f"c{i}")
            psym_idx = space.add(psym)
            p_idx = space.add(State(stmt_id=s_prim, state_id=5000 + i, state_type=STATE_TYPE_KIND.REGULAR, data_type=LIAN_INTERNAL.INT, value=str(i)))
            stmt_id_to_status[s_prim] = StmtStatus(stmt_id=s_prim, defined_symbol=psym_idx, defined_states={p_idx})
            gir_rows.append({"stmt_id": s_prim, "operation": "assign_stmt"})

            for cur in (s_alloc, s_fwrite, s_awrite, s_prim):
                cfg.add_node(cur)
                if prev_sid is not None:
                    cfg.add_edge(prev_sid, cur)
                prev_sid = cur

        # Live alias %vv_live read twice in non-receiver position must NOT be killed at first write
        s_a1, s_a2, s_a3 = sid, sid + 1, sid + 2
        ceilings[s_a1] = space.get_length()
        vv_live = Symbol(stmt_id=s_a1, symbol_id=9001, name="%vv_live")
        vv_live_idx = space.add(vv_live)
        vv_live_st = space.add(State(stmt_id=s_a1, state_id=90010, source_symbol_id=9001, data_type=LIAN_INTERNAL.RECORD))
        stmt_id_to_status[s_a1] = StmtStatus(stmt_id=s_a1, defined_symbol=vv_live_idx, defined_states={vv_live_st})
        ceilings[s_a2] = space.get_length()
        stmt_id_to_status[s_a2] = StmtStatus(stmt_id=s_a2, defined_symbol=alias_sym_idx, used_symbols=[vv_live_idx])
        ceilings[s_a3] = space.get_length()
        stmt_id_to_status[s_a3] = StmtStatus(stmt_id=s_a3, used_symbols=[arr_sym_idx, vv_live_idx])
        for cur, op in ((s_a1, "new_struct"), (s_a2, "assign_stmt"), (s_a3, "array_write")):
            cfg.add_node(cur)
            cfg.add_edge(prev_sid, cur)
            prev_sid = cur
            gir_rows.append({"stmt_id": cur, "operation": op})

        from lian.util.gir_block import GIRBlockViewer
        from lian.util.data_model import DataModel
        from lian.common_structs import BitVectorManager

        frame = ComputeFrame(method_id=1, space=space)
        frame.cfg = cfg
        frame.stmt_id_to_status = stmt_id_to_status
        frame.unit_gir = GIRBlockViewer(DataModel(gir_rows))
        frame.all_local_symbol_ids = {51} | {1000 + i for i in range(60)} | {4000 + i for i in range(60)} | {9001}
        frame.method_def_use_summary = MethodDefUseSummary()
        frame.defined_states = {}
        frame.all_state_defs = set()
        frame.state_bit_vector_manager = BitVectorManager()

        p2._compute_dead_temp_pruning_plan(frame, min_stmts=10)
        # Builder temp %vv0..%vv59 should have dead_temp_state_owners_after_stmt at their array_write
        self.assertIn(1000, frame.tracked_dead_temp_owners)
        # Escaped %vv_live used as value twice (assign_stmt + array_write) must NOT be pruned eagerly
        self.assertNotIn(9001, frame.tracked_dead_temp_owners)

        # Simulate forward update_out_states over all nodes: immutable primitives skipped, builder temps pruned!
        for n in cfg.nodes():
            preds = list(cfg.predecessors(n))
            st = stmt_id_to_status[n]
            if preds:
                st.in_state_bits = stmt_id_to_status[preds[0]].out_state_bits
            p2.update_out_states(n, frame, st, ceilings[n])

        last_out = stmt_id_to_status[s_a3].out_state_bits
        out_state_ids = {b.state_id for b in last_out}
        # Immutable single-def ints (5000+i) and pruned builders (2000+i) are absent; arr(500) & escaped vv_live(90010) kept
        self.assertIn(500, out_state_ids)
        self.assertIn(90010, out_state_ids)
        self.assertLessEqual(len(last_out), 4)

    def test_flat_scalar_widening_idempotent_without_state_bit_bloat(self):
        from lian.core.stmt_states import StmtStates

        space = SymbolStateSpace()
        frame = SimpleNamespace(
            symbol_state_space=space,
            stmt_id_to_status={},
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
            stmt_counters={},
            is_first_round={},
            method_id=1,
            unit_id=1,
            lang="python",
            state_flow_graph=None,
            frame_stack=[],
            method_summary_template=None,
            method_summary_instance=None,
            get_context=lambda: None,
        )
        event_manager = EventManager(SimpleNamespace(event_handlers=[]))
        sa = StmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS,
            event_manager=event_manager,
            loader=SimpleNamespace(),
            resolver=Resolver(SimpleNamespace(), event_manager, SimpleNamespace()),
            compute_frame=frame,
            call_graph=CallGraph(),
            complete_graph=False,
        )
        dst = space.add(Symbol(stmt_id=1, symbol_id=10, name="dst"))
        status = StmtStatus(stmt_id=2, defined_symbol=dst)
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="assign_stmt")

        # Duplicate scalar group (same state_id and scalar value) reuses one state without cloning
        dup_ids = {
            space.add(State(stmt_id=1, state_id=42, data_type=LIAN_INTERNAL.INT, value="7"))
            for _ in range(10)
        }
        before_dup_len = len(space)
        widened_dup = sa.widen_state_indexes(dup_ids, 4, 2, stmt, status)
        self.assertEqual(len(widened_dup), 1)
        self.assertIn(next(iter(widened_dup)), dup_ids)
        self.assertEqual(len(space), before_dup_len)
        self.assertEqual(status.defined_states, set())

        # >128 distinct %int leaves collapse to one flat ANYTHING state idempotently
        many_ints = {
            space.add(State(stmt_id=1, data_type=LIAN_INTERNAL.INT, value=str(i)))
            for i in range(130)
        }
        widened_1 = sa.widen_state_indexes(many_ints, config.MAX_FIELD_STATES, 2, stmt, status)
        self.assertEqual(len(widened_1), 1)
        any_idx = next(iter(widened_1))
        self.assertEqual(space[any_idx].state_type, STATE_TYPE_KIND.ANYTHING)
        self.assertEqual(space[any_idx].data_type, LIAN_INTERNAL.INT)
        self.assertEqual(status.defined_states, set())

        # Adding more %int leaves alongside existing widened ANYTHING reuses it (0 new allocations)
        more_ints = {
            space.add(State(stmt_id=3, data_type=LIAN_INTERNAL.INT, value=str(1000 + i)))
            for i in range(130)
        }
        before_idempotent_len = len(space)
        widened_2 = sa.widen_state_indexes(widened_1 | more_ints, config.MAX_FIELD_STATES, 4, stmt, status)
        self.assertEqual(widened_2, {any_idx})
        self.assertEqual(len(space), before_idempotent_len)
        self.assertEqual(status.defined_states, set())

    def test_null_sfg_mode_p2_vs_p3_and_sort_methods_by_unit_id(self):
        from lian.common_structs import NullStateFlowGraph
        from lian.core.prelim_semantics import P2PrelimSemanticAnalysis

        p2 = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
        p2.options = SimpleNamespace(debug=False, complete_graph=False)
        null_sfg = p2._make_p2_sfg(42)
        self.assertIsInstance(null_sfg, NullStateFlowGraph)
        self.assertFalse(bool(null_sfg))
        null_sfg.add_edge("a", "b")

        p2.options = SimpleNamespace(debug=True, complete_graph=False)
        self.assertIsNone(p2._make_p2_sfg(42))
        p2.options = SimpleNamespace(debug=False, complete_graph=True)
        self.assertIsNone(p2._make_p2_sfg(42))

        p2.loader = SimpleNamespace(convert_method_id_to_unit_id=lambda m: {10: 2, 20: 1, 30: 2}[m])
        self.assertEqual(p2.sort_methods_by_unit_id({10, 20, 30}), [20, 10, 30])

        # P3 always constructs a real StateFlowGraph even when debug/complete_graph are False.
        self.assertTrue(bool(StateFlowGraph(42)))

    def test_retrieve_latest_states_fast_path_and_shared_reachability(self):
        opts = SimpleNamespace(quiet=True, event_handlers=[])
        resolver = Resolver(opts, EventManager(opts), None)
        space = SymbolStateSpace()
        child = State(stmt_id=1, state_id=100, value="c")
        child_idx = space.add(child)
        parent = State(stmt_id=1, state_id=101, fields={"x": {child_idx}})
        parent_idx = space.add(parent)
        frame = SimpleNamespace(defined_states={})

        fast = resolver.retrieve_latest_states(
            frame, 2, space, {parent_idx, -1}, set(), {}
        )
        self.assertEqual(fast, {parent_idx})

        new_child_idx = space.add(State(stmt_id=2, state_id=100, value="c2"))
        from lian.common_structs import StateDefNode
        sdef = StateDefNode(index=new_child_idx, state_id=100, stmt_id=2)
        frame.defined_states[100] = {sdef}
        unchanged, required = set(), set()
        res_shared = resolver.retrieve_latest_states(
            frame, 3, space, {parent_idx}, {sdef}, {},
            unchanged_state_indexes=unchanged, required_state_indexes=required,
        )
        res_default = resolver.retrieve_latest_states(
            frame, 3, space, {parent_idx}, {sdef}, {},
        )
        self.assertEqual(len(res_shared), 1)
        new_p_idx = next(iter(res_shared))
        def_p_idx = next(iter(res_default))
        self.assertEqual(space[new_p_idx].fields["x"], space[def_p_idx].fields["x"])
        self.assertEqual(space[new_p_idx].fields["x"], {new_child_idx})

    def test_deferred_index_update_distinguishes_target_sets(self):
        # 1. DeferredIndexUpdate distinguishes distinct target sets
        s1, s2 = set(), set()
        d1 = DeferredIndexUpdate(state_index=1, state_symbol_id=2, stmt_id=3, set_to_update=s1)
        d2 = DeferredIndexUpdate(state_index=1, state_symbol_id=2, stmt_id=3, set_to_update=s2)
        self.assertNotEqual(d1, d2)
        self.assertEqual(len({d1, d2}), 2)

    def test_is_state_decl_checks_reject_primitive_data_types(self):
        # 2. is_state_a_method_decl / is_state_a_class_decl reject primitive data types
        sa, frame, space = _make_stmt_states(ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        sa.loader = SimpleNamespace(
            is_class_decl=lambda v: v == 42,
            is_method_decl=lambda v: v == 42,
            convert_method_id_to_method_name=lambda v: f"m_{v}",
            get_method_decl_parameters=lambda _mid: MethodDeclParameters(),
            get_method_def_use_summary=lambda _mid: None,
            save_parameter_mapping_p3=lambda _cs, _m: None,
            get_method_summary_instance=lambda _cid: None,
        )
        int_st = State(stmt_id=1, data_type=LIAN_INTERNAL.INT, value=42)
        cls_st = State(stmt_id=1, data_type=LIAN_INTERNAL.CLASS_DECL, value=42)
        m_st = State(stmt_id=1, data_type=LIAN_INTERNAL.METHOD_DECL, value=42)
        self.assertFalse(sa.is_state_a_class_decl(int_st))
        self.assertFalse(sa.is_state_a_method_decl(int_st))
        self.assertTrue(sa.is_state_a_class_decl(cls_st))
        self.assertTrue(sa.is_state_a_method_decl(m_st))

    def test_widen_state_indexes_keeps_unrelated_fields_distinct(self):
        sa, frame, space = _make_stmt_states(ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        # 3. widen_state_indexes keeps unrelated fields distinct when widening
        dst = space.add(Symbol(stmt_id=1, symbol_id=10, name="dst"))
        status = StmtStatus(stmt_id=2, defined_symbol=dst)
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="field_write")
        fa = space.add(State(stmt_id=1, state_id=700, value="a_val", data_type=LIAN_INTERNAL.STRING))
        fb = space.add(State(stmt_id=1, state_id=701, value="b_val", data_type=LIAN_INTERNAL.STRING))
        obj1 = space.add(State(stmt_id=1, state_id=710, data_type="Obj", fields={"a": {fa}}))
        obj2 = space.add(State(stmt_id=1, state_id=711, data_type="Obj", fields={"b": {fb}}))
        widened = sa.widen_state_indexes({obj1, obj2}, 1, 2, stmt, status)
        w_st = space[next(iter(widened))]
        self.assertIn("a", w_st.fields)
        self.assertIn("b", w_st.fields)
        a_vals = {space[i].value for i in w_st.fields["a"]}
        b_vals = {space[i].value for i in w_st.fields["b"]}
        self.assertEqual(a_vals, {"a_val"})
        self.assertEqual(b_vals, {"b_val"})

    def test_apply_this_summary_does_not_overwrite_caller_this_for_other_object(self):
        sa, frame, space = _make_stmt_states(ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        dst = space.add(Symbol(stmt_id=1, symbol_id=10, name='dst'))
        stmt = SimpleNamespace(stmt_id=2, operation='field_write')
        # 4. apply_this_symbol_semantic_summary does NOT overwrite caller's this when mutating `other`
        caller_this_idx = space.add(State(stmt_id=1, state_id=800, data_type=LIAN_INTERNAL.THIS))
        other_idx = space.add(State(stmt_id=1, state_id=801, data_type="Other"))
        other_sym_idx = space.add(Symbol(stmt_id=1, symbol_id=50, name="other", states={other_idx}))
        frame.this_state_set = {caller_this_idx}
        frame.method_def_use_summary = MethodDefUseSummary(method_id=10, this_symbol_id=99)
        frame.method_summary_template = MethodSummaryTemplate(10, used_external_symbols={99: {caller_this_idx}})
        frame.method_summary_instance = MethodSummaryInstance(CallSite(-1, -1, 10))
        c_status = StmtStatus(stmt_id=20, defined_symbol=dst, used_symbols=[other_sym_idx])
        frame.stmt_id_to_status[20] = c_status
        callee_space = SymbolStateSpace()
        c_this_old = callee_space.add(State(stmt_id=2, state_id=900, data_type=LIAN_INTERNAL.THIS))
        c_val = callee_space.add(State(stmt_id=2, state_id=901, data_type=LIAN_INTERNAL.STRING, value="mutated"))
        c_this_new = callee_space.add(State(stmt_id=3, state_id=900, data_type=LIAN_INTERNAL.THIS, fields={"f": {c_val}}))
        callee_sum = MethodSummaryTemplate(200, this_symbols={77: {c_this_new}}, raw_to_new_index={c_this_old: c_this_old, c_val: c_val, c_this_new: c_this_new})
        sa.apply_this_symbol_semantic_summary(20, stmt, 200, callee_sum, callee_space, {other_idx}, False)
        self.assertEqual(frame.method_summary_instance.this_symbols, {})
        self.assertEqual(c_status.implicitly_defined_symbols, [])

    def test_p3_generate_external_symbol_states_reuses_frame_this_state_set(self):
        from lian.core.prelim_semantics.analyzer import P2PrelimSemanticAnalysis as _P2A
        sa, frame, space = _make_stmt_states(ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        caller_this_idx = space.add(State(stmt_id=1, state_id=800, data_type=LIAN_INTERNAL.THIS))
        frame.this_state_set = {caller_this_idx}
        frame.method_summary_template = MethodSummaryTemplate(10, used_external_symbols={99: {caller_this_idx}})
        # 5. P3 generate_external_symbol_states reuses frame.this_state_set
        p3a = _P2A.__new__(_P2A)
        p3a.analysis_phase_id = ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
        p3a.loader = sa.loader
        this_sym = Symbol(stmt_id=1, symbol_id=99, name=LIAN_INTERNAL.THIS)
        reused = p3a.generate_external_symbol_states(frame, 2, 99, this_sym, frame.method_summary_template)
        self.assertEqual(reused, {caller_this_idx})

    def test_entry_context_memo_signature_and_global_reading_callee_bypass(self):
        sa, frame, space = _make_stmt_states(ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        sa.loader = SimpleNamespace(
            is_class_decl=lambda v: v == 42,
            is_method_decl=lambda v: v == 42,
            convert_method_id_to_method_name=lambda v: f'm_{v}',
            get_method_decl_parameters=lambda _mid: MethodDeclParameters(),
            get_method_def_use_summary=lambda _mid: None,
            save_parameter_mapping_p3=lambda _cs, _m: None,
            get_method_summary_instance=lambda _cid: None,
        )
        dst = space.add(Symbol(stmt_id=1, symbol_id=10, name='dst'))
        c_status = StmtStatus(stmt_id=20, defined_symbol=dst, used_symbols=[])
        frame.stmt_id_to_status[20] = c_status
        # 6. entry_context_memo signature distinguishes mutated object field contents
        f_clean = space.add(State(stmt_id=1, state_id=950, data_type=LIAN_INTERNAL.STRING, value="clean"))
        f_taint = space.add(State(stmt_id=1, state_id=951, data_type=LIAN_INTERNAL.STRING, value="taint"))
        obj_a = space.add(State(stmt_id=1, state_id=960, data_type="Obj", fields={"x": {f_clean}}))
        obj_b = space.add(State(stmt_id=2, state_id=960, data_type="Obj", fields={"x": {f_taint}}))
        gs = GlobalStmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS,
            event_manager=EventManager(SimpleNamespace(lang=["python"], event_handlers=[], default_settings="", additional_settings="")),
            loader=sa.loader,
            resolver=Resolver(SimpleNamespace(), EventManager(SimpleNamespace(lang=["python"], event_handlers=[], default_settings="", additional_settings="")), sa.loader),
            compute_frame=frame,
            path_manager=PathManager(),
            caller_unknown_callee_edge={},
            entry_context_memo={},
        )
        self.assertNotEqual(gs._summarize_state_sig(obj_a), gs._summarize_state_sig(obj_b))

        # Global-reading callee must skip entry_context_memo
        frame.frame_stack = ComputeFrameStack().add(frame)
        sa.loader.get_method_def_use_summary = lambda mid: MethodDefUseSummary(method_id=mid, used_external_symbol_ids={555}, this_symbol_id=-1)
        memo = {}
        gs.entry_context_memo = memo
        gs.entry_summary_instances = {}
        gs.entry_last_summary = {}
        args = MethodCallArguments(positional_args=[{Argument(index_in_space=f_clean, state_id=950)}])
        sig_probe = gs._build_call_input_signature(300, args, set())
        memo[sig_probe] = (MethodSummaryInstance(CallSite(10, 1, 300)), None)
        flag = gs.compute_target_method_states(2, SimpleNamespace(operation="call_stmt"), c_status, {}, {300}, space[dst], args)
        self.assertTrue(flag.interruption_flag)

    def test_object_call_state_clears_callee_method_decl_from_defined_states(self):
        sa, frame, space = _make_stmt_states(ANALYSIS_PHASE_ID.PRELIM_SEMANTICS)
        sa.loader = SimpleNamespace(is_method_decl=lambda v: v == 42, is_class_decl=lambda v: False)
        # 7. object_call_state clears callee METHOD_DECL state from defined_symbol.states
        m_decl_idx = space.add(State(stmt_id=1, state_id=970, data_type=LIAN_INTERNAL.METHOD_DECL, value=42))
        recv_idx = space.add(State(stmt_id=1, state_id=971, data_type="Obj", fields={"m": {m_decl_idx}}))
        recv_sym = space.add(Symbol(stmt_id=1, symbol_id=88, name="o", states={recv_idx}))
        ret_sym = space.add(Symbol(stmt_id=3, symbol_id=89, name="ret", states=set()))
        name_sym = space.add(Symbol(stmt_id=3, symbol_id=90, name="m", states={space.add(State(stmt_id=3, value="m", data_type=LIAN_INTERNAL.STRING))}))
        oc_status = StmtStatus(stmt_id=3, defined_symbol=ret_sym, used_symbols=[recv_sym, name_sym])
        frame.stmt_id_to_status[3] = oc_status
        frame.stmt_id_to_callee_info = {3: SimpleNamespace(callee_type="object_call")}
        sa.compute_target_method_states = lambda *_a, **_kw: P2ResultFlag()
        sa.loader.is_method_decl = lambda v: v == 42
        sa.event_manager.options = SimpleNamespace(lang=["python"], event_handlers=[], default_settings="", additional_settings="", debug=False)
        sa.object_call_state(3, SimpleNamespace(stmt_id=3, operation="object_call_stmt", receiver="o", name="m", positional_args=None, named_args=None, packed_named_args=None, packed_positional_args=None, data_type=None), oc_status, {88: {recv_idx}, 90: set()})
        self.assertNotIn(m_decl_idx, space[ret_sym].states)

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
        self.assertEqual(
            set(avail_cache.keys()),
            {"available_state_indexes", "unchanged_state_indexes", "required_state_indexes"},
        )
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

    def test_fuse_cyclic_tangping_widening_terminates(self):
        import time
        from unittest.mock import patch

        analysis, frame, space = _make_stmt_states(ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS)
        dst = space.add(Symbol(stmt_id=1, symbol_id=10, name="dst"))
        status = StmtStatus(stmt_id=1, defined_symbol=dst)
        frame.stmt_id_to_status[1] = status
        stmt = SimpleNamespace(stmt_id=1, operation="assign_stmt")

        # Create cyclic states sharing scalar key with oversized tangping_elements
        nodes = [
            space.add(State(stmt_id=1, state_id=900 + i, data_type="Node", value=None))
            for i in range(8)
        ]
        for i, idx in enumerate(nodes):
            space[idx].tangping_elements = {nodes[(i + j) % len(nodes)] for j in range(6)}
        r0 = space.add(State(stmt_id=1, state_id=950, data_type="Root", tangping_elements=set(nodes[:6])))
        r1 = space.add(State(stmt_id=2, state_id=950, data_type="Root", tangping_elements=set(nodes[2:])))

        with patch.object(config, "MAX_TANGPING_ELEMENTS", 4):
            t0 = time.perf_counter()
            res = analysis.fuse_states_to_one_state({r0, r1}, 1, stmt, status)
            elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.0, f"fuse_states_to_one_state took too long: {elapsed:.2f}s")
        self.assertEqual(len(res), 1)
        fused = space[next(iter(res))]
        self.assertLessEqual(len(fused.tangping_elements), 4)


if __name__ == "__main__":
    unittest.main()
