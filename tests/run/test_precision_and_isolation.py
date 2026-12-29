#!/usr/bin/env python3

import json
import os
import tempfile
import time
import unittest
from ctypes import cdll, c_void_p
from types import SimpleNamespace

import numpy as np
import pandas as pd
import tree_sitter

import tests.run.init_test as init_test

from lian.common_structs import (
    AccessPoint,
    Argument,
    CallPath,
    CallSite,
    ComputeFrame,
    ComputeFrameStack,
    MethodCallArguments,
    MethodDeclParameters,
    MethodSummaryInstance,
    PathManager,
    State,
    StateFlowGraph,
    StmtStatus,
    Symbol,
    SymbolStateSpace,
)
from lian.config import config, lang_config
from lian.config.constants import ACCESS_POINT_KIND, ANALYSIS_PHASE_ID, LIAN_INTERNAL, STATE_TYPE_KIND
from lian.core.global_semantics import P3GlobalSemanticAnalysis
from lian.core.global_stmt_states import GlobalStmtStates
from lian.core.resolver import Resolver
from lian.core.stmt_states import StmtStates
from lian.events.default_event_handlers import this_field_read, this_field_write
from lian.events.event_manager import EventManager
from lian.events.handler_template import EventData
from lian.lang import typescript_parser
from lian.util.data_model import DataModel
from lian.util.loader.basic_loaders import ClassIDToMembersLoader


def _parse_ts(code: str):
    lang = next(item for item in lang_config.LANG_TABLE if item.name == "typescript")
    lib = cdll.LoadLibrary(lang.so_path)
    lang_fn = getattr(lib, "tree_sitter_typescript")
    lang_fn.restype = c_void_p
    parser = tree_sitter.Parser(tree_sitter.Language(lang_fn()))
    tree = parser.parse(code.encode("utf-8"))
    options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
    statements = []
    typescript_parser.Parser(options, SimpleNamespace(original_path="test.ts")).parse_gir(
        tree.root_node, statements
    )
    return statements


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


class TestTypeScriptNoMaxIndexTruncation(unittest.TestCase):
    def test_destructuring_and_sequence_preserve_beyond_10_items(self):
        obj_fields = ", ".join(f"f{i}" for i in range(15))
        arr_items = ", ".join(f"a{i}" for i in range(15))
        for_items = ", ".join(f"k{i}" for i in range(13))
        seq_items = ", ".join(f"x{i}" for i in range(15))
        code = (
            f"const {{ {obj_fields} }} = obj;\n"
            f"const [ {arr_items} ] = arr;\n"
            f"([ {arr_items} ] = arr2);\n"
            f"({{ {obj_fields} }} = obj2);\n"
            f"for (const [ {for_items} ] of list) {{ use(k12); }}\n"
            f"const res = ({seq_items});\n"
        )
        stmts = _parse_ts(code)
        var_names = {s["variable_decl"]["name"] for s in stmts if "variable_decl" in s}
        self.assertIn("f14", var_names)
        self.assertIn("a14", var_names)

        assigns = [s["assign_stmt"] for s in stmts if "assign_stmt" in s]
        res_assign = next(a for a in assigns if a.get("target") == "res")
        self.assertEqual(res_assign["operand"], "x14")

        field_reads = [s["field_read"] for s in stmts if "field_read" in s]
        self.assertTrue(any(fr.get("field") == "f14" and fr.get("receiver_object") == "obj2" for fr in field_reads))
        array_reads = [s["array_read"] for s in stmts if "array_read" in s]
        self.assertTrue(any(ar.get("index") == "14" and ar.get("array") == "arr2" for ar in array_reads))
        whiles = [s["while_stmt"] for s in stmts if "while_stmt" in s]
        self.assertTrue(whiles)
        for_reads = [b["array_read"] for b in whiles[0]["body"] if "array_read" in b]
        self.assertTrue(any(ar.get("target") == "k12" and ar.get("index") == "12" for ar in for_reads))

    def test_parse_object_keeps_dynamic_and_caps_pure_literals(self):
        props = [f"d{i}: foo()" for i in range(15)]
        code = "const o = { " + ", ".join(props) + " };\n"
        stmts = _parse_ts(code)
        writes = [s["array_write"] for s in stmts if "array_write" in s]
        self.assertEqual(len(writes), 15)

        many_literals = [f"k{i}: {i}" for i in range(config.MAX_STATE_FIELDS + 10)]
        many_literals.append("tailDyn: foo()")
        code2 = "const big = { " + ", ".join(many_literals) + " };\n"
        stmts2 = _parse_ts(code2)
        writes2 = [s["array_write"] for s in stmts2 if "array_write" in s]
        self.assertEqual(len(writes2), config.MAX_STATE_FIELDS + 1)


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
        with tempfile.TemporaryDirectory(dir=init_test.TMP_DIR) as tmpdir:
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


class TestLosslessPerfFastPaths(unittest.TestCase):
    def test_datamodel_columnar_dict_construction_matches_pandas(self):
        uniform = [{"a": 1, "b": "x"}, {"a": 2, "b": "y"}]
        pd.testing.assert_frame_equal(
            DataModel(uniform).get_data(), pd.DataFrame(uniform)
        )

        mixed = [{"a": 1}, {"a": 2, "b": "z"}, {"c": 3}]
        pd.testing.assert_frame_equal(
            DataModel(mixed).get_data(), pd.DataFrame(mixed)
        )

        cols = ["b", "a", "extra"]
        pd.testing.assert_frame_equal(
            DataModel(mixed, columns=cols).get_data(),
            pd.DataFrame(mixed, columns=cols),
        )

    def test_state_to_dict_fast_json_matches_json_dumps_byte_for_byte(self):
        s = State(
            stmt_id=10,
            state_id=20,
            value="v",
            data_type="str",
            tangping_elements={np.int64(1), 2},
            fields={"k1": {10, np.int64(20)}, 'q"u\\中': [3], 99: {4}},
            array=[{1, np.int64(2)}, set()],
            access_path=[
                AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="foo", state_id=2),
                AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key='x"y\\中', state_id=3),
            ],
        )
        d = s.to_dict(0, 100)
        self.assertEqual(
            d["tangping_elements"],
            json.dumps([x.item() if hasattr(x, "item") else x for x in s.tangping_elements]),
        )
        self.assertEqual(
            d["fields"],
            json.dumps(s.fields, default=lambda x: x.item() if hasattr(x, "item") else list(x)),
        )
        self.assertEqual(
            d["array"],
            json.dumps(s.array, default=lambda x: x.item() if hasattr(x, "item") else list(x)),
        )
        self.assertEqual(
            d["access_path"],
            json.dumps(s.access_path, default=lambda x: x.to_dict()),
        )

    def test_sfg_row_stmt_serialization_and_gir_str_cache_and_invalidation(self):
        from lian.common_structs import SFGNode
        from lian.config.constants import SFG_NODE_KIND
        from lian.util.loader import StateFlowGraphLoader

        dm = DataModel(
            [
                {
                    "operation": "assign_stmt",
                    "stmt_id": 10,
                    "start_row": np.float64(9.0),
                    "target": 'x"中',
                    "operand": "y",
                    "operator": "",
                    "operand2": None,
                },
                {
                    "operation": "assign_stmt",
                    "stmt_id": 11,
                    "start_row": 5,
                    "target": "a",
                    "operand": "b",
                    "operator": "+",
                    "operand2": "1",
                },
            ]
        )
        sfg_loader = StateFlowGraphLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        for idx in (0, 1):
            row = dm.access(idx)
            node = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=row.stmt_id, name="", stmt=row)
            self.assertIsNotNone(row._gir_str)
            self.assertEqual(node.operation, row._gir_str)
            self.assertEqual(
                sfg_loader._serialize_node(node),
                json.dumps(node.to_tuple(), default=sfg_loader._json_default),
            )
        row0 = dm.access(0)
        row0.target = "mutated_target"
        self.assertIsNone(row0._gir_str)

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

    def test_loader_cache_on_save_isolation_and_feather_fallback(self):
        from lian.util.loader import Loader
        from lian.common_structs import SymbolDefNode

        with tempfile.TemporaryDirectory(prefix="lian_cache_on_save_") as tmp_dir:
            options = SimpleNamespace(workspace=os.path.join(tmp_dir, "ws"))
            for sub in (config.FRONTEND_DIR, config.SEMANTIC_P1_DIR, config.SEMANTIC_P2_DIR, config.SEMANTIC_P3_DIR):
                os.makedirs(os.path.join(options.workspace, sub), exist_ok=True)
            loader = Loader(options)

            sym = SymbolDefNode(index=0, symbol_id=10, stmt_id=1)
            loader.save_method_defined_symbols_p2(101, {10: {sym}})
            # Served from warm decoded_cache on save, copy_on_hit prevents caller mutation aliasing.
            d1 = loader.get_method_defined_symbols_p2(101)
            d1[10].add(SymbolDefNode(index=1, symbol_id=10, stmt_id=2))
            d2 = loader.get_method_defined_symbols_p2(101)
            self.assertEqual(d2[10], {sym})

            loader.release_p1_and_p2_write_only_caches()
            # Drop P2 decoded cache to force reload from Feather bundle.
            loader._defined_symbols_p2_loader.decoded_cache.clean()
            d3 = loader.get_method_defined_symbols_p2(101)
            self.assertEqual(d3[10], {sym})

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

    def test_batch1b_core_semantic_fixes(self):
        from lian.common_structs import (
            CallSite,
            ComputeFrameStack,
            DeferredIndexUpdate,
            MethodDefUseSummary,
            MethodSummaryInstance,
            MethodSummaryTemplate,
            P2ResultFlag,
        )
        from lian.core.prelim_semantics.analyzer import P2PrelimSemanticAnalysis

        # 1. DeferredIndexUpdate distinguishes distinct target sets
        s1, s2 = set(), set()
        d1 = DeferredIndexUpdate(state_index=1, state_symbol_id=2, stmt_id=3, set_to_update=s1)
        d2 = DeferredIndexUpdate(state_index=1, state_symbol_id=2, stmt_id=3, set_to_update=s2)
        self.assertNotEqual(d1, d2)
        self.assertEqual(len({d1, d2}), 2)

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

        # 5. P3 generate_external_symbol_states reuses frame.this_state_set
        p3a = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
        p3a.analysis_phase_id = ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
        p3a.loader = sa.loader
        this_sym = Symbol(stmt_id=1, symbol_id=99, name=LIAN_INTERNAL.THIS)
        reused = p3a.generate_external_symbol_states(frame, 2, 99, this_sym, frame.method_summary_template)
        self.assertEqual(reused, {caller_this_idx})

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


if __name__ == "__main__":
    unittest.main()
