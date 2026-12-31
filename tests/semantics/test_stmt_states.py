#!/usr/bin/env python3

import gc
import os
import tempfile
import unittest
import weakref
from types import SimpleNamespace
from unittest.mock import Mock

import numpy as np

from tests import _bootstrap  # noqa: F401

from lian import common_structs as common_structure
from lian.common_structs import (
    AccessPoint,
    BitVectorManager,
    CallSite,
    ComputeFrame,
    ComputeFrameStack,
    MethodCallArguments,
    MethodDeclParameters,
    MethodSummaryInstance,
    MethodSummaryTemplate,
    P2ResultFlag,
    ParameterMapping,
    State,
    StmtStatus,
    Symbol,
    SymbolStateSpace,
)
from lian.config import config
from lian.config.constants import (
    ANALYSIS_PHASE_ID,
    CONFIG_ITEM_Kind,
    EVENT_KIND,
    JS_PROTOTYPE,
    LIAN_INTERNAL,
    RULE_KIND,
    STATE_TYPE_KIND,
    SYMBOL_OR_STATE,
)
from lian.util.loader import Loader
from lian.config.type_table import determine_constant_type
from lian.core.global_semantics import P3GlobalSemanticAnalysis
from lian.core.global_stmt_states import GlobalStmtStates
from lian.core.prelim_semantics import P2PrelimSemanticAnalysis
from lian.core.resolver import Resolver
from lian.core.stmt_states import StmtStates
from lian.events import event_return as er
from lian.events.default_event_handlers import js_handlers
from lian.events.default_event_handlers.abc_handlers import appstorage_read_and_write
from lian.events.event_manager import EventManager
from lian.events.handler_template import EventData
from lian.externs.extern_rule import Rule
from lian.externs.extern_system import ConfigurationItem, ExternSystem
from lian.externs.modeling import abc_arkui, js_api
from lian.externs.modeling.js_api import js_call, js_then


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


class TestStmtStates(unittest.TestCase):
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

    def test_ignores_missing_field_state_indexes_when_resolving_anything(self):
        analysis = StmtStates.__new__(StmtStates)
        analysis.frame = SimpleNamespace(
            symbol_state_space=common_structure.SymbolStateSpace()
        )
        analysis.resolver = SimpleNamespace(
            resolve_anything_in_summary_generation=Mock()
        )

        analysis.resolve_anything_in_arg_fields(
            {"field": {0}},
            stmt_id=1,
            parameter_symbol_id=2,
            callee_id=3,
            deferred_index_updates=set(),
        )

        analysis.resolver.resolve_anything_in_summary_generation.assert_not_called()

    def test_event_this_field_write_and_p2_result_flag(self):
        class FakeLoader:
            def __init__(self):
                self.saved = {}

            def convert_class_id_to_members(self, cid):
                return self.saved.get(cid, {})

            def save_class_id_to_members(self, cid, data):
                self.saved[cid] = data

        loader = FakeLoader()
        s_fn = State(state_id=0, access_path=["AppStorage", "SetOrCreate(key, value)"])
        s_key = State(state_id=1, access_path=["theme"])
        s_val = State(state_id=2, access_path=["dark"])
        space = [s_fn, s_key, s_val]

        in_data = SimpleNamespace(
            defined_symbol=Symbol(name="res", states=set()),
            frame=SimpleNamespace(loader=loader, symbol_state_space=space),
            args=SimpleNamespace(positional_args=[[SimpleNamespace(index_in_space=1)], [SimpleNamespace(index_in_space=2)]]),
            name_states={0},
        )
        data = EventData(in_data=in_data)
        ret = appstorage_read_and_write(data)
        self.assertIsInstance(data.out_data, P2ResultFlag)
        self.assertEqual(loader.saved[1000086]["theme"], {2})
        self.assertTrue(ret is not None)

    def test_global_stmt_states_summarize_state_sig_ignores_space_index(self):
        space = SymbolStateSpace()
        c0 = space.add(State(stmt_id=1, state_id=77, value="obj", fields={"x": {99}}))
        c1 = space.add(State(stmt_id=2, state_id=77, value="obj", fields={"x": {99}}))
        gss = GlobalStmtStates.__new__(GlobalStmtStates)
        gss.frame = SimpleNamespace(symbol_state_space=space)
        self.assertEqual(gss._summarize_state_sig(c0), gss._summarize_state_sig(c1))

    def test_resolve_symbol_states_stops_at_immediate_caller_this(self):
        resolver = Resolver.__new__(Resolver)
        resolver.get_this_state = lambda caller_frame, out_set: out_set.add(caller_frame.this_idx)
        resolver.get_state_from_path = lambda space, access_path, source_state_indexes: set(source_state_indexes)

        meta_frame = SimpleNamespace(is_meta_frame=True, stmt_worklist=[1])
        grandparent_frame = SimpleNamespace(is_meta_frame=False, stmt_worklist=[1], this_idx=10)
        caller_frame = SimpleNamespace(is_meta_frame=False, stmt_worklist=[1], this_idx=20)
        callee_frame = SimpleNamespace(
            is_meta_frame=False,
            stmt_worklist=[1],
            symbol_state_space=SymbolStateSpace(),
            method_def_use_summary=None,
        )
        frame_stack = [meta_frame, grandparent_frame, caller_frame, callee_frame]
        this_state = State(stmt_id=1, source_symbol_id=99, data_type=LIAN_INTERNAL.THIS, access_path=[])
        resolved = resolver.resolve_symbol_states(this_state, frame_stack, callee_frame, 1, None, None)
        self.assertEqual(resolved, {20})

    def test_collect_external_symbol_states_preserves_existing_state_ids(self):
        space = SymbolStateSpace()
        existing_idx = space.add(State(stmt_id=1, state_id=111, value="existing"))
        key_idx = space.add(
            State(
                stmt_id=2,
                state_id=222,
                data_type="var",
                state_type=STATE_TYPE_KIND.ANYTHING,
                symbol_or_state=SYMBOL_OR_STATE.EXTERNAL_KEY_STATE,
            )
        )
        old_len = len(space)
        analysis = P3GlobalSemanticAnalysis.__new__(P3GlobalSemanticAnalysis)
        analysis.resolver = SimpleNamespace(
            resolve_symbol_states=lambda *a, **kw: {
                existing_idx,
                space.add(State(stmt_id=2, state_id=999, value="fresh")),
            }
        )
        status = StmtStatus(stmt_id=2, defined_states=set())
        frame = SimpleNamespace(
            is_first_round={2: True},
            stmt_id_to_status={2: status},
            symbol_state_space=space,
            frame_stack=[],
            method_summary_instance=SimpleNamespace(resolver_result={}),
        )
        stmt = SimpleNamespace(stmt_id=2, operation="assign_stmt")
        res = analysis.collect_external_symbol_states(frame, 2, stmt, 1, None, {key_idx})
        self.assertEqual(space[existing_idx].state_id, 111)
        new_idx = next(idx for idx in res if idx >= old_len)
        self.assertEqual(space[new_idx].state_id, 222)

    def test_global_stmt_states_forwards_analyzed_method_list(self):
        stub_frame = SimpleNamespace(
            frame_stack=None,
            unit_id=1,
            lang="python",
            state_flow_graph=None,
            loader=None,
            get_context=lambda: (),
        )
        gss = GlobalStmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS,
            event_manager=None,
            loader=None,
            resolver=None,
            compute_frame=stub_frame,
            path_manager=None,
            caller_unknown_callee_edge={},
            analyzed_method_list={100320},
        )
        self.assertEqual(gss.analyzed_method_list, {100320})

    def test_extern_system_code_rule_delegates_without_infinite_interruption(self):
        extern_sys = ExternSystem(SimpleNamespace(debug=False), None, None)
        model_calls = []
        extern_sys.install_rule(
            Rule(kind=RULE_KIND.CODE, lang="python", method_name="append", mock_id=100320)
        )
        extern_sys.install_rule(
            Rule(
                kind=RULE_KIND.MODEL,
                lang="python",
                method_name="append",
                model_method=lambda d: model_calls.append(d.in_data.stmt_id),
            )
        )

        space = SymbolStateSpace()
        callee_idx = space.add(State(stmt_id=1, access_path=[AccessPoint(key="append")]))
        call_records = []
        flags = [P2ResultFlag(interruption_flag=True), P2ResultFlag(interruption_flag=False)]

        def fake_compute_target(stmt_id, stmt, status, in_states, callee_ids, defined_symbol, args):
            call_records.append(set(callee_ids))
            return flags.pop(0)

        event = EventData(
            lang="python",
            in_data={
                "frame": SimpleNamespace(symbol_state_space=space),
                "unsolved_callee_states": {callee_idx},
                "stmt_id": 42,
                "stmt": SimpleNamespace(stmt_id=42),
                "status": StmtStatus(stmt_id=42),
                "in_states": set(),
                "defined_symbol": Symbol(stmt_id=42, symbol_id=42, name="dst"),
                "args": None,
                "p2result_flag": P2ResultFlag(),
                "state_analysis": SimpleNamespace(compute_target_method_states=fake_compute_target),
            },
        )

        ret1 = extern_sys.handle(event)
        self.assertEqual(ret1, er.EventHandlerReturnKind.INTERRUPTION_CALL)
        self.assertTrue(event.out_data.interruption_flag)
        self.assertEqual(call_records, [{100320}])
        self.assertEqual(model_calls, [])

        ret2 = extern_sys.handle(event)
        self.assertEqual(ret2, er.EventHandlerReturnKind.SUCCESS)
        self.assertFalse(event.out_data.interruption_flag)
        self.assertEqual(call_records, [{100320}, {100320}])
        self.assertEqual(model_calls, [42])

    def test_extern_system_noop_model_returns_unprocessed(self):
        # 6. ExternSystem returns unprocessed when MODEL returns None with no side effects
        noop_rule = Rule(method_name="noop_fn", model_method=lambda data: None)
        noop_rule.kind = RULE_KIND.MODEL
        es = ExternSystem(SimpleNamespace(extern_path=None), SimpleNamespace(), SimpleNamespace())
        es.lang_to_externs = {"python": {"noop_fn": [noop_rule]}}
        es_space = SymbolStateSpace()
        callee_idx = es_space.add(State(stmt_id=1, access_path=[AccessPoint(key="noop_fn")]))
        es_event = EventData(
            lang="python",
            in_data={
                "frame": SimpleNamespace(symbol_state_space=es_space),
                "unsolved_callee_states": {callee_idx},
                "stmt_id": 9,
                "stmt": SimpleNamespace(stmt_id=9),
                "status": StmtStatus(stmt_id=9),
                "in_states": set(),
                "defined_symbol": Symbol(stmt_id=9, symbol_id=9, name="out"),
                "args": None,
                "p2result_flag": P2ResultFlag(),
                "state_analysis": SimpleNamespace(),
            },
        )
        self.assertTrue(er.is_event_unprocessed(es.handle(es_event)))

    def test_js_handlers_preserve_existing_fields(self):
        # 7. js_handlers preserve existing fields on method_state and defined_state
        js_space = SymbolStateSpace()
        m_idx = js_space.add(State(stmt_id=1, value=100, fields={"existing_field": {77}}))
        d_idx = js_space.add(State(stmt_id=2, value=100, fields={"keep_method": {88}}))
        js_frame = SimpleNamespace(
            symbol_state_space=js_space,
            loader=SimpleNamespace(is_method_decl=lambda sid: True, is_class_decl=lambda sid: False),
        )
        js_handlers.method_decl_prototype(EventData(lang="javascript", in_data={
            "stmt_id": 1, "symbol_id": 100, "frame": js_frame, "external_state_index": m_idx,
        }))
        self.assertIn("existing_field", js_space[m_idx].fields)
        self.assertIn(JS_PROTOTYPE.PROTOTYPE, js_space[m_idx].fields)
        js_handlers.new_object_proto(EventData(lang="javascript", in_data={
            "frame": js_frame, "defined_states": {d_idx}, "type_states": {m_idx},
        }))
        self.assertIn("keep_method", js_space[d_idx].fields)
        self.assertIn(JS_PROTOTYPE.PROTO, js_space[d_idx].fields)

    def test_event_manager_has_handlers_fast_path_and_invalidation(self):
        # 1. EventManager.has_handlers fast-path & cache invalidation
        em = EventManager(SimpleNamespace(event_handlers=[], debug=False))
        self.assertFalse(em.has_handlers(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, "python"))
        self.assertFalse(em.has_handlers(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, "go"))
        em.register(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, lambda d: None, langs=["python"])
        self.assertTrue(em.has_handlers(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, "python"))
        self.assertFalse(em.has_handlers(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, "java"))
        em.register(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, lambda d: None, langs=[config.ANY_LANG])
        self.assertTrue(em.has_handlers(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, "go"))

    def test_abc_arkui_state_is_space_scoped_without_global_leaks(self):
        # 3. abc_arkui: no module globals, isolated spaces, and no GC leak
        for name in (
            "_NAVIGATION_PAYLOADS_BY_SPACE",
            "_COMPONENT_NAME_BY_CALLBACK_METHOD",
            "_LAZY_ITEMS_BY_LIFECYCLE",
        ):
            self.assertFalse(hasattr(abc_arkui, name), f"{name} should be removed")

        class _WeakSpace(SymbolStateSpace):
            pass

        s1 = _WeakSpace()
        s2 = _WeakSpace()
        ref1 = weakref.ref(s1)
        f1 = SimpleNamespace(symbol_state_space=s1, frame_stack=None, method_id=1)
        f2 = SimpleNamespace(symbol_state_space=s2, frame_stack=None, method_id=1)
        abc_arkui._arkui_bucket(f1, "_arkui_component_name_by_callback", dict)[1] = "PageA"
        setattr(abc_arkui._arkui_state_owner(f1), "_arkui_navigation_payloads", {7})
        self.assertIsNone(getattr(abc_arkui._arkui_state_owner(f2), "_arkui_component_name_by_callback", None))
        self.assertIsNone(getattr(abc_arkui._arkui_state_owner(f2), "_arkui_navigation_payloads", None))
        del f1, s1
        gc.collect()
        self.assertIsNone(ref1())

    def test_extern_system_declarative_this_arg_return_and_unset_rules(self):
        # 4. ExternSystem.exec_configuration_rule: %arg0 -> %this (object_call_stmt), %this -> %return, unset=True
        es = ExternSystem(SimpleNamespace(debug=False), SimpleNamespace(), SimpleNamespace())
        r_space = SymbolStateSpace()
        recv_sym_idx = r_space.add(Symbol(stmt_id=1, symbol_id=1, name="obj"))
        field_sym_idx = r_space.add(Symbol(stmt_id=1, symbol_id=2, name="push"))
        arg0_sym_idx = r_space.add(Symbol(stmt_id=1, symbol_id=3, name="tainted"))
        ret_sym_idx = r_space.add(Symbol(stmt_id=1, symbol_id=4, name="ret"))
        recv_st_idx = r_space.add(State(stmt_id=1, state_id=10, value="arr"))
        taint_st_idx = r_space.add(State(stmt_id=1, state_id=20, value="secret"))
        r_space[recv_sym_idx].states = {recv_st_idx}
        r_space[arg0_sym_idx].states = {taint_st_idx}

        state_map = {recv_sym_idx: {recv_st_idx}, field_sym_idx: set(), arg0_sym_idx: {taint_st_idx}}
        class _FakeSA:
            def read_used_states(self, sym_idx, _in_states):
                return set(state_map.get(sym_idx, ()))
            def create_copy_of_state_and_add_space(self, st_status, st_id, src_idx, stmt):
                orig = r_space[src_idx]
                return r_space.add(State(stmt_id=st_id, state_id=orig.state_id, value=orig.value, tangping_elements=set(orig.tangping_elements)))
            def create_state_and_add_space(self, st_status, st_id, source_symbol_id=-1):
                return r_space.add(State(stmt_id=st_id, state_id=999, source_symbol_id=source_symbol_id, value="clean"))

        fake_sa = _FakeSA()
        r_status = StmtStatus(stmt_id=5, defined_symbol=ret_sym_idx, used_symbols=[recv_sym_idx, field_sym_idx, arg0_sym_idx])
        r_frame = SimpleNamespace(symbol_state_space=r_space)
        ev = EventData(
            "python",
            EVENT_KIND.P2STATE_EXTERN_CALLEE,
            SimpleNamespace(
                stmt_id=5,
                stmt=SimpleNamespace(operation="object_call_stmt"),
                status=r_status,
                frame=r_frame,
                in_states={},
                state_analysis=fake_sa,
                defined_symbol=r_space[ret_sym_idx],
                unsolved_callee_states=set(),
                resolver=SimpleNamespace(),
            ),
        )
        # %arg0 -> %this
        push_rule = Rule(
            kind=RULE_KIND.RULE,
            method_name="push",
            src=[ConfigurationItem(kind=CONFIG_ITEM_Kind.ARG, arg_pos=0)],
            dst=[ConfigurationItem(kind=CONFIG_ITEM_Kind.THIS)],
        )
        es.exec_configuration_rule(push_rule, ev)
        self.assertTrue(r_status.defined_states)
        new_recv_idx = max(r_status.defined_states)
        self.assertIn(taint_st_idx, r_space[new_recv_idx].tangping_elements)

        # %this -> %return reads propagated tangping_elements back out
        state_map[recv_sym_idx] = {new_recv_idx}
        pop_rule = Rule(
            kind=RULE_KIND.RULE,
            method_name="pop",
            src=[ConfigurationItem(kind=CONFIG_ITEM_Kind.THIS)],
            dst=[ConfigurationItem(kind=CONFIG_ITEM_Kind.RETURN)],
        )
        es.exec_configuration_rule(pop_rule, ev)
        self.assertIn(taint_st_idx, r_space[ret_sym_idx].states)

        # unset=True produces a fresh clean state on %return
        sanitize_rule = Rule(
            kind=RULE_KIND.RULE,
            method_name="escape",
            src=[],
            dst=[ConfigurationItem(kind=CONFIG_ITEM_Kind.RETURN)],
            unset=True,
        )
        es.exec_configuration_rule(sanitize_rule, ev)
        self.assertEqual(len(r_space[ret_sym_idx].states), 1)
        clean_idx = next(iter(r_space[ret_sym_idx].states))
        self.assertNotEqual(clean_idx, taint_st_idx)
        self.assertEqual(r_space[clean_idx].value, "clean")

    def test_extern_system_unset_rule_with_empty_dst_defaults_to_return(self):
        # 2. ExternSystem.parse_configuration_rule: unset=true with empty dst defaults to %return
        es = ExternSystem(SimpleNamespace(debug=False), SimpleNamespace(), SimpleNamespace())
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
            tf.write(
                "lang: python\n"
                "rules:\n"
                "  - name: sanitize\n"
                "    unset: true\n"
            )
            rule_path = tf.name
        try:
            rules = es.parse_configuration_rule(rule_path)
            self.assertEqual(len(rules), 1)
            self.assertTrue(rules[0].unset)
            self.assertEqual([d.kind for d in rules[0].dst], [CONFIG_ITEM_Kind.RETURN])
        finally:
            os.unlink(rule_path)

    def test_determine_constant_type_accepts_tuple(self):
        self.assertEqual(determine_constant_type(("struct", "ndpi")), LIAN_INTERNAL.STRING)
        self.assertEqual(determine_constant_type((1, 2)), LIAN_INTERNAL.STRING)
        self.assertEqual(determine_constant_type("12"), LIAN_INTERNAL.INT)
        self.assertEqual(determine_constant_type("1.5"), LIAN_INTERNAL.FLOAT)
        self.assertEqual(determine_constant_type('"ndpi"'), LIAN_INTERNAL.STRING)
        self.assertIsNone(determine_constant_type(""))

    def test_unresolved_call_with_empty_used_symbols(self):
        analysis = StmtStates.__new__(StmtStates)
        analysis.frame = SimpleNamespace(method_id=1)
        status = StmtStatus(stmt_id=1, used_symbols=[])
        stmt = SimpleNamespace(operation="call_stmt")
        result = analysis.compute_target_method_states(
            1, stmt, status, set(), set(), None, None
        )
        self.assertIsInstance(result, P2ResultFlag)
        self.assertFalse(result.interruption_flag)

    def test_js_call_does_not_index_popped_used_symbols(self):
        analysis = StmtStates.__new__(StmtStates)
        analysis.frame = SimpleNamespace(method_id=1)
        analysis.read_used_states = lambda *args, **kwargs: set()
        status = StmtStatus(stmt_id=1, used_symbols=[0])
        data = EventData("javascript", 0, {
            "stmt_id": 1,
            "stmt": SimpleNamespace(operation="call_stmt"),
            "status": status,
            "in_states": set(),
            "defined_symbol": SimpleNamespace(),
            "resolver": SimpleNamespace(),
            "frame": SimpleNamespace(symbol_state_space=[SimpleNamespace()]),
            "state_analysis": analysis,
            "args": SimpleNamespace(),
            "unsolved_callee_states": [],
        })
        result = js_call(data)
        self.assertIsInstance(result, P2ResultFlag)
        self.assertEqual(status.used_symbols, [0])

    def test_js_then_skips_short_access_path(self):
        seen = {}

        class Analysis:
            def read_used_states(self, *args, **kwargs):
                return set()

            def compute_target_method_states(self, *args, **kwargs):
                seen["called"] = True
                return "ok"

        class Resolver:
            def collect_newest_states_by_state_ids(self, frame, status, state_ids):
                seen["state_ids"] = state_ids
                return []

        short = SimpleNamespace(access_path=[SimpleNamespace(state_id=1)])
        receiver = SimpleNamespace(state_id=9)
        long = SimpleNamespace(access_path=[
            SimpleNamespace(state_id=3),
            receiver,
            SimpleNamespace(state_id=4),
        ])
        frame = SimpleNamespace(
            symbol_state_space=[SimpleNamespace(name="then"), short, long],
            state_bit_vector_manager=SimpleNamespace(explain=lambda bits: None),
        )
        status = StmtStatus(stmt_id=1, used_symbols=[0])
        data = EventData("javascript", 0, {
            "stmt_id": 1,
            "stmt": SimpleNamespace(operation="object_call_stmt"),
            "status": status,
            "in_states": set(),
            "defined_symbol": SimpleNamespace(),
            "resolver": Resolver(),
            "frame": frame,
            "state_analysis": Analysis(),
            "args": SimpleNamespace(positional_args=[]),
            "unsolved_callee_states": [1, 2],
        })
        js_then(data)
        self.assertTrue(seen.get("called"))
        self.assertEqual(seen.get("state_ids"), {9})

    def test_js_then_and_loader_header_ignore_non_int_method_id(self):
        seen = []

        class Analysis:
            def read_used_states(self, *args, **kwargs):
                return set()

            def compute_target_method_states(self, stmt_id, stmt, status, in_states, callee_ids, *args):
                seen.append(set(callee_ids))
                return "ok"

        frame = SimpleNamespace(
            symbol_state_space=[
                SimpleNamespace(name="then"),
                SimpleNamespace(data_type=LIAN_INTERNAL.METHOD_DECL, value="42"),
                SimpleNamespace(data_type=LIAN_INTERNAL.METHOD_DECL, value="not_a_num"),
                SimpleNamespace(data_type=LIAN_INTERNAL.METHOD_DECL, value=None),
            ],
            state_bit_vector_manager=SimpleNamespace(explain=lambda bits: None),
        )
        args = SimpleNamespace(positional_args=[
            [SimpleNamespace(index_in_space=1), SimpleNamespace(index_in_space=2), SimpleNamespace(index_in_space=3)]
        ])
        data = EventData("javascript", 0, {
            "stmt_id": 1,
            "stmt": SimpleNamespace(operation="object_call_stmt"),
            "status": StmtStatus(stmt_id=1, used_symbols=[0]),
            "in_states": set(),
            "defined_symbol": SimpleNamespace(),
            "resolver": SimpleNamespace(),
            "frame": frame,
            "state_analysis": Analysis(),
            "args": args,
            "unsolved_callee_states": [],
        })
        js_then(data)
        self.assertEqual(seen, [{42}])

        loader = Loader.__new__(Loader)
        self.assertEqual(loader.get_method_header("bad_id"), (None, None))
        self.assertEqual(loader.get_method_header(True), (None, None))
        self.assertEqual(loader.get_method_header(np.int64(0)), (None, None))

    def test_recover_callee_name_handles_state_and_non_symbol(self):
        from lian.common_structs import AccessPoint
        from lian.config.constants import ACCESS_POINT_KIND

        event_manager = EventManager(SimpleNamespace(event_handlers=[]))
        resolver = Resolver(SimpleNamespace(), event_manager, SimpleNamespace())
        space = SymbolStateSpace()
        state_with_ap = space.add(
            State(
                stmt_id=1,
                access_path=[AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="fn", state_id=1)],
            )
        )
        state_with_val = space.add(State(stmt_id=2, value="myHelper"))
        empty_state = space.add(State(stmt_id=3, value=""))

        call_stmt = SimpleNamespace(operation="call_stmt", receiver_object="", field="")
        self.assertEqual(
            resolver.recover_callee_name(call_stmt, StmtStatus(stmt_id=10, used_symbols=[state_with_ap]), space),
            "fn",
        )
        self.assertEqual(
            resolver.recover_callee_name(call_stmt, StmtStatus(stmt_id=11, used_symbols=[state_with_val]), space),
            "myHelper",
        )
        self.assertEqual(
            resolver.recover_callee_name(call_stmt, StmtStatus(stmt_id=12, used_symbols=[empty_state]), space),
            "None",
        )
        self.assertEqual(
            resolver.recover_callee_name(call_stmt, StmtStatus(stmt_id=13, used_symbols=[999999]), space),
            "None",
        )

    def test_global_stmt_states_guards_missing_param_and_non_symbol_callee(self):
        from lian.common_structs import CallPath, MethodCallArguments, MethodDeclParameters, PathManager
        from lian.core.global_stmt_states import GlobalStmtStates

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
            lang="javascript",
            state_flow_graph=None,
            frame_stack=ComputeFrameStack(),
            method_summary_template=None,
            method_summary_instance=None,
            params_list=[SimpleNamespace(parameter_symbol_id=1, arg_index_in_space=0)],
            call_path=CallPath(),
            content_already_analyzed={},
            call_site_analyze_counter={},
            context_analyze_counter={},
            get_context=lambda: None,
        )
        event_manager = EventManager(SimpleNamespace(event_handlers=[]))
        loader = SimpleNamespace(
            get_method_parameters=lambda *_: [],
            get_method_decl_parameters=lambda *_: MethodDeclParameters(),
            get_parameter_mapping=lambda *_: [],
            save_parameter_mapping_p3=lambda *_: None,
        )
        gss = GlobalStmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS,
            event_manager=event_manager,
            loader=loader,
            resolver=Resolver(SimpleNamespace(), event_manager, loader),
            compute_frame=frame,
            path_manager=PathManager(),
            caller_unknown_callee_edge={},
            complete_graph=False,
        )

        # defined_symbol=-1 resolves to None in SymbolStateSpace
        res_param = gss.parameter_decl_stmt_state(10, SimpleNamespace(operation="parameter_decl"), StmtStatus(stmt_id=10, defined_symbol=-1), {})
        self.assertIsInstance(res_param, P2ResultFlag)

        # used_symbols empty or pointing to a State during callee interruption does not crash
        st_idx = space.add(State(stmt_id=1, value="fn"))
        stmt = SimpleNamespace(operation="call_stmt", receiver_object="", field="")
        args = MethodCallArguments([], [])
        res_empty = gss.compute_target_method_states(20, stmt, StmtStatus(stmt_id=20, used_symbols=[]), {}, {99}, None, args)
        self.assertTrue(res_empty.interruption_flag)
        res_state = gss.compute_target_method_states(21, stmt, StmtStatus(stmt_id=21, used_symbols=[st_idx]), {}, {100}, None, args)
        self.assertTrue(res_state.interruption_flag)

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

    def test_non_array_object_numeric_subscript_routes_to_fields_and_preserves_array(self):
        def _make_full_stmt_states():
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

        for obj_dt in (LIAN_INTERNAL.OBJECT, LIAN_INTERNAL.RECORD):
            space, _, analysis = _make_full_stmt_states()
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
        space, frame, analysis = _make_full_stmt_states()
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


class TestBatch2SemanticsAndExternFixes(unittest.TestCase):
    def test_object_call_stmt_state_empty_receiver_with_extra_method_decl_does_not_crash(self):
        space = SymbolStateSpace()
        em = EventManager(SimpleNamespace(extern_system=None, event_handlers=[], debug=False))
        method_decl_idx = space.add(
            State(stmt_id=1, state_id=50, data_type=LIAN_INTERNAL.METHOD_DECL, value="999")
        )
        recv_sym_idx = space.add(Symbol(stmt_id=1, symbol_id=10, name="obj", states=set()))
        field_sym_idx = space.add(Symbol(stmt_id=2, symbol_id=12, name="f", states=set()))
        ret_sym_idx = space.add(Symbol(stmt_id=2, symbol_id=11, name="ret", states=set()))
        captured = {}

        def _inject_method(data):
            data.in_data.defined_symbol.states.add(method_decl_idx)
            return er.EventHandlerReturnKind.SUCCESS

        em.register(event=EVENT_KIND.P2STATE_FIELD_READ_AFTER, handler=_inject_method, langs=[config.ANY_LANG])

        analysis = StmtStates.__new__(StmtStates)
        analysis.lang = "python"
        analysis.event_manager = em
        analysis.extern_system = SimpleNamespace(
            handle_rule=lambda *a, **kw: None,
            is_rule_matched=lambda *a, **kw: False,
            exec_rule=lambda *a, **kw: None,
        )
        analysis.sfg = SimpleNamespace(add_edge=lambda *a, **kw: None)
        analysis.analysis_phase_id = ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        analysis.complete_graph = False
        analysis.used_symbol_id_to_indexes = {}
        analysis.context = None
        analysis.resolver = SimpleNamespace(
            collect_newest_states_by_state_ids=lambda *a, **kw: set(),
            resolve_field_read=lambda *a, **kw: set(),
        )
        analysis.loader = SimpleNamespace(
            is_class_decl=lambda _id: False,
            is_method_decl=lambda _id: True,
            convert_method_id_to_method_name=lambda _id: "m",
            get_method_def_use_summary=lambda _id: None,
            get_method_header=lambda _id: None,
        )
        frame = SimpleNamespace(
            symbol_state_space=space,
            stmt_counters={2: config.FIRST_ROUND},
            stmt_id_to_status={},
            stmt_id_to_callee_info={2: SimpleNamespace(callee_type=0)},
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
            method_id=1,
            call_site=None,
            loader=analysis.loader,
            stmt_id_to_callee_info_cache={},
        )
        analysis.frame = frame
        analysis.trigger_extern_callee = lambda *a, **kw: P2ResultFlag()
        analysis.is_abstract_method = lambda _ids: False
        analysis.prepare_args = lambda *a, **kw: MethodCallArguments([], [])
        analysis._dedup_state_indexes_by_state_id = lambda s, *a, **kw: set(s)
        analysis.compute_target_method_states = lambda sid, st, stat, ins, m_ids, def_sym, args, this_s: (
            captured.update({"callee_method_ids": set(m_ids), "this_state_set": set(this_s)}) or P2ResultFlag()
        )
        analysis.get_callee_methods = lambda *a, **kw: P2ResultFlag()

        status = StmtStatus(stmt_id=2, defined_symbol=ret_sym_idx, used_symbols=[recv_sym_idx, field_sym_idx])
        frame.stmt_id_to_status[2] = status
        stmt = SimpleNamespace(stmt_id=2, operation="object_call_stmt", receiver="obj", name="f", positional_args=[])
        res = analysis.object_call_state(2, stmt, status, {10: set(), 12: set()})
        self.assertIsNotNone(res)
        self.assertEqual(captured.get("callee_method_ids"), {999})
        self.assertEqual(captured.get("this_state_set"), set())

    def test_extern_unset_clears_even_when_src_present(self):
        space = SymbolStateSpace()
        dirty_idx = space.add(State(stmt_id=1, state_id=10, value="tainted"))
        this_idx = space.add(
            State(
                stmt_id=1,
                state_id=20,
                fields={"f": {dirty_idx}},
                array=[[dirty_idx]],
                tangping_elements={dirty_idx},
            )
        )
        arg_sym_idx = space.add(Symbol(stmt_id=1, symbol_id=1, name="x", states={dirty_idx}))
        ret_sym_idx = space.add(Symbol(stmt_id=2, symbol_id=2, name="out", states=set()))
        status = StmtStatus(stmt_id=2, defined_symbol=ret_sym_idx, used_symbols=[space.add(Symbol(stmt_id=2, symbol_id=0, name="fn")), arg_sym_idx])
        frame = SimpleNamespace(symbol_state_space=space, stmt_id_to_status={2: status})

        next_id = [100]

        class _FakeSA:
            def read_used_states(self, symbol_index, in_states):
                sym = space[symbol_index]
                return set(sym.states) if isinstance(sym, Symbol) else set()

            def create_state_and_add_space(self, _status, stmt_id, source_symbol_id=-1):
                next_id[0] += 1
                return space.add(State(stmt_id=stmt_id, state_id=next_id[0], source_symbol_id=source_symbol_id))

            def create_copy_of_state_and_add_space(self, _status, stmt_id, state_index, _stmt):
                old = space[state_index]
                next_id[0] += 1
                return space.add(
                    State(
                        stmt_id=stmt_id,
                        state_id=next_id[0],
                        fields={k: set(v) for k, v in old.fields.items()},
                        array=[list(a) for a in old.array],
                        tangping_elements=set(old.tangping_elements),
                    )
                )

        ext = ExternSystem.__new__(ExternSystem)
        ext.rule_manager = SimpleNamespace()
        rule = Rule(
            kind=RULE_KIND.RULE,
            lang="python",
            method_name="sanitize",
            src=[ConfigurationItem(kind=CONFIG_ITEM_Kind.ARG, arg_pos=0)],
            dst=[
                ConfigurationItem(kind=CONFIG_ITEM_Kind.RETURN),
                ConfigurationItem(kind=CONFIG_ITEM_Kind.ARG, arg_pos=0),
                ConfigurationItem(kind=CONFIG_ITEM_Kind.THIS),
            ],
            unset=True,
        )
        ext._collect_this_states = lambda _in_data: {this_idx}
        in_data = SimpleNamespace(
            frame=frame,
            state_analysis=_FakeSA(),
            stmt_id=2,
            stmt=SimpleNamespace(operation="call_stmt"),
            status=status,
            defined_symbol=space[ret_sym_idx],
            args=MethodCallArguments([arg_sym_idx], []),
            in_states={1: {dirty_idx}},
            receiver_states={this_idx},
        )
        ext.exec_configuration_rule(rule, SimpleNamespace(in_data=in_data))
        self.assertNotIn(dirty_idx, space[ret_sym_idx].states)
        self.assertNotIn(dirty_idx, space[arg_sym_idx].states)
        new_this_candidates = [space[i] for i in status.defined_states if isinstance(space[i], State) and space[i].state_id > 100 and space[i].source_symbol_id == -1]
        self.assertTrue(new_this_candidates)
        for st in new_this_candidates:
            self.assertEqual(st.fields, {})
            self.assertEqual(st.array, [])
            self.assertEqual(st.tangping_elements, set())

    def test_recursive_field_merge_skips_covered_and_bounds_cycles(self):
        from lian.common_structs import AccessPoint
        from lian.config import config

        space = SymbolStateSpace()
        # (a) P3 covered-fields fast path does not clone
        child_idx = space.add(State(stmt_id=1, state_id=201))
        arg_idx = space.add(State(stmt_id=1, state_id=200, fields={"f": {child_idx}}))
        sum_idx = space.add(State(stmt_id=2, state_id=200, fields={"f": {child_idx}}))

        # (b) Cyclic struct A.next -> B, B.next -> A terminates cleanly
        a_idx = space.add(State(stmt_id=3, state_id=300))
        b_idx = space.add(State(stmt_id=4, state_id=301))
        c_idx = space.add(State(stmt_id=5, state_id=302))
        d_idx = space.add(State(stmt_id=6, state_id=303))
        space[a_idx].fields["next"] = {b_idx}
        space[b_idx].fields["next"] = {a_idx}
        space[c_idx].fields["next"] = {d_idx}
        space[d_idx].fields["next"] = {c_idx}

        frame = SimpleNamespace(
            symbol_state_space=space,
            stmt_id_to_status={},
            defined_states={},
            all_state_defs=set(),
            state_bit_vector_manager=BitVectorManager(),
            state_flow_graph=None,
            frame_stack=ComputeFrameStack(),
            method_id=1,
            unit_id=1,
            lang="c",
            get_context=lambda: None,
        )
        event_manager = EventManager(SimpleNamespace(event_handlers=[]))
        loader = SimpleNamespace()
        sa = StmtStates(
            analysis_phase_id=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS,
            event_manager=event_manager,
            loader=loader,
            resolver=Resolver(SimpleNamespace(), event_manager, loader),
            compute_frame=frame,
            call_graph=None,
        )
        status = StmtStatus(stmt_id=10)

        before_len = len(space)
        covered_res = sa.recursively_collect_children_fields(
            10, SimpleNamespace(operation="call_stmt"), status,
            {sum_idx}, {arg_idx}, -1, [AccessPoint(key="x")],
        )
        self.assertEqual(covered_res, {arg_idx})
        self.assertEqual(len(space), before_len)

        cyc_res = sa.recursively_collect_children_fields(
            11, SimpleNamespace(operation="call_stmt"), status,
            {c_idx}, {a_idx}, -1, [AccessPoint(key="node")],
        )
        self.assertTrue(cyc_res)
        self.assertLessEqual(len(space) - before_len, 2 * config.MAX_FIELD_MERGE_DEPTH + 10)

    def test_batched_retrieve_latest_states_and_ras_no_copy_fast_path(self):
        from lian.common_structs import AccessPoint, StateDefNode
        from lian.config.constants import STATE_TYPE_KIND

        space = SymbolStateSpace()
        # unchanged_idx has no newer def; old_idx has newer_idx with same state_id=401
        unchanged_idx = space.add(State(stmt_id=1, state_id=400, value="u"))
        old_idx = space.add(State(stmt_id=2, state_id=401, value="old"))
        newer_idx = space.add(State(stmt_id=3, state_id=401, value="new"))
        def_new = StateDefNode(index=newer_idx, state_id=401, stmt_id=3)
        frame = SimpleNamespace(
            symbol_state_space=space,
            defined_states={401: {def_new}},
        )
        resolver = Resolver(SimpleNamespace(), EventManager(SimpleNamespace(event_handlers=[])), SimpleNamespace())
        old_to_new = {}
        unchanged = set()
        required = set()
        res = resolver.retrieve_latest_states(
            frame, 4, space, {unchanged_idx, old_idx}, {def_new}, old_to_new,
            unchanged_state_indexes=unchanged, required_state_indexes=required,
        )
        self.assertEqual(res, {unchanged_idx, newer_idx})
        self.assertIn(unchanged_idx, unchanged)
        self.assertIn(old_idx, required)

        # resolve_anything_with_same_src_symbol_in_summary_generation avoids copy when no child is ANYTHING
        leaf_idx = space.add(State(stmt_id=5, state_id=500, state_type=STATE_TYPE_KIND.REGULAR, value="ok"))
        parent_idx = space.add(State(
            stmt_id=6, state_id=501, state_type=STATE_TYPE_KIND.ANYTHING,
            source_symbol_id=99, fields={"f": {leaf_idx}},
            access_path=[AccessPoint(key="p"), AccessPoint(key="f")],
        ))
        resolver.reset_ras_result_cache()
        before_len = len(space)
        out_idx = resolver.resolve_anything_with_same_src_symbol_in_summary_generation(
            parent_idx, frame, 7, callee_id=2, parameter_symbol_id=99
        )
        self.assertEqual(out_idx, parent_idx)
        self.assertEqual(len(space), before_len)

    def test_adjust_index_of_status_space_shifts_without_mutating_source(self):
        from lian.common_structs import StateDefNode, StmtStatus, SymbolDefNode

        p3 = P3GlobalSemanticAnalysis.__new__(P3GlobalSemanticAnalysis)
        sym_def = SymbolDefNode(index=1, symbol_id=10, stmt_id=100)
        st_def = StateDefNode(index=2, state_id=20, stmt_id=101)
        shared_in = {sym_def}
        shared_st = {st_def}
        orig_status = StmtStatus(
            stmt_id=100,
            defined_symbol=1,
            used_symbols=[0, -1],
            defined_states={2},
            in_symbol_bits=shared_in,
            out_symbol_bits=shared_in,
            in_state_bits=shared_st,
            out_state_bits=shared_st,
        )
        # Baseline > 0 shifts indexes cleanly and does not mutate source sets.
        shell = StmtStatus(
            stmt_id=orig_status.stmt_id,
            defined_symbol=orig_status.defined_symbol,
            used_symbols=orig_status.used_symbols,
            implicitly_defined_symbols=orig_status.implicitly_defined_symbols,
            implicitly_used_symbols=orig_status.implicitly_used_symbols,
            in_symbol_bits=orig_status.in_symbol_bits,
            out_symbol_bits=orig_status.out_symbol_bits,
            defined_states=orig_status.defined_states,
            in_state_bits=orig_status.in_state_bits,
            out_state_bits=orig_status.out_state_bits,
        )
        frame = SimpleNamespace(defined_states={20: set(shared_st)})
        p3.adjust_index_of_status_space(10, frame, {100: shell}, None, {}, None, None, None)
        self.assertEqual(shell.defined_symbol, 11)
        self.assertEqual(shell.used_symbols, [10, -1])
        self.assertEqual(shell.defined_states, {12})
        self.assertEqual(next(iter(shell.in_symbol_bits)).index, 11)
        self.assertEqual(next(iter(shell.in_state_bits)).index, 12)
        self.assertIsNot(shell.in_symbol_bits, shell.out_symbol_bits)
        self.assertEqual(next(iter(orig_status.in_symbol_bits)).index, 1)
        self.assertEqual(orig_status.used_symbols, [0, -1])

        # Baseline == 0 keeps indexes unchanged and detaches sets from source.
        shell0 = StmtStatus(
            stmt_id=100,
            defined_symbol=1,
            used_symbols=[0, -1],
            defined_states={2},
            in_symbol_bits=shared_in,
            out_symbol_bits=shared_in,
            in_state_bits=shared_st,
            out_state_bits=shared_st,
        )
        p3.adjust_index_of_status_space(0, SimpleNamespace(), {100: shell0}, None, {}, None, None, None)
        self.assertEqual(shell0.defined_symbol, 1)
        self.assertEqual(shell0.used_symbols, [0, -1])
        self.assertIsNot(shell0.in_symbol_bits, shared_in)
        self.assertIsNot(shell0.used_symbols, orig_status.used_symbols)


if __name__ == "__main__":
    unittest.main()
