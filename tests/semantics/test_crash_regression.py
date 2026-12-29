#!/usr/bin/env python3

import json
import os
import tempfile
import unittest
from ctypes import cdll, c_void_p
from types import SimpleNamespace

import numpy as np
import tree_sitter

from tests import _bootstrap  # noqa: F401

from lian.common_structs import (
    BitVectorManager,
    CallGraph,
    CallSite,
    ComputeFrame,
    ComputeFrameStack,
    MethodCallArguments,
    MethodSummaryTemplate,
    P2ResultFlag,
    ParameterMapping,
    State,
    StateDefNode,
    StmtStatus,
    Symbol,
    SymbolDefNode,
    SymbolStateSpace,
)
from lian.config import config, lang_config
from lian.config.constants import (
    ANALYSIS_PHASE_ID,
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
    SUMMARY_GENERAL_SYMBOL_ID,
)
from lian.config.type_table import determine_constant_type
from lian.core.prelim_semantics import P2PrelimSemanticAnalysis
from lian.core.resolver import Resolver
from lian.core.stmt_states import StmtStates
from lian.events.event_manager import EventManager
from lian.events.handler_template import EventData
from lian.externs.modeling.js_api import js_call, js_then
from lian.lang import csharp_parser, javascript_parser, rust_parser, typescript_parser
from lian.util.data_model import DataModel
from lian.util.loader import Loader
from lian.util.loader.base import _iter_loader_columns
from lian.util.loader.basic_loaders import ScopeIDToSymbolInfoLoader, SymbolNameToScopeIDsLoader
from lian.util.loader.graph_loaders import StateFlowGraphLoader
from lian.util.loader.semantic_loaders import MethodSymbolToUsedLoader, StmtStatusLoader, SymbolStateSpaceLoader


def parse_csharp(code):
    lang = next(item for item in lang_config.LANG_TABLE if item.name == "csharp")
    lib = cdll.LoadLibrary(lang.so_path)
    lang_fn = getattr(lib, "tree_sitter_c_sharp")
    lang_fn.restype = c_void_p
    parser = tree_sitter.Parser(tree_sitter.Language(lang_fn()))
    tree = parser.parse(code.encode("utf-8"))
    options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
    unit_info = SimpleNamespace(original_path="attr.cs")
    statements = []
    csharp_parser.Parser(options, unit_info).parse_gir(tree.root_node, statements)
    return statements


class TestCrashFixes(unittest.TestCase):
    def test_csharp_attribute_list_is_plain_text(self):
        code = """
using System.Runtime.InteropServices;
internal static class Program {
    [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sodium_init();
}
"""
        statements = parse_csharp(code)
        methods = []
        for stmt in statements:
            if "class_decl" in stmt:
                methods.extend(stmt["class_decl"].get("methods", []))
            elif "method_decl" in stmt:
                methods.append(stmt)
        methods = [stmt["method_decl"] for stmt in methods if "method_decl" in stmt]
        self.assertTrue(methods)
        attrs = methods[0]["attrs"]
        self.assertTrue(any("DllImport" in attr for attr in attrs))
        self.assertIn("private", attrs)
        self.assertIn("static", attrs)
        self.assertIn("extern", attrs)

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

    def test_js_and_ts_template_string_substitution_handles_none(self):
        for parser_cls in (javascript_parser.Parser, typescript_parser.Parser):
            p = parser_cls(SimpleNamespace(debug=False, strict_parse_mode=False), SimpleNamespace(original_path="t.js"))
            fake_expr = SimpleNamespace(start_byte=0, end_byte=1, named_children=[])
            p.read_node_text = lambda node: "${a}"
            p.parse = lambda node, stmts, replacement=None: replacement.append((fake_expr, None)) if replacement is not None else None
            res = p.string_literal(fake_expr, [], [])
            self.assertIsInstance(res, str)
            empty_sub = SimpleNamespace(named_children=[])
            if hasattr(p, "template_substitution"):
                self.assertEqual(p.template_substitution(empty_sub, [], []), "")
            else:
                self.assertEqual(p.string_substitution(empty_sub, [], []), "")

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

    def test_data_model_save_sanitizes_lone_surrogates_and_preserves_lists(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "surrogate.feather")
            dm = DataModel([["ok\ud800bad", ["x\udfff", "y"]]], columns=["text", "items"])
            saved = dm.save(out_path)
            self.assertIsNotNone(saved)
            self.assertTrue(os.path.exists(out_path))
            loaded = DataModel().load(out_path)
            self.assertEqual(len(loaded), 1)
            row = loaded.access(0).raw_data()
            self.assertEqual(row[0], "ok?bad")
            self.assertEqual(list(row[1]), ["x?", "y"])

    def test_rust_use_wildcard_emits_dotted_source(self):
        lang = next(item for item in lang_config.LANG_TABLE if item.name == "rust")
        lib = cdll.LoadLibrary(lang.so_path)
        lang_fn = getattr(lib, "tree_sitter_rust")
        lang_fn.restype = c_void_p
        parser = tree_sitter.Parser(tree_sitter.Language(lang_fn()))
        code = "use super::*;\nuse self::DirEntryInner::*;\nuse a::b::{c::*, *};\nuse ::*;\n"
        tree = parser.parse(code.encode("utf-8"))
        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        statements = []
        rust_parser.Parser(options, SimpleNamespace(original_path="lib.rs")).parse_gir(tree.root_node, statements)

        from_imports = [s["from_import_stmt"] for s in statements if "from_import_stmt" in s]
        bare_imports = [s["import_stmt"] for s in statements if "import_stmt" in s]
        self.assertEqual(
            [(imp["source"], imp["name"]) for imp in from_imports],
            [("super", "*"), ("self.DirEntryInner", "*"), ("a.b.c", "*"), ("a.b", "*")],
        )
        self.assertFalse(any(imp.get("name") == "*" for imp in bare_imports))

    def test_malformed_namespace_export_does_not_raise_index_error(self):
        for lang_name, parser_cls, fn_name in (
            ("javascript", javascript_parser, "tree_sitter_javascript"),
            ("typescript", typescript_parser, "tree_sitter_typescript"),
        ):
            lang = next(item for item in lang_config.LANG_TABLE if item.name == lang_name)
            lib = cdll.LoadLibrary(lang.so_path)
            lang_fn = getattr(lib, fn_name)
            lang_fn.restype = c_void_p
            parser = tree_sitter.Parser(tree_sitter.Language(lang_fn()))
            tree = parser.parse(b'export * as from "mod";\n')
            options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
            statements = []
            parser_cls.Parser(options, SimpleNamespace(original_path="bad.js")).parse_gir(tree.root_node, statements)
            self.assertIsInstance(statements, list)

    def test_datamodel_indexing_slice_and_row_copy_equivalence(self):
        rows = [
            [1, 10, "a", 1.5],
            [1, 11, "b", float("nan")],
            [1, 12, "c", 2.5],
            [2, 20, "d", None],
            [2, 21, "e", 1.5],
            [1, 30, "f", 3.0],
        ]
        dm = DataModel(rows, columns=["unit_id", "stmt_id", "name", "score"])
        # Contiguous query (runs path) vs non-contiguous query
        q2 = dm.query_index_column_value("unit_id", 2)
        self.assertEqual([r.stmt_id for r in q2], [20, 21])
        q1 = dm.query_index_column_value("unit_id", 1)
        self.assertEqual([r.stmt_id for r in q1], [10, 11, 12, 30])
        # High-cardinality int column
        q_stmt = dm.query_index_column_value("stmt_id", 21)
        self.assertEqual([r.name for r in q_stmt], ["e"])
        # Float column with NaN/None skipped
        q_score = dm.query_index_column_value("score", 1.5)
        self.assertEqual([r.stmt_id for r in q_score], [10, 21])
        # Slice & _iter_loader_columns reuse + Row.copy/clone
        sl = dm.slice(1, 4)
        self.assertEqual(list(_iter_loader_columns(sl, ("unit_id", "name"))), [(1, "b"), (1, "c"), (2, "d")])
        self.assertEqual(len(sl._data), 3)
        self.assertIsNone(dm._iter_rows)
        first = dm.access(0)
        self.assertEqual(first.copy().stmt_id, 10)
        self.assertEqual(first.clone().name, "a")

    def test_sfg_encode_str_matches_json_dumps_byte_for_byte(self):
        sfg_loader = StateFlowGraphLoader.__new__(StateFlowGraphLoader)
        for cp in range(256):
            s = chr(cp)
            self.assertEqual(sfg_loader._encode_str(s), json.dumps(s))
        for sample in ("", "simple_var", "a\"b\\c\nd\x7f", "中文变量_αβγ"):
            self.assertEqual(sfg_loader._encode_str(sample), json.dumps(sample))

    def test_active_unflatten_loaders_match_dataframe_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            opts = SimpleNamespace()
            s2s = SymbolNameToScopeIDsLoader(opts, [], os.path.join(tmpdir, "s2s"), 8, 2)
            s2s.save(1, {"foo": {10, 11}})
            self.assertEqual(s2s.get_item_by_id(1), {"foo": {10, 11}})

            s2i = ScopeIDToSymbolInfoLoader(opts, [], os.path.join(tmpdir, "s2i"), 8, 2)
            s2i.save(1, {10: {"foo": 100, "bar": 101}})
            self.assertEqual(s2i.get_item_by_id(1), {10: {"foo": 100, "bar": 101}})

            used = MethodSymbolToUsedLoader(opts, [], os.path.join(tmpdir, "used"), 8, 2)
            used.save(7, {55: {1, 2}})
            self.assertEqual(used.get_item_by_id(7), {55: {1, 2}})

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

    def test_go_composite_literal_flattens_without_block_error(self):
        from lian.lang import go_parser
        from lian.lang.lang_analysis import GIRProcessing

        lang = next(item for item in lang_config.LANG_TABLE if item.name == "go")
        lib = cdll.LoadLibrary(lang.so_path)
        fn = lib.tree_sitter_go
        fn.restype = c_void_p
        parser = tree_sitter.Parser(tree_sitter.Language(fn()))
        code = b'package p\ntype S struct{ A int }\nfunc f() S { return S{A: 1} }\n'
        tree = parser.parse(code)
        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        stmts = []
        go_parser.Parser(options, SimpleNamespace(original_path="a.go")).parse_gir(tree.root_node, stmts)
        _, flattened = GIRProcessing(10).flatten(stmts)
        ops = [row.get("operation") for row in flattened]
        self.assertIn("new_object", ops)
        self.assertIn("field_write", ops)
        fw = next(row for row in flattened if row.get("operation") == "field_write")
        self.assertEqual(fw.get("field"), "A")

    def test_namespace_decl_and_new_set_constants_defined(self):
        self.assertEqual(LIAN_INTERNAL.NAMESPACE_DECL, "%namespace_decl")
        self.assertEqual(LIAN_INTERNAL.SET, "%set")
        stmt_states = StmtStates.__new__(StmtStates)
        space = SymbolStateSpace()
        sym_idx = space.add(Symbol(stmt_id=1, symbol_id=10, name="ns"))
        stmt_states.frame = SimpleNamespace(
            symbol_state_space=space,
            defined_states={},
            state_bit_vector_manager=BitVectorManager(),
        )
        stmt_states.sfg = SimpleNamespace(add_edge=lambda *a, **kw: None)
        status = StmtStatus(stmt_id=1, defined_symbol=sym_idx)
        stmt_states.namespace_decl_stmt_state(1, SimpleNamespace(name="ns"), status, {})
        self.assertEqual(space[next(iter(space[sym_idx].states))].data_type, "%namespace_decl")
        stmt_states.new_set_stmt_state(2, SimpleNamespace(data_type="set"), status, {})
        self.assertEqual(space[next(iter(space[sym_idx].states))].data_type, "%set")

    def test_csharp_tuple_switch_member_and_interpolated_string(self):
        from lian.lang.lang_analysis import GIRProcessing

        lang = next(item for item in lang_config.LANG_TABLE if item.name == "csharp")
        lib = cdll.LoadLibrary(lang.so_path)
        fn = lib.tree_sitter_c_sharp
        fn.restype = c_void_p
        parser = tree_sitter.Parser(tree_sitter.Language(fn()))
        code = (
            b'class C {\n'
            b'  ~C() { }\n'
            b'  static void G(int a) { }\n'
            b'  object F(object x) {\n'
            b'    G(a: 1);\n'
            b'    var s = $"{x?.ToString()}";\n'
            b'    var t = (1, x);\n'
            b'    var y = x switch { 1 => "a", _ => "b" };\n'
            b'    switch (x) { case 1: default: break; }\n'
            b'    try { x++; } catch (Exception e) when (e != null) { } finally { }\n'
            b'    using (var u = x) { }\n'
            b'    var r = x[..2];\n'
            b'    x = 1;\n'
            b'    var d = default(int);\n'
            b'    return (t, y, s, d, r);\n'
            b'  }\n'
            b'}\n'
        )
        tree = parser.parse(code)
        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        stmts = []
        csharp_parser.Parser(options, SimpleNamespace(original_path="C.cs")).parse_gir(tree.root_node, stmts)
        _, flattened = GIRProcessing(10).flatten(stmts)
        self.assertGreater(len(flattened), 0)

    def test_php_closure_multiple_use_vars_emit_nonlocal_name(self):
        from lian.lang import php_parser

        lang = next(item for item in lang_config.LANG_TABLE if item.name == "php")
        lib = cdll.LoadLibrary(lang.so_path)
        fn = lib.tree_sitter_php
        fn.restype = c_void_p
        parser = tree_sitter.Parser(tree_sitter.Language(fn()))
        code = b'<?php\n$f = function () use ($a, $b) { return $a; };\n'
        tree = parser.parse(code)
        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        stmts = []
        php_parser.Parser(options, SimpleNamespace(original_path="a.php")).parse_gir(tree.root_node, stmts)
        method_decls = [s["method_decl"] for s in stmts if "method_decl" in s]
        self.assertTrue(method_decls)
        nonlocals = [s["nonlocal_stmt"] for s in method_decls[0]["body"] if "nonlocal_stmt" in s]
        self.assertEqual(len(nonlocals), 2)
        self.assertTrue(all(nl.get("name") for nl in nonlocals))

    def test_ruby_empty_class_begin_ensure_and_empty_index(self):
        from lian.lang import ruby_parser
        from lian.lang.lang_analysis import GIRProcessing

        lang = next(item for item in lang_config.LANG_TABLE if item.name == "ruby")
        lib = cdll.LoadLibrary(lang.so_path)
        fn = lib.tree_sitter_ruby
        fn.restype = c_void_p
        parser = tree_sitter.Parser(tree_sitter.Language(fn()))
        code = (
            b'module M\n'
            b'  class EmptyErr < StandardError; end\n'
            b'end\n'
            b'def f(x)\n'
            b'  begin\n'
            b'    x[]\n'
            b'  rescue\n'
            b'  else\n'
            b'    1\n'
            b'  ensure\n'
            b'    2\n'
            b'  end\n'
            b'end\n'
        )
        tree = parser.parse(code)
        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        stmts = []
        ruby_parser.Parser(options, SimpleNamespace(original_path="a.rb")).parse_gir(tree.root_node, stmts)
        _, flattened = GIRProcessing(10).flatten(stmts)
        self.assertGreater(len(flattened), 0)
        dm = DataModel(flattened)
        m_stmt = dm.query_index_column_value_first("operation", "method_decl")
        param_block = dm.read_block(m_stmt.parameters)
        self.assertIsNotNone(param_block)
        self.assertEqual([p.name for p in param_block.query_index_column_value("operation", "parameter_decl")], ["x"])
        ns_decl = dm.query_index_column_value_first("operation", "namespace_decl")
        self.assertEqual(ns_decl.name, "M")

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

    def test_datamodel_slice_view_iterates_without_materializing_raw_data(self):
        dm = DataModel([{"a": 1, "b": "x"}, {"a": 2, "b": "y"}, {"a": 3, "b": "z"}])
        sl = dm._slice_view(1, 3)
        rows = list(sl)
        self.assertIsNone(sl._raw_data)
        self.assertEqual([(r.a, r.b) for r in rows], [(2, "y"), (3, "z")])
        rows[0].b = "y2"
        self.assertEqual(rows[0].b, "y2")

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

    def test_stmt_status_loader_compact_triplets_and_legacy_dict_compat(self):
        sym0 = SymbolDefNode(index=1, symbol_id=10, stmt_id=2)
        state0 = StateDefNode(index=3, state_id=20, stmt_id=4)
        st = StmtStatus(
            stmt_id=5,
            defined_symbol=6,
            used_symbols=[7],
            in_symbol_bits={sym0},
            out_symbol_bits={sym0},
            defined_states={3},
            in_state_bits={state0},
            out_state_bits={state0},
            field_name="f",
        )
        loader = StmtStatusLoader(
            SimpleNamespace(), [], "/tmp/unused_compact", 4, 2, cache_on_export=False
        )
        rows = loader.flatten_item_when_saving(42, {5: st})
        self.assertEqual(rows[0]["in_symbol_bits"], "[[1,10,2]]")
        self.assertEqual(rows[0]["in_state_bits"], "[[3,20,4]]")
        self.assertEqual(rows[0]["in_state_bits"], st.to_dict(42)["in_state_bits"])

        restored_compact = loader.unflatten_item_dataframe_when_loading(42, DataModel(rows))
        self.assertEqual(restored_compact[5].in_symbol_bits, {sym0})
        self.assertEqual(restored_compact[5].in_state_bits, {state0})

        legacy_row = dict(rows[0])
        legacy_row["in_symbol_bits"] = '[{"index": 1, "symbol_id": 10, "stmt_id": 2}]'
        legacy_row["out_symbol_bits"] = '[{"index": 1, "symbol_id": 10, "stmt_id": 2}]'
        legacy_row["in_state_bits"] = '[{"index": 3, "state_id": 20, "stmt_id": 4}]'
        legacy_row["out_state_bits"] = '[{"index": 3, "state_id": 20, "stmt_id": 4}]'
        self.assertLess(len(rows[0]["in_state_bits"]), len(legacy_row["in_state_bits"]))
        restored_legacy = loader.unflatten_item_dataframe_when_loading(42, DataModel([legacy_row]))
        self.assertEqual(restored_legacy[5].in_symbol_bits, {sym0})
        self.assertEqual(restored_legacy[5].in_state_bits, {state0})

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

    def test_symbol_state_space_loader_columnar_export_matches_roundtrip(self):
        from lian.common_structs import AccessPoint
        from lian.config.constants import ACCESS_POINT_KIND

        with tempfile.TemporaryDirectory(prefix="lian_col_export_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            base_path = os.path.join(tmp_dir, "s2space_p2")
            loader = SymbolStateSpaceLoader(
                options, [], base_path, 4, 2, cache_on_export=False, cache_on_save=False
            )
            sp = SymbolStateSpace()
            s_idx = sp.add(
                State(
                    stmt_id=1,
                    state_id=501,
                    data_type=LIAN_INTERNAL.OBJECT,
                    value="obj",
                    fields={"a": {0}},
                    array=[{0}],
                    tangping_flag=True,
                    tangping_elements={0},
                    access_path=[AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="k", state_id=501)],
                )
            )
            sp.add(Symbol(stmt_id=2, symbol_id=22, source_unit_id=7, name="y", states={s_idx}))

            loader.save(11, sp)
            loader.export()
            loader.bundle_cache.clean()
            loader.item_cache.clean()

            reloaded = loader.get_item_by_id(11)
            self.assertEqual(len(reloaded), 2)
            st = reloaded[0]
            sym = reloaded[1]
            self.assertIsInstance(st, State)
            self.assertEqual(st.state_id, 501)
            self.assertEqual(st.fields, {"a": {0}})
            self.assertEqual(st.array, [{0}])

            # Also verify _find_subsuming_state_index tolerates list-typed array slots after Feather reload
            from lian.common_structs import ComputeFrame, CallGraph
            from lian.events.event_manager import EventManager
            from lian.core.resolver import Resolver

            f_space = SymbolStateSpace()
            l0 = f_space.add(State(stmt_id=1, state_id=601, value="a"))
            l1 = f_space.add(State(stmt_id=1, state_id=602, value="b"))
            a_idx = f_space.add(State(stmt_id=2, state_id=600, array=[[l0]]))
            b_idx = f_space.add(State(stmt_id=3, state_id=600, array=[{l0, l1}]))
            frame = ComputeFrame(method_id=1, space=f_space)
            loader_dummy = SimpleNamespace()
            em = EventManager(SimpleNamespace(lang=["java"], event_handlers=[], default_settings="", additional_settings=""))
            ss = StmtStates(
                analysis_phase_id=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS,
                event_manager=em,
                loader=loader_dummy,
                resolver=Resolver(SimpleNamespace(), em, loader_dummy),
                compute_frame=frame,
                call_graph=CallGraph(),
            )
            self.assertEqual(ss._find_subsuming_state_index([a_idx, b_idx]), b_idx)
            self.assertTrue(st.tangping_flag)
            self.assertEqual(st.tangping_elements, {0})
            self.assertEqual(len(st.access_path), 1)
            self.assertEqual(st.access_path[0].key, "k")
            self.assertIsInstance(sym, Symbol)
            self.assertEqual(sym.symbol_id, 22)
            self.assertEqual(sym.source_unit_id, 7)
            self.assertEqual(sym.states, {s_idx})

    def test_csharp_bodyless_enum_and_php_match_edge_cases(self):
        import pickle
        from lian.lang import php_parser

        cs_stmts = parse_csharp(
            "class C {\n"
            "  enum Empty;\n"
            "  void f(object x) { if (x is _ || x is not null || x is > 0) {} }\n"
            "}\n"
        )
        self.assertGreater(len(cs_stmts), 0)

        php_lang = next(item for item in lang_config.LANG_TABLE if item.name == "php")
        lib = cdll.LoadLibrary(php_lang.so_path)
        fn = lib.tree_sitter_php
        fn.restype = c_void_p
        parser = tree_sitter.Parser(tree_sitter.Language(fn()))
        tree = parser.parse(
            b"<?php\nprint 'hello';\n$v = match ($x) { default => 1, , };\n$v2 = match ($x) { ; };\n"
        )
        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        php_stmts = []
        php_parser.Parser(options, SimpleNamespace(original_path="m.php")).parse_gir(tree.root_node, php_stmts)
        self.assertGreater(len(php_stmts), 0)
        pickle.dumps(php_stmts)

    def test_external_key_state_columnar_and_direct_arrow_fallback(self):
        import os
        import tempfile
        from lian.config.constants import SYMBOL_OR_STATE
        from lian.util.data_model import DataModel
        from lian.util.loader import Loader

        with tempfile.TemporaryDirectory() as tmp:
            opts = SimpleNamespace(workspace=os.path.join(tmp, "lian_workspace"))
            for d in ("frontend", "semantic_p1", "semantic_p2", "semantic_p3"):
                os.makedirs(os.path.join(opts.workspace, d), exist_ok=True)
            loader = Loader(opts)
            sp = SymbolStateSpace()
            st = State(stmt_id=10, state_id=901, value="ext", symbol_or_state=SYMBOL_OR_STATE.EXTERNAL_KEY_STATE)
            idx = sp.add(st)
            self.assertIsNotNone(sp[idx])
            loader.save_symbol_state_space_p2(42, sp)
            sp_ldr = loader._symbol_state_space_p2_loader
            self.assertIsNotNone(sp_ldr._build_active_bundle_columns(missing=None))
            loader.export()
            reloaded = loader.get_symbol_state_space_p2(42)
            self.assertEqual(len(reloaded), 1)
            self.assertEqual(reloaded[0].state_id, 901)

            # Sparse GIR round-trip via direct Arrow write
            sparse_rows = [
                {"stmt_id": 1, "operation": "assign_stmt", "target": "a", "operand": "1"},
                {"stmt_id": 2, "operation": "call_stmt", "name": "foo"},
            ]
            p_good = os.path.join(tmp, "sparse.feather")
            self.assertTrue(DataModel.save_rows_direct(sparse_rows, p_good))
            loaded = DataModel().load(p_good)
            self.assertEqual(len(loaded), 2)

            # Mixed-type column falls back cleanly from save_rows_direct to DataModel.save
            mixed_rows = [
                {"stmt_id": 1, "val": "abc"},
                {"stmt_id": 2, "val": 123},
            ]
            p_mixed = os.path.join(tmp, "mixed.feather")
            self.assertFalse(DataModel.save_rows_direct(mixed_rows, p_mixed))
            self.assertIsNotNone(DataModel(mixed_rows).save(p_mixed))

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

    def test_stmt_status_delta_encoding_and_p3_debug_equivalence(self):
        import contextlib
        import io
        import sys
        from lian.main import Lian
        from lian.util.data_model import DataModel
        from lian.util.loader.semantic_loaders import StmtStatusLoader

        # Part A: StmtStatusLoader delta encoding round-trip (active rows + Feather export/reload)
        with tempfile.TemporaryDirectory() as tmp:
            bundle_prefix = os.path.join(tmp, "stmt_status_p2")
            loader = StmtStatusLoader(
                SimpleNamespace(debug=False), [], bundle_prefix, 4, 2, cache_on_export=False
            )
            statuses = {}
            cur_sym = set()
            cur_st = set()
            for idx in range(1, 101):
                in_sym = set(cur_sym)
                in_st = set(cur_st)
                out_sym = set(in_sym)
                if len(out_sym) >= 20:
                    out_sym.remove(next(iter(sorted(out_sym, key=lambda n: n.index))))
                out_sym.add(SymbolDefNode(index=idx, symbol_id=100 + idx, stmt_id=idx))
                out_st = set(in_st)
                if len(out_st) >= 20:
                    out_st.remove(next(iter(sorted(out_st, key=lambda n: n.index))))
                out_st.add(StateDefNode(index=500 + idx, state_id=200 + idx, stmt_id=idx))
                statuses[idx] = StmtStatus(
                    stmt_id=idx,
                    defined_symbol=idx,
                    used_symbols=[idx - 1] if idx > 1 else [],
                    in_symbol_bits=in_sym,
                    out_symbol_bits=out_sym,
                    in_state_bits=in_st,
                    out_state_bits=out_st,
                )
                cur_sym = out_sym
                cur_st = out_st

            rows = loader.flatten_item_when_saving(7, statuses)
            encoded_bytes = loader.estimate_flattened_bytes(rows)
            raw_bytes = sum(
                len(json.dumps(s.to_dict(7)["in_symbol_bits"]))
                + len(json.dumps(s.to_dict(7)["out_symbol_bits"]))
                + len(json.dumps(s.to_dict(7)["in_state_bits"]))
                + len(json.dumps(s.to_dict(7)["out_state_bits"]))
                for s in statuses.values()
            )
            self.assertLess(encoded_bytes * 10, raw_bytes)

            restored_active = loader.unflatten_item_dataframe_when_loading(7, rows)
            dm = DataModel(rows)
            feather_path = bundle_prefix + ".feather"
            self.assertTrue(DataModel.save_rows_direct(rows, feather_path))
            reloaded_dm = DataModel().load(feather_path)
            restored_disk = loader.unflatten_item_dataframe_when_loading(7, reloaded_dm)
            for restored in (restored_active, restored_disk):
                self.assertEqual(set(restored.keys()), set(statuses.keys()))
                for sid, expected in statuses.items():
                    self.assertEqual(restored[sid].in_symbol_bits, expected.in_symbol_bits)
                    self.assertEqual(restored[sid].out_symbol_bits, expected.out_symbol_bits)
                    self.assertEqual(restored[sid].in_state_bits, expected.in_state_bits)
                    self.assertEqual(restored[sid].out_state_bits, expected.out_state_bits)

        # Part B: End-to-end P2+P3 SFG equivalence in -q vs -d modes
        programs = [
            (
                "def helper(v):\n"
                "    return v\n"
                "def pick(c):\n"
                "    x = helper('a')\n"
                "    if c:\n"
                "        x = helper('b')\n"
                "    y = x\n"
                "    return y\n"
                "pick(True)\n"
            ),
            (
                "class Box:\n"
                "    def __init__(self, v):\n"
                "        self.v = v\n"
                "def f(b, c):\n"
                "    if c:\n"
                "        b.v = 'tainted'\n"
                "    return b.v\n"
                "def entry(c):\n"
                "    b = Box('safe')\n"
                "    return f(b, c)\n"
                "entry(True)\n"
            ),
        ]

        def _run(src_code, debug_flag):
            from lian.common_structs import state_space

            with tempfile.TemporaryDirectory() as tmp:
                repo_dir = os.path.join(tmp, "repo")
                os.makedirs(repo_dir, exist_ok=True)
                with open(os.path.join(repo_dir, "app.py"), "w") as f:
                    f.write(src_code)
                ws_dir = os.path.join(tmp, "ws")
                old_argv = sys.argv
                old_debug = config.DEBUG_FLAG
                state_space.global_state_id = config.START_INDEX
                try:
                    config.DEBUG_FLAG = bool(debug_flag)
                    sys.argv = [
                        "lian", "semantic", "-l", "python", "--enable-p2",
                        "-f", "-d" if debug_flag else "-q", repo_dir, "-w", ws_dir,
                    ]
                    with contextlib.redirect_stdout(io.StringIO()):
                        lian = Lian().parse_cmds().init_submodules()
                        lian.lang_analysis()
                        lian.semantic_analysis()
                    eps = lian.loader.get_entry_points()
                    return sum(
                        lian.loader.get_global_sfg_by_entry_point(ep).number_of_edges()
                        for ep in eps
                        if lian.loader.get_global_sfg_by_entry_point(ep) is not None
                    )
                finally:
                    config.DEBUG_FLAG = old_debug
                    sys.argv = old_argv

        for src_code in programs:
            q_edges = _run(src_code, False)
            d_edges = _run(src_code, True)
            self.assertGreater(q_edges, 0)
            self.assertEqual(q_edges, d_edges)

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

    def test_gir_flatten_iterative_equivalence(self):
        from lian.lang.lang_analysis import GIRProcessing

        nested = [
            {"variable_decl": {"name": "a", "data_type": "int"}},
            {"assign_stmt": {"target": "a", "operand": "1"}},
            {
                "if_stmt": {
                    "condition": "a",
                    "then_body": [
                        {"variable_decl": {"name": "b", "data_type": "int"}},
                        {"call_stmt": {"target": "b", "name": "f"}},
                        {
                            "while_stmt": {
                                "condition": "b",
                                "body": [{"assign_stmt": {"target": "b", "operand": "0"}}],
                            }
                        },
                    ],
                    "else_body": [{"return_stmt": {"target": "a"}}],
                }
            },
        ]
        end_id, rows = GIRProcessing(100).flatten(nested)
        self.assertGreater(end_id, 100)
        ops = [r["operation"] for r in rows]
        self.assertEqual(
            ops,
            [
                "variable_decl",
                "assign_stmt",
                "if_stmt",
                "block_start",
                "variable_decl",
                "call_stmt",
                "while_stmt",
                "block_start",
                "assign_stmt",
                "block_end",
                "block_end",
                "block_start",
                "return_stmt",
                "block_end",
            ],
        )
        # Verify variable_decl -> assign_stmt / call_stmt original_stmt links preserved
        self.assertEqual(rows[0]["original_stmt"], rows[1]["stmt_id"])
        self.assertEqual(rows[4]["original_stmt"], rows[5]["stmt_id"])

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

    def test_fast_load_source_code_rules_parity_and_fallback(self):
        from lian.config import config
        from lian.taint.rule_manager import RuleManager, SourceCodeRule
        from lian.util import util

        rm = RuleManager.__new__(RuleManager)
        for path in (config.TAINT_SOURCE_FROM_CODE, config.TAINT_SINK_FROM_CODE):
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

    def test_batch1a_infra_and_loader_roundtrip_fixes(self):
        import pandas as pd
        from lian.common_structs import BitVectorManager
        from lian.util import util
        from lian.util.data_model import DataModel
        from lian.util.loader.basic_loaders import StmtIDToScopeIDLoader, UnitIDToStmtIDLoader
        from lian.util.loader.metadata_store import MetadataStore, to_json_safe
        from lian.util.loader.semantic_loaders import BitVectorManagerLoader, MethodSymbolToDefinedLoader

        # 1. util.is_empty handles numpy scalars and pd.Series
        self.assertFalse(util.is_empty(np.int64(0)))
        self.assertFalse(util.is_empty(np.bool_(False)))
        self.assertFalse(util.is_empty(pd.Series([1])))
        self.assertTrue(util.is_empty(pd.Series([], dtype=object)))

        # 2. MetadataStore.to_json_safe preserves None and converts inf to None
        self.assertIsNone(to_json_safe(None))
        self.assertIsNone(to_json_safe(float("inf")))
        self.assertIsNone(to_json_safe(float("-inf")))

        # 3. SymbolStateSpaceLoader Feather round-trip preserves State.array as list[set[int]] and data_type_ids
        with tempfile.TemporaryDirectory() as tmpdir:
            s2_path = os.path.join(tmpdir, "s2space")
            s2_loader = SymbolStateSpaceLoader(SimpleNamespace(), [], s2_path, 100, 10)
            space = SymbolStateSpace()
            st = State(
                stmt_id=5,
                state_id=10,
                data_type="obj",
                data_type_ids=frozenset({7, 13}),
                array=[{1, 2}, {3}],
                fields={9: {4}},
            )
            space.add(st)
            s2_loader.save(1, space)
            s2_loader.export()
            s2_loader.export_indexing()

            s2_reload = SymbolStateSpaceLoader(SimpleNamespace(), [], s2_path, 100, 10)
            s2_reload.restore_indexing()
            restored_space = s2_reload.get_item_by_id(1)
            restored_st = restored_space[0]
            self.assertEqual(restored_st.array, [{1, 2}, {3}])
            self.assertTrue(all(isinstance(slot, set) for slot in restored_st.array))
            self.assertEqual(restored_st.data_type_ids, frozenset({7, 13}))

            # 4. GeneralLoader does not persist bundle_id == -1 for empty items
            empty_path = os.path.join(tmpdir, "empty_s2")
            store = MetadataStore(os.path.join(tmpdir, "metadata.db"))
            empty_loader = SymbolStateSpaceLoader(SimpleNamespace(), [], empty_path, 100, 10, metadata_store=store)
            empty_loader.save(99, SymbolStateSpace())
            empty_loader.export()
            empty_loader.export_indexing()
            with store.read_session() as conn:
                rows = conn.execute(
                    "SELECT bundle_id FROM loader_bundle_index WHERE loader_name = ?",
                    (empty_loader.loader_name,),
                ).fetchall()
            self.assertEqual(rows, [])

            # 5. StmtIDToScopeIDLoader lazy miss does not pollute stmt_id_to_scope_id
            scope_loader = StmtIDToScopeIDLoader(os.path.join(tmpdir, "s2s"), metadata_store=store)
            scope_loader.save({10: 1})
            scope_loader.export()
            scope_lazy = StmtIDToScopeIDLoader(os.path.join(tmpdir, "s2s"), metadata_store=store)
            scope_lazy.mark_lazy_restore()
            self.assertEqual(scope_lazy.get(99999), -1)
            self.assertNotIn(99999, scope_lazy.stmt_id_to_scope_id)
            scope_lazy.save({11: 2})
            scope_lazy.export()
            with store.read_session() as conn:
                all_rows = dict(conn.execute("SELECT stmt_id, scope_id FROM stmt_to_scope").fetchall())
            self.assertNotIn(99999, all_rows)
            self.assertEqual(all_rows[10], 1)
            self.assertEqual(all_rows[11], 2)

            # 6. UnitIDToStmtIDLoader.save() after restore() preserves restored intervals
            u2s = UnitIDToStmtIDLoader(os.path.join(tmpdir, "u2s"), metadata_store=store)
            u2s.save(1, [100, 101, 102])
            u2s.export()
            u2s_reload = UnitIDToStmtIDLoader(os.path.join(tmpdir, "u2s"), metadata_store=store)
            u2s_reload.restore()
            u2s_reload.save(2, [200, 201])
            self.assertEqual(u2s_reload.get(101), 1)
            self.assertEqual(u2s_reload.get(200), 2)
            store.close()

        # 7. BitVectorManagerLoader DataModel restore sets counter = max(bit_pos) + 1
        bv_dm = DataModel([
            {"method_id": 1, "bit_pos": 1, "index": 0, "state_id": 10, "symbol_id": 0, "stmt_id": 5},
            {"method_id": 1, "bit_pos": 5, "index": 1, "state_id": 11, "symbol_id": 0, "stmt_id": 6},
        ])
        bvm = BitVectorManagerLoader.__new__(BitVectorManagerLoader).unflatten_item_dataframe_when_loading(1, bv_dm)
        self.assertEqual(bvm.counter, 6)

        # 8. MethodSymbolToDefinedLoader handles list elements
        mdef_dm = DataModel([{"method_id": 1, "symbol_id": 20, "defined": [[1, 100]]}])
        mdef = MethodSymbolToDefinedLoader.__new__(MethodSymbolToDefinedLoader).unflatten_item_dataframe_when_loading(1, mdef_dm)
        self.assertIn(SymbolDefNode(index=1, symbol_id=20, stmt_id=100), mdef[20])

    def test_batch1c_taint_precision_sanitizer_and_path_fixes(self):
        import networkx as nx
        from lian.common_structs import SFGEdge, SFGNode
        from lian.config.constants import SFG_EDGE_KIND, SFG_NODE_KIND
        from lian.taint.rule_manager import Rule, RuleManager
        from lian.taint.taint_analysis import TaintAnalysis
        from lian.taint.taint_structs import TaintEnv

        # 1. TaintEnv.set_symbol_tag allows clearing taint with 0
        env = TaintEnv()
        env.set_symbol_tag(10, 4)
        self.assertEqual(env.get_symbol_tag(10), 4)
        env.set_symbol_tag(10, 0)
        self.assertEqual(env.get_symbol_tag(10), 0)

        # 2. RuleManager with custom default_settings dir does NOT load global benchmark *_from_code.yaml
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "source.yaml"), "w", encoding="utf-8") as f:
                f.write("- lang: python\n  rules:\n  - operation: call_stmt\n    name: src_fn\n")
            rm = RuleManager(tmpdir)
            self.assertEqual(len(rm.all_sources), 1)
            self.assertEqual(rm.all_sources_from_code, [])
            self.assertEqual(rm.all_sinks_from_code, [])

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

    def test_batch2c_incremental_analysis_soundness(self):
        import sys
        from unittest.mock import patch
        from lian.main import Lian
        from lian.util.loader import Loader

        with tempfile.TemporaryDirectory() as tmp:
            # Parent dir contains "lian_workspace" substring to verify segment check
            ws_parent = os.path.join(tmp, "lian_workspace_parent", "ws")
            proj = os.path.join(tmp, "proj")
            os.makedirs(os.path.join(proj, "pkg_a"))
            os.makedirs(os.path.join(proj, "pkg_b"))
            with open(os.path.join(proj, "app.py"), "w", encoding="utf-8") as f:
                f.write("def foo(x):\n    return x + 1\n")
            with open(os.path.join(proj, "pkg_a", "__init__.py"), "w", encoding="utf-8") as f:
                f.write("# same\nVAL = 1\n")
            with open(os.path.join(proj, "pkg_b", "__init__.py"), "w", encoding="utf-8") as f:
                f.write("# same\nVAL = 1\n")

            argv_base = ["lian", "run", "-l", "python", "--nomock", "-q", "-f", "-w", ws_parent, proj + os.sep]
            with patch.object(sys, "argv", argv_base):
                Lian().run()

            real_ws = os.path.join(ws_parent, "lian_workspace")
            self.assertTrue(os.path.isdir(real_ws))

            ld1 = Loader(SimpleNamespace(workspace=real_ws, debug=False, quiet=True, lang_extensions=[".py"]))
            ld1.restore(lazy=True)
            units1 = ld1.get_all_unit_info()
            self.assertEqual(len(units1), 3)
            seen_sids1 = set()
            for u in units1:
                self.assertTrue(getattr(u, "hash", ""), f"missing baseline hash for {u.exported_name}")
                gir = ld1.get_unit_gir(u.module_id)
                sids = set(gir.stmt_id)
                self.assertTrue(seen_sids1.isdisjoint(sids), "stmt_id collision in baseline")
                seen_sids1.update(sids)
            ld1.close()

            # Modify app.py, delete pkg_b/__init__.py, add extra.py
            with open(os.path.join(proj, "app.py"), "w", encoding="utf-8") as f:
                f.write("def foo(x):\n    return x + 2\n")
            os.unlink(os.path.join(proj, "pkg_b", "__init__.py"))
            with open(os.path.join(proj, "extra.py"), "w", encoding="utf-8") as f:
                f.write("def bar():\n    return 99\n")

            argv_inc = ["lian", "run", "-l", "python", "--nomock", "-q", "--incremental", "-w", ws_parent, proj + os.sep]
            with patch.object(sys, "argv", argv_inc):
                Lian().run()

            self.assertFalse(os.path.exists(os.path.join(real_ws, "src", "proj", "pkg_b", "__init__.py")))

            ld2 = Loader(SimpleNamespace(workspace=real_ws, debug=False, quiet=True, lang_extensions=[".py"]))
            ld2.restore(lazy=True)
            units2 = ld2.get_all_unit_info()
            exported_names2 = {u.exported_name for u in units2}
            self.assertEqual(len(units2), 3, exported_names2)
            self.assertFalse(any("pkg_b" in name for name in exported_names2), exported_names2)

            seen_sids2 = set()
            for u in units2:
                gir = ld2.get_unit_gir(u.module_id)
                sids = set(gir.stmt_id)
                self.assertTrue(seen_sids2.isdisjoint(sids), f"stmt_id collision in incremental for {u.exported_name}")
                seen_sids2.update(sids)
                if "pkg_a" in u.exported_name:
                    scopes = ld2.get_unit_scope_hierarchy(u.module_id)
                    for sc in scopes:
                        self.assertEqual(sc.unit_id, u.module_id, f"Scope.unit_id not rewritten for {u.exported_name}")
            ld2.close()

    def test_batch3a_standalone_taint_sarif_entry_points_and_cache_release(self):
        import sys
        from unittest.mock import patch
        from lian.main import Lian
        from lian.basics.entry_points import EntryPointGenerator
        from lian.util.loader import Loader
        from lian.util.readable_gir import _DEFAULT_READABLE_GIR, clear_gir_str_cache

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
                f.write("- lang: python\n  rules:\n    - operation: call_stmt\n      name: run_sink\n      target: [\"%arg0\"]\n      vuln_type: CMDI\n")
            with open(os.path.join(rules_dir, "entry.yaml"), "w", encoding="utf-8") as f:
                f.write(
                    "- lang: python\n  unit_name: \"a.py\"\n  method_list: [\"foo\"]\n"
                    "- lang: c\n  unit_name: \"main.c\"\n  method_list: [\"main\"]\n"
                )

            # 1. EntryPointGenerator filters by active lang and matches dotted unit_name exactly
            ep_c = EntryPointGenerator(SimpleNamespace(lang=["c"], default_settings=rules_dir), None, None)
            self.assertEqual([r.lang for r in ep_c.entry_point_rules], ["c"])
            ep_py = EntryPointGenerator(SimpleNamespace(lang=["python"], default_settings=rules_dir), None, None)
            self.assertTrue(ep_py.filter_rule_by_unit_info(SimpleNamespace(unit_path="/p/a.py", module_id=1, lang="python")))
            self.assertEqual(ep_py.filter_rule_by_unit_info(SimpleNamespace(unit_path="/p/data.py", module_id=2, lang="python")), [])

            # 2. Run semantic only, then standalone `lian taint` with --sarif and no in_path/-f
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

            # 3. release_p1_and_p2_write_only_caches clears GIR/method/header caches
            ld = Loader(SimpleNamespace(workspace=real_ws, debug=False, quiet=True, lang_extensions=[".py"]))
            ld.restore(lazy=True)
            ld.method_header_cache.put(1, "h")
            ld._method_decl_parameters_cache.put(1, "p")
            ld._gir_loader.bundle_cache.put(1, "b")
            _DEFAULT_READABLE_GIR._gir_str_cache.put(1, (None, "s"))
            ld.release_p1_and_p2_write_only_caches()
            self.assertEqual(len(ld.method_header_cache.cache), 0)
            self.assertEqual(len(ld._method_decl_parameters_cache.cache), 0)
            self.assertEqual(len(ld._gir_loader.bundle_cache.cache), 0)
            self.assertEqual(len(_DEFAULT_READABLE_GIR._gir_str_cache.cache), 0)
            clear_gir_str_cache()
            ld.close()


if __name__ == "__main__":
    unittest.main()
