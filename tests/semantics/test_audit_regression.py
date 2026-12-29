#!/usr/bin/env python3

from ctypes import cdll, c_void_p
import pathlib
from types import SimpleNamespace
import unittest

import tree_sitter

from tests import _bootstrap  # noqa: F401

from lian.common_structs import (
    AccessPoint,
    BitVectorManager,
    MethodSummaryTemplate,
    P2ResultFlag,
    State,
    StmtStatus,
    Symbol,
    SymbolStateSpace,
)
from lian.config import config, lang_config
from lian.config.constants import (
    ANALYSIS_PHASE_ID,
    LIAN_INTERNAL,
    RULE_KIND,
    STATE_TYPE_KIND,
    SYMBOL_OR_STATE,
)
from lian.core.global_semantics import P3GlobalSemanticAnalysis
from lian.core.global_stmt_states import GlobalStmtStates
from lian.core.resolver import Resolver
from lian.core.stmt_states import StmtStates
from lian.events import event_return as er
from lian.events.default_event_handlers.this_field_write import appstorage_read_and_write
from lian.events.handler_template import EventData
from lian.externs.extern_rule import Rule
from lian.externs.extern_system import ExternSystem
from lian.lang import (
    abc_parser,
    arkts_parser,
    c_parser,
    csharp_parser,
    go_parser,
    java_parser,
    javascript_parser,
    llvm_parser,
    mir_parser,
    php_parser,
    python_parser,
    ruby_parser,
    rust_parser,
    smali_parser,
    typescript_parser,
)
from lian.util.data_model import DataModel


_SO_DIR = pathlib.Path("/home/xinming/lian/lib/linux_x86_64")
_TS_SYMBOL = {
    "csharp": "tree_sitter_c_sharp",
}
_PARSER_CLS = {
    "abc": abc_parser.Parser,
    "c": c_parser.Parser,
    "cpp": c_parser.Parser,
    "csharp": csharp_parser.Parser,
    "go": go_parser.Parser,
    "java": java_parser.Parser,
    "javascript": javascript_parser.Parser,
    "llvm": llvm_parser.Parser,
    "php": php_parser.Parser,
    "python": python_parser.Parser,
    "ruby": ruby_parser.Parser,
    "rust": rust_parser.Parser,
    "smali": smali_parser.Parser,
    "typescript": typescript_parser.Parser,
}
_LANG_CACHE = {}


def parse_lang(lang_name: str, code: str, path: str = "test_file", parser_override=None):
    if lang_name not in _LANG_CACHE:
        so_path = str(_SO_DIR / f"{lang_name}.so")
        lib = cdll.LoadLibrary(so_path)
        sym = _TS_SYMBOL.get(lang_name, f"tree_sitter_{lang_name}")
        fn = getattr(lib, sym)
        fn.restype = c_void_p
        _LANG_CACHE[lang_name] = tree_sitter.Language(fn())
    ts_parser = tree_sitter.Parser(_LANG_CACHE[lang_name])
    tree = ts_parser.parse(code.encode("utf-8"))
    options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
    unit_info = SimpleNamespace(original_path=path)
    statements = []
    cls = parser_override or _PARSER_CLS[lang_name]
    cls(options, unit_info).parse_gir(tree.root_node, statements)
    return statements


def walk_dicts(obj):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from walk_dicts(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk_dicts(item)


class TestFullAuditFixes(unittest.TestCase):
    def test_wave1_to_3_event_this_field_write_p2result_flag(self):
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

    def test_wave1_to_3_data_model_basic(self):
        dm = DataModel([{"a": 1, "b": "x"}, {"a": 2, "b": "y"}])
        self.assertEqual(len(dm), 2)
        rows = dm.query_index_column_value("a", 2)
        self.assertEqual(len(rows), 1)

    def test_wave4_c_and_cpp_parsers(self):
        c_code = """
        void f(int *p, int x) {
            (*p)++;
            int y = x ? 1 : 2;
            const char *s = "hello" "world";
            int arr[4];
            switch (x) {
                case 1: return;
                default: break;
            }
        }
        """
        stmts = parse_lang("c", c_code, "t.c")
        self.assertTrue(any("method_decl" in s for s in stmts))
        all_d = list(walk_dicts(stmts))
        self.assertTrue(any("mem_read" in d and "mem_write" in d2 for d in all_d for d2 in all_d))
        self.assertTrue(any("switch_stmt" in d for d in all_d))

        cpp_code = "int add(int a, int b) { return a + b; }"
        cpp_stmts = parse_lang("cpp", cpp_code, "t.cpp")
        self.assertTrue(any("method_decl" in s for s in cpp_stmts))

    def test_wave4_go_parser(self):
        go_code = """
        package main
        func demo(m map[string]int, xs []int) int {
            for {}
            for k := range m {
                _ = k
            }
            var (
                a = 1
                b = 2
            )
            s := make([]int, 10)
            return xs[0] + len(s) + a + b
        }
        """
        stmts = parse_lang("go", go_code, "t.go")
        all_d = list(walk_dicts(stmts))
        self.assertTrue(any("array_read" in d and "array" in d["array_read"] for d in all_d))
        self.assertTrue(any("call_stmt" in d and "positional_args" in d["call_stmt"] for d in all_d))
        self.assertTrue(any("for_stmt" in d for d in all_d))

    def test_wave4_java_parser(self):
        java_code = """
        class Demo {
            static { int x = 1; }
            int f(int v) {
                int y = switch (v) {
                    case 1 -> 10;
                    default -> 20;
                };
                try {
                    return y;
                } catch (RuntimeException e) {
                    return 0;
                }
            }
        }
        """
        stmts = parse_lang("java", java_code, "Demo.java")
        all_d = list(walk_dicts(stmts))
        methods = [d["method_decl"]["name"] for d in all_d if "method_decl" in d]
        self.assertIn(LIAN_INTERNAL.CLASS_STATIC_INIT, methods)
        self.assertTrue(any("catch_clause" in d and "exception" in d["catch_clause"] for d in all_d))

    def test_wave4_csharp_parser(self):
        cs_code = """
        record Point(int X, int Y);
        class C {
            int M(int[] xs, int k) {
                foreach (var x in xs) {}
                return k switch { 1 => 10, _ => 20 };
            }
        }
        """
        stmts = parse_lang("csharp", cs_code, "Demo.cs")
        classes = [s["class_decl"] for s in stmts if "class_decl" in s]
        self.assertTrue(any(c.get("methods") for c in classes))

    def test_wave4_js_and_ts_parsers(self):
        js_code = """
        import "polyfill";
        export default function run(xs) {
            const arr = [1, , 3];
            for (const [k, v] of xs) {
                arr[0] = v;
            }
            module.exports = arr;
            return arr;
        }
        """
        js_stmts = parse_lang("javascript", js_code, "t.js")
        all_js = list(walk_dicts(js_stmts))
        self.assertTrue(any("array_write" in d for d in all_js))
        self.assertTrue(any("import_stmt" in d and "name" in d["import_stmt"] for d in all_js))

        ts_code = """
        enum Color { Red = 1, Blue }
        class Box {
            static { let z = 1; }
            m() {
                const fn = x => x + 1;
                return new Box();
            }
        }
        """
        ts_stmts = parse_lang("typescript", ts_code, "t.ts")
        all_ts = list(walk_dicts(ts_stmts))
        self.assertTrue(any("class_decl" in d and "methods" in d["class_decl"] for d in all_ts))
        self.assertTrue(any("new_object" in d and "positional_args" in d["new_object"] for d in all_ts))

    def test_wave4_python_and_ruby_parsers(self):
        py_code = """
        def gen(*args: int):
            a, *mid, b = [1, 2, 3, 4]
            if 0 < a < b:
                yield a
            try:
                return mid
            except ValueError as err:
                return None
        """
        py_stmts = parse_lang("python", py_code, "t.py")
        all_py = list(walk_dicts(py_stmts))
        self.assertTrue(any("yield_stmt" in d and "name" in d["yield_stmt"] for d in all_py))
        self.assertTrue(any("catch_clause" in d and d["catch_clause"].get("exception") == "ValueError" for d in all_py))

        rb_code = """
        def inc(x) = x + 1
        h = { a: 1, b: 2 }
        arr = [10]
        arr[0] = 20
        begin
            case h[:a]
            when 1, 2
                inc(1)
            end
        rescue => e
            puts e
        end
        """
        rb_stmts = parse_lang("ruby", rb_code, "t.rb")
        all_rb = list(walk_dicts(rb_stmts))
        self.assertTrue(any("new_record" in d for d in all_rb))
        self.assertTrue(any("array_write" in d for d in all_rb))

    def test_wave4_php_parser(self):
        php_code = """<?php
        use Foo\\{A, B as C};
        $v = $obj?->prop;
        $a &= 3;
        $r =& $a;
        $e = $x ?: $y;
        $o = new \\Ns\\Cls(1);
        foreach ($items as $k => $val) {}
        try {} catch (A\\B $ex) {}
        $fn = fn($x) => $x + 1;
        """
        stmts = parse_lang("php", php_code, "t.php")
        all_d = list(walk_dicts(stmts))
        self.assertTrue(any("from_import_stmt" in d and d["from_import_stmt"].get("alias") == "C" for d in all_d))
        self.assertTrue(any("new_object" in d and d["new_object"].get("positional_args") == ["1"] for d in all_d))
        self.assertTrue(any("catch_clause" in d and "exception" in d["catch_clause"] for d in all_d))
        # Verify &= uses bitwise '&' and =& uses ref assign
        self.assertTrue(any("assign_stmt" in d and d["assign_stmt"].get("operator") == "&" for d in all_d))

    def test_wave4_rust_parser(self):
        rs_code = """
        use foo::{self, bar};
        trait Tr { fn f(&self); }
        impl Tr for S { fn f(&self) {} }
        fn demo(opt: Option<i32>) -> i32 {
            let v = Vec::<i32>::new();
            let a = [0; 4];
            let h = 0xffu32;
            let s = r#"raw"#;
            let mut r = 0;
            if let Some(x) = opt && x > 0 {
                r = x;
            }
            let val = loop { break 42; };
            self::helper();
            match r {
                1 => 10,
                _ => 20,
            }
        }
        """
        stmts = parse_lang("rust", rs_code, "t.rs")
        all_d = list(walk_dicts(stmts))
        traits = [d["trait_decl"] for d in all_d if "trait_decl" in d]
        impls = [d["implement_decl"] for d in all_d if "implement_decl" in d]
        self.assertTrue(traits and "methods" in traits[0])
        self.assertTrue(impls and "methods" in impls[0])
        # repeat array [0; 4] only writes index "0", not index "1" == "4"
        arr_writes = [d["array_write"] for d in all_d if "array_write" in d]
        self.assertFalse(any(aw.get("index") == "1" and aw.get("source") == "4" for aw in arr_writes))
        # match arm emits break_stmt
        self.assertTrue(any("break_stmt" in d for d in all_d))

    def test_wave5_arkts_abc_llvm_smali_mir_parsers(self):
        # 1. arkts_parser
        arkts_code = """
        abstract class Base {
            static { let x = 1; }
            run(xs: number[]) {
                const y = x!;
                const z = 1 as const;
                for (const [k, v] of xs) {}
                switch (y) {
                    case 1:
                        k1();
                        break;
                    default:
                        break;
                }
            }
        }
        export default Base;
        """
        arkts_stmts = parse_lang("typescript", arkts_code, "t.ets", parser_override=arkts_parser.Parser)
        self.assertTrue(any("class_decl" in s for s in arkts_stmts))

        # 2. abc_parser
        abc_code = """
        .function any &m&.f(any a0, any a1, any a2) <static> {
            lda.str "hello"
            sta v0
            fldai 10
            lda v0
            less 0x0, v1
            sub2 0x1, v1
            stownbyname v1, "k", v0
            return
        }
        """
        abc_stmts = parse_lang("abc", abc_code, "t.txt")
        all_abc = list(walk_dicts(abc_stmts))
        self.assertTrue(any(
            d.get("assign_stmt", {}).get("operator") == "<" and d["assign_stmt"].get("operand") == "v1"
            for d in all_abc
        ))
        self.assertTrue(any(d.get("assign_stmt", {}).get("operand") == "10" for d in all_abc))

        # 3. llvm_parser
        llvm_code = """
        define i32 @f(i32 %x, ptr %p) {
        entry:
            %old = atomicrmw sub ptr %p, i32 1 seq_cst
            ret i32 %old
        }
        """
        llvm_stmts = parse_lang("llvm", llvm_code, "t.ll")
        all_llvm = list(walk_dicts(llvm_stmts))
        self.assertTrue(any("method_decl" in d for d in all_llvm))
        self.assertTrue(any(d.get("label_stmt", {}).get("name") == "$entry" for d in all_llvm))
        self.assertTrue(any(d.get("assign_stmt", {}).get("operator") == "-" for d in all_llvm))

        # 4. smali_parser
        smali_code = """
        .class public LDoom;
        .super Ljava/lang/Object;
        .field public count:I
        .method public f(I)I
            .locals 2
            .param p1, "arg"
            rsub-int v0, p1, 0x5
            const/4 v1, 0x1
            aput v1, v0, v1
            return v0
        .end method
        .method public g()V
            .locals 1
            return-void
        .end method
        """
        smali_stmts = parse_lang("smali", smali_code, "Doom.smali")
        all_smali = list(walk_dicts(smali_stmts))
        self.assertTrue(any(
            d.get("assign_stmt", {}).get("operator") == "-" and d["assign_stmt"].get("operand2") == "p1"
            for d in all_smali
        ))
        self.assertTrue(any("array_write" in d and "source" in d["array_write"] for d in all_smali))
        self.assertTrue(any(d.get("variable_decl", {}).get("data_type") == "I" for d in all_smali))

        # 5. mir_parser
        mp = mir_parser.Parser(SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False), SimpleNamespace(original_path="t.mir"))
        empty_fn = SimpleNamespace(type="function_declaration", named_children=[], children=[])
        stmts = []
        mp.function_declaration(empty_fn, stmts)
        self.assertEqual(stmts[0]["function_decl"]["name"], "Unknown")
        fake_switch = SimpleNamespace(type="switchInt_terminator", named_children=[], children=[], child_by_field_name=lambda n: None)
        sw_ret = mp.handle_switchInt_terminator(fake_switch, [])
        self.assertIn("switchInt_terminator", sw_ret)
        self.assertFalse(mp.has_child_with_field(SimpleNamespace(child_by_field_name=lambda n: None), "mutable"))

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

    def test_batch2b_basics_arkts_extern_and_js_handler_fixes(self):
        # 1. Language-aware util.is_variable
        from lian.util import util as lian_util
        self.assertTrue(lian_util.is_variable("from", lang="java"))
        self.assertTrue(lian_util.is_variable("in", lang="javascript"))
        self.assertFalse(lian_util.is_variable("from", lang="python"))
        self.assertFalse(lian_util.is_variable("from"))
        self.assertFalse(lian_util.is_variable("None", lang="java"))

        # 2. await_stmt_def_use + await_stmt_state propagation
        from lian.basics.stmt_def_use_analysis import StmtDefUseAnalysis
        from lian.core.stmt_states.basic_stmts import BasicStmtsMixin
        from lian.config.constants import LIAN_SYMBOL_KIND, CONTROL_FLOW_KIND, JS_PROTOTYPE
        from lian.basics.import_hierarchy import ImportHierarchy
        from lian.basics.control_flow import ControlFlowAnalysis
        from lian.events.default_event_handlers import js_handlers
        from lian.util.gir_block import GIRBlockViewer
        from lian.util.data_model import DataModel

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

        # 3. ControlFlowAnalysis: for_stmt entry edge is EMPTY (not LOOP_BACK), goto label after return, try catch_stmt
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

        # 4. ImportHierarchy does not index UNKNOWN_KIND fake nodes globally
        ih = ImportHierarchy.__new__(ImportHierarchy)
        ih.symbol_id_to_symbol_node = {}
        ih.module_name_to_symbol_nodes = {}
        ih._delta_log = None
        ih.add_import_graph_edge = lambda *a, **kw: None
        ih.add_import_graph_node(LIAN_SYMBOL_KIND.UNKNOWN_KIND, -99, "missing_mod", 0, 1)
        self.assertNotIn("missing_mod", ih.module_name_to_symbol_nodes)
        self.assertIn(-99, ih.symbol_id_to_symbol_node)

        # 5. ArkTS inherits TS new_object and template string interpolation cleanly
        ak_stmts = parse_lang("typescript", "const o = { a: x, b }; const s = `hi ${x}`;", "demo.ets", parser_override=arkts_parser.Parser)
        all_ak = list(walk_dicts(ak_stmts))
        self.assertTrue(any("new_object" in d for d in all_ak))
        self.assertTrue(any("assign_stmt" in d and d["assign_stmt"].get("operator") == "+" for d in all_ak))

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

    def test_batch4a_sfg_normalized_storage_and_legacy_compat(self):
        import os
        import tempfile
        from lian.common_structs import AccessPoint, SFGEdge, SFGNode, StateFlowGraph
        from lian.config import schema
        from lian.config.constants import SFG_EDGE_KIND, SFG_NODE_KIND
        from lian.util.data_model import DataModel, Row
        from lian.util.loader.graph_loaders import StateFlowGraphLoader

        row_schema = {
            "stmt_id": 0,
            "operation": 1,
            "start_row": 2,
            "start_col": 3,
            "end_row": 4,
            "end_col": 5,
        }
        stmt_row = Row((10, "call_stmt", 3, 0, 3, 12), row_schema, 0)
        stmt_node = SFGNode(
            node_type=SFG_NODE_KIND.STMT,
            def_stmt_id=10,
            name="call_stmt",
            stmt=stmt_row,
            context=1,
        )
        sym_nodes = [
            SFGNode(
                node_type=SFG_NODE_KIND.SYMBOL,
                def_stmt_id=i,
                index=i,
                node_id=100 + i,
                name=f"v{i}",
                context=1,
            )
            for i in range(1, 5)
        ]
        state_node = SFGNode(
            node_type=SFG_NODE_KIND.STATE,
            def_stmt_id=20,
            index=20,
            node_id=200,
            context=1,
            access_path=[AccessPoint(kind=1, key="field_a", state_id=200)],
        )

        sfg = StateFlowGraph(42)
        for pos, sym in enumerate(sym_nodes):
            edge = None if pos == 3 else SFGEdge(
                edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED,
                stmt_id=10,
                round=1,
                pos=pos,
                name=f"arg{pos}",
            )
            sfg.add_edge(sym, stmt_node, edge)
        sfg.add_edge(
            stmt_node,
            state_node,
            SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=10, round=1, pos=0, name=""),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = os.path.join(tmpdir, "state_flow_graph")
            loader = StateFlowGraphLoader(
                SimpleNamespace(workspace=tmpdir, debug=False, quiet=True),
                schema.state_flow_graph_schema_p2,
                bundle_path,
                4,
                2,
                cache_on_export=False,
            )

            rows = loader.flatten_item_when_saving(42, sfg.graph)
            self.assertEqual(len(rows), sfg.graph.number_of_nodes() + sfg.graph.number_of_edges())
            node_rows = [r for r in rows if r["node_idx"] >= 0]
            edge_rows = [r for r in rows if r["node_idx"] < 0]
            self.assertEqual(len(node_rows), 6)
            self.assertEqual(len(edge_rows), 5)
            self.assertEqual(set(rows[0].keys()), set(schema.state_flow_graph_schema_p2))

            loader.save(42, sfg.graph)
            loader.export()
            loader.item_cache.clean()
            loader.bundle_cache.clean()
            if loader.decoded_cache is not None:
                loader.decoded_cache.clean()

            reloaded = loader.get_item_by_id(42)
            self.assertEqual(reloaded.number_of_nodes(), sfg.graph.number_of_nodes())
            self.assertEqual(reloaded.number_of_edges(), sfg.graph.number_of_edges())
            for u, v, data in sfg.graph.edges(data=True):
                self.assertTrue(reloaded.has_edge(u, v))
                self.assertEqual(reloaded.get_edge_data(u, v)["weight"], data["weight"])
            reloaded_stmt = next(n for n in reloaded.nodes() if n.node_type == SFG_NODE_KIND.STMT)
            self.assertEqual(reloaded_stmt.stmt.operation, "call_stmt")
            reloaded_state = next(n for n in reloaded.nodes() if n.node_type == SFG_NODE_KIND.STATE)
            self.assertEqual(len(reloaded_state.access_path), 1)
            self.assertEqual(reloaded_state.access_path[0].key, "field_a")
            self.assertEqual(reloaded_state.access_path[0].state_id, 200)

            legacy_rows = [
                {
                    "method_id": 42,
                    "source_node": loader._serialize_node(u),
                    "edge": loader._serialize_edge(w),
                    "dest_node": loader._serialize_node(v),
                }
                for u, v, w in sfg.graph.edges(data="weight", default=None)
            ]
            legacy_dm = DataModel(legacy_rows, columns=["method_id", "source_node", "edge", "dest_node"])
            legacy_graph = loader.unflatten_item_dataframe_when_loading(42, legacy_dm)
            self.assertEqual(legacy_graph.number_of_nodes(), sfg.graph.number_of_nodes())
            self.assertEqual(legacy_graph.number_of_edges(), sfg.graph.number_of_edges())
            for u, v, data in sfg.graph.edges(data=True):
                self.assertEqual(legacy_graph.get_edge_data(u, v)["weight"], data["weight"])

    def test_batch4b_event_fastpath_out_state_bits_arkui_scope_and_extern_rules(self):
        import gc
        import weakref
        import networkx as nx
        from lian.common_structs import (
            BitVectorManager,
            P2ResultFlag,
            State,
            StateDefNode,
            StmtStatus,
            Symbol,
            SymbolStateSpace,
        )
        from lian.config import config
        from lian.config.constants import CONFIG_ITEM_Kind, EVENT_KIND, RULE_KIND
        from lian.core.prelim_semantics.analyzer import P2PrelimSemanticAnalysis
        from lian.events.event_manager import EventManager
        from lian.events.handler_template import EventData
        from lian.externs.extern_rule import Rule
        from lian.externs.extern_system import ConfigurationItem, ExternSystem
        from lian.externs.modeling import abc_arkui

        # 1. EventManager.has_handlers fast-path & cache invalidation
        em = EventManager(SimpleNamespace(event_handlers=[], debug=False))
        self.assertFalse(em.has_handlers(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, "python"))
        self.assertFalse(em.has_handlers(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, "go"))
        em.register(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, lambda d: None, langs=["python"])
        self.assertTrue(em.has_handlers(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, "python"))
        self.assertFalse(em.has_handlers(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, "java"))
        em.register(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, lambda d: None, langs=[config.ANY_LANG])
        self.assertTrue(em.has_handlers(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, "go"))

        # 2. Multi-round compute_stmt_states keeps old_status_defined_states when not continue_flag
        analyzer = P2PrelimSemanticAnalysis.__new__(P2PrelimSemanticAnalysis)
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

    def test_review_remediation_fixes(self):
        import os
        import tempfile
        from lian.basics.entry_points import EntryPointGenerator
        from lian.config.constants import CONFIG_ITEM_Kind
        from lian.events.default_event_handlers import add_var_decl
        from lian.events.handler_template import EventData
        from lian.externs.extern_system import ExternSystem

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


if __name__ == "__main__":
    unittest.main()
