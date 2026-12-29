#!/usr/bin/env python3

import os
import sys
import types
import unittest

try:
    import tests.run.init_test as init_test
except ImportError:
    import init_test  # type: ignore

from lian.config import lang_config
from lian.config.constants import EVENT_KIND
from lian.events.default_event_handlers.add_var_decl import adjust_variable_decls
from lian.events.handler_template import EventData
from lian.lang import arkts_parser, common_parser, typescript_parser
from lian.lang.lang_analysis import GIRParser, GIRProcessing
from lian.util.readable_gir import ReadableGir


_LANG_TABLE_BY_NAME = {lang.name: lang for lang in lang_config.LANG_TABLE}
_OPTIONS = types.SimpleNamespace(
    debug=False,
    print_stmts=False,
    strict_parse_mode=False,
    workspace="/tmp",
)
_GIR_PARSER = GIRParser(_OPTIONS, None, None, "")
_CORPUS_MAX_BYTES = 50_000
_CORPUS_DIR_TO_LANG = {
    "c": "c",
    "c_sharp": "csharp",
    "go": "go",
    "java": "java",
    "javascript": "javascript",
    "llvm": "llvm",
    "php": "php",
    "python": "python",
    "ruby": "ruby",
    "rust": "rust",
    "smali": "smali",
    "typescript": "typescript",
}


def strip_positions(obj):
    if isinstance(obj, dict):
        return {
            k: strip_positions(v)
            for k, v in obj.items()
            if k not in ("start_row", "start_col", "end_row", "end_col")
        }
    if isinstance(obj, list):
        return [strip_positions(item) for item in obj]
    return obj


def walk_stmts(obj):
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from walk_stmts(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk_stmts(item)


def parse_stage1(
    lang_name: str,
    code: str,
    parser_override=None,
    run_postprocess: bool = True,
    flatten: bool = True,
    file_path: str | None = None,
):
    ts_lang_name = "typescript" if lang_name == "arkts" else lang_name
    lang = _LANG_TABLE_BY_NAME[ts_lang_name]
    ts_parser = _GIR_PARSER.obtain_ast_parser(lang)
    tree = ts_parser.parse(code.encode("utf-8"))

    stmts = []
    unit_info = types.SimpleNamespace(original_path=file_path or f"test.{lang_name}")
    parser_cls = parser_override or lang.parser
    parser = parser_cls(_OPTIONS, unit_info)
    parser.ast_parser = ts_parser
    parser.parse_gir(tree.root_node, stmts)

    data = stmts
    if run_postprocess and data:
        event = EventData(lang_name, EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, data)
        adjust_variable_decls(event)
        data = event.out_data

    if flatten:
        if not data:
            return []
        _, flat_rows = GIRProcessing(10).flatten(data)
        return flat_rows
    return data


def assert_valid_gir_invariants(testcase: unittest.TestCase, rows: list, context: str = ""):
    suffix = f" ({context})" if context else ""
    stmt_ids = set()
    block_stack = []
    original_stmt_refs = []

    for idx, row in enumerate(rows):
        testcase.assertIsInstance(row, dict, f"row[{idx}] must be dict{suffix}")
        op = row.get("operation")
        testcase.assertIsInstance(op, str, f"row[{idx}].operation must be str{suffix}")
        testcase.assertTrue(op, f"row[{idx}].operation must be non-empty{suffix}")

        stmt_id = row.get("stmt_id")
        parent_stmt_id = row.get("parent_stmt_id")
        testcase.assertIsInstance(stmt_id, int, f"row[{idx}].stmt_id must be int{suffix}")
        testcase.assertIsInstance(parent_stmt_id, int, f"row[{idx}].parent_stmt_id must be int{suffix}")

        for key, value in row.items():
            testcase.assertNotIsInstance(
                value, dict, f"row[{idx}][{key!r}] must not remain a raw dict after flatten{suffix}"
            )

        if op == "block_start":
            block_stack.append(stmt_id)
        elif op == "block_end":
            testcase.assertTrue(block_stack, f"unmatched block_end {stmt_id}{suffix}")
            opened = block_stack.pop()
            testcase.assertEqual(
                opened, stmt_id, f"block_end {stmt_id} does not match block_start {opened}{suffix}"
            )
        else:
            stmt_ids.add(stmt_id)
            if "original_stmt" in row and row["original_stmt"] is not None:
                original_stmt_refs.append((stmt_id, row["original_stmt"]))

    testcase.assertEqual(block_stack, [], f"unclosed block_start ids {block_stack}{suffix}")
    for src_id, ref_id in original_stmt_refs:
        testcase.assertIn(
            ref_id, stmt_ids, f"stmt {src_id} original_stmt={ref_id} not found{suffix}"
        )


def _ops(rows: list, op: str) -> list:
    return [r for r in rows if r.get("operation") == op]


class TestObjectCallStmt(unittest.TestCase):
    SIMPLE_CASES = [
        ("python", "a = o.f()", "a", "o", "f", None),
        ("java", "class C { void m() { int a = o.f(); } }", "a", "o", "f", None),
        ("javascript", "let a = o.f();", "a", "o", "f", None),
        ("typescript", "let a = o.f();", "a", "o", "f", None),
        ("arkts", "let a = o.f();", "a", "o", "f", arkts_parser.Parser),
        ("php", "<?php $a = $o->f();", "$a", "$o", "f", None),
        ("csharp", "class C { void M() { var a = o.f(); } }", "a", "o", "f", None),
        ("c", "void m() { int a = o.f(); }", "a", "o", "f", None),
        ("cpp", "void m() { int a = o.f(); }", "a", "o", "f", None),
        ("go", "package p\nfunc m() { a := o.f() }", "a", "o", "f", None),
        ("ruby", "a = o.f()", "a", "o", "f", None),
        ("rust", "fn m() { let a = o.f(); }", "a", "o", "f", None),
    ]

    ARGS_CASES = [
        ("python", "a = o.f(x, y)", "a", "o", "f", "['x', 'y']", None),
        ("java", "class C { void m() { int a = o.f(x, y); } }", "a", "o", "f", "['x', 'y']", None),
        ("javascript", "let a = o.f(x, y);", "a", "o", "f", "['x', 'y']", None),
        ("typescript", "let a = o.f(x, y);", "a", "o", "f", "['x', 'y']", None),
        ("arkts", "let a = o.f(x, y);", "a", "o", "f", "['x', 'y']", arkts_parser.Parser),
        ("php", "<?php $a = $o->f($x, $y);", "$a", "$o", "f", "['$x', '$y']", None),
        ("csharp", "class C { void M() { var a = o.f(x, y); } }", "a", "o", "f", "['x', 'y']", None),
        ("c", "void m() { int a = o.f(x, y); }", "a", "o", "f", "['x', 'y']", None),
        ("cpp", "void m() { int a = o.f(x, y); }", "a", "o", "f", "['x', 'y']", None),
        ("go", "package p\nfunc m() { a := o.f(x, y) }", "a", "o", "f", "['x', 'y']", None),
        ("ruby", "a = o.f(x, y)", "a", "o", "f", "['x', 'y']", None),
        ("rust", "fn m() { let a = o.f(x, y); }", "a", "o", "f", "['x', 'y']", None),
    ]

    def test_simple_object_call_all_languages(self):
        for lang, code, target, recv, field, override in self.SIMPLE_CASES:
            with self.subTest(lang=lang):
                rows = parse_stage1(lang, code, parser_override=override)
                assert_valid_gir_invariants(self, rows, lang)
                ocalls = _ops(rows, "object_call_stmt")
                self.assertEqual(len(ocalls), 1, f"{lang}: expected 1 object_call_stmt, got {rows}")
                oc = ocalls[0]
                self.assertEqual(oc.get("target"), target)
                self.assertEqual(oc.get("receiver"), recv)
                self.assertEqual(oc.get("name"), field)
                self.assertEqual(_ops(rows, "field_read"), [])
                self.assertEqual(_ops(rows, "call_stmt"), [])
                leftover = [
                    r for r in _ops(rows, "assign_stmt")
                    if r.get("target") == target and str(r.get("operand", "")).startswith("%vv")
                ]
                self.assertEqual(leftover, [])

    def test_object_call_with_args_all_languages(self):
        for lang, code, target, recv, field, expected_args, override in self.ARGS_CASES:
            with self.subTest(lang=lang):
                rows = parse_stage1(lang, code, parser_override=override)
                assert_valid_gir_invariants(self, rows, lang)
                ocalls = _ops(rows, "object_call_stmt")
                self.assertEqual(len(ocalls), 1)
                oc = ocalls[0]
                self.assertEqual(oc.get("target"), target)
                self.assertEqual(oc.get("receiver"), recv)
                self.assertEqual(oc.get("name"), field)
                self.assertEqual(oc.get("positional_args"), expected_args)

    def test_chained_object_call(self):
        cases = [
            ("python", "a = o.g().f()", "a", "o", "g", "f"),
            ("java", "class C { void m() { int a = o.g().f(); } }", "a", "o", "g", "f"),
            ("javascript", "let a = o.g().f();", "a", "o", "g", "f"),
            ("typescript", "let a = o.g().f();", "a", "o", "g", "f"),
            ("php", "<?php $a = $o->g()->f();", "$a", "$o", "g", "f"),
            ("csharp", "class C { void M() { var a = o.g().f(); } }", "a", "o", "g", "f"),
            ("c", "void m() { int a = o.g().f(); }", "a", "o", "g", "f"),
            ("go", "package p\nfunc m() { a := o.g().f() }", "a", "o", "g", "f"),
            ("rust", "fn m() { let a = o.g().f(); }", "a", "o", "g", "f"),
        ]
        for lang, code, target, recv, first_field, second_field in cases:
            with self.subTest(lang=lang):
                rows = parse_stage1(lang, code)
                assert_valid_gir_invariants(self, rows, lang)
                ocalls = _ops(rows, "object_call_stmt")
                self.assertEqual(len(ocalls), 2)
                self.assertEqual(ocalls[0].get("receiver"), recv)
                self.assertEqual(ocalls[0].get("name"), first_field)
                self.assertEqual(ocalls[1].get("receiver"), ocalls[0].get("target"))
                self.assertEqual(ocalls[1].get("name"), second_field)
                self.assertEqual(ocalls[1].get("target"), target)

    def test_language_specific_object_call_forms(self):
        # PHP: member, nullsafe, static scoped
        rows = parse_stage1("php", "<?php $a = $o->f(); $b = $o?->g(); $c = C::h();")
        assert_valid_gir_invariants(self, rows, "php")
        oc = [(r.get("target"), r.get("receiver"), r.get("name")) for r in _ops(rows, "object_call_stmt")]
        self.assertEqual(oc, [("$a", "$o", "f"), ("$b", "$o", "g"), ("$c", "C", "h")])

        # C#: member, conditional access, generic member
        rows = parse_stage1("csharp", "class C { void M() { var a = o.f(); var b = o?.g(); var c = T.h<int>(); } }")
        assert_valid_gir_invariants(self, rows, "csharp")
        oc = [(r.get("target"), r.get("receiver"), r.get("name")) for r in _ops(rows, "object_call_stmt")]
        self.assertEqual(oc, [("a", "o", "f"), ("b", "o", "g"), ("c", "T", "h")])

        # C/C++: dot, arrow, namespace qualified
        rows = parse_stage1("cpp", "void m() { int a = o.f(); int b = p->g(); int c = Ns::h(); }")
        assert_valid_gir_invariants(self, rows, "cpp")
        oc = [(r.get("target"), r.get("receiver"), r.get("name")) for r in _ops(rows, "object_call_stmt")]
        self.assertEqual(oc, [("a", "o", "f"), ("b", "p", "g"), ("c", "Ns", "h")])

        # TypeScript: generic type arg & optional chain
        rows = parse_stage1("typescript", "let a = o.f<T>(1); let b = o?.g();")
        assert_valid_gir_invariants(self, rows, "typescript")
        oc = [(r.get("target"), r.get("receiver"), r.get("name")) for r in _ops(rows, "object_call_stmt")]
        self.assertEqual(oc, [("a", "o", "f"), ("b", "o", "g")])

        # Rust: method call & associated function call
        rows = parse_stage1("rust", "fn m() { let a = o.f(); let b = T::g(); }")
        assert_valid_gir_invariants(self, rows, "rust")
        oc = [(r.get("target"), r.get("receiver"), r.get("name")) for r in _ops(rows, "object_call_stmt")]
        self.assertEqual(oc, [("a", "o", "f"), ("b", "T", "g")])

    def test_variable_decl_original_stmt_links_to_object_call(self):
        rows = parse_stage1("python", "a = o.f()")
        assert_valid_gir_invariants(self, rows, "python-original-stmt")
        vdecls = [r for r in _ops(rows, "variable_decl") if r.get("name") == "a"]
        ocalls = _ops(rows, "object_call_stmt")
        self.assertEqual(len(vdecls), 1)
        self.assertEqual(len(ocalls), 1)
        self.assertEqual(vdecls[0].get("original_stmt"), ocalls[0]["stmt_id"])

    def test_readable_gir_object_call_format(self):
        stmt = types.SimpleNamespace(
            operation="object_call_stmt",
            target="a",
            receiver="o",
            name="f",
            positional_args=None,
            named_args=None,
        )
        self.assertEqual(ReadableGir().get_gir_str(stmt), "a = o.f()")


class TestStage1CoreGirSpec(unittest.TestCase):
    def test_python_core_constructs(self):
        code = """
class Foo:
    def bar(self, x):
        y = x + 1
        z = -y
        if z > 0:
            return z
        while y < 10:
            y = y + 1
            if y == 5:
                continue
            break
        o.a = arr[0]
        b = o.a
        c = f(b)
        d = o.m(c)
        return d
"""
        rows = parse_stage1("python", code)
        assert_valid_gir_invariants(self, rows, "python-core")
        present_ops = {r["operation"] for r in rows}
        for expected in (
            "class_decl", "method_decl", "parameter_decl", "assign_stmt",
            "if_stmt", "while_stmt", "return_stmt", "continue_stmt", "break_stmt",
            "field_write", "field_read", "array_read", "call_stmt", "object_call_stmt",
        ):
            self.assertIn(expected, present_ops)

    def test_java_core_constructs(self):
        code = """
class Demo {
    int run(int x) {
        int a = x > 0 ? 1 : 2;
        for (int i = 0; i < 3; i++) {
            a = a + i;
        }
        arr[0] = a;
        int b = arr[0];
        Demo d = new Demo();
        int c = d.run(b);
        return c;
    }
}
"""
        rows = parse_stage1("java", code)
        assert_valid_gir_invariants(self, rows, "java-core")
        present_ops = {r["operation"] for r in rows}
        for expected in (
            "class_decl", "method_decl", "if_stmt", "for_stmt",
            "array_write", "array_read", "new_object", "object_call_stmt", "return_stmt",
        ):
            self.assertIn(expected, present_ops)

    def test_multilanguage_core_constructs(self):
        cases = [
            (
                "javascript",
                """
class Box {
    run(x) {
        let a = x + 1;
        this.v = arr[0];
        let b = this.v;
        if (b > 0) {
            return this.helper(a);
        }
        return b;
    }
}
""",
                ("class_decl", "method_decl", "field_write", "field_read", "array_read", "if_stmt", "object_call_stmt", "return_stmt"),
            ),
            (
                "typescript",
                """
class Box {
    run(x: number): number {
        let a = x + 1;
        this.v = arr[0];
        let b = this.v;
        while (b < 3) {
            b = b + 1;
        }
        return this.helper(a);
    }
}
""",
                ("class_decl", "method_decl", "field_write", "field_read", "array_read", "while_stmt", "object_call_stmt", "return_stmt"),
            ),
            (
                "c",
                """
int run(int x, int *arr) {
    int a = x + 1;
    int b = arr[0];
    if (b > 0) {
        return o.m(a);
    }
    for (int i = 0; i < 3; i++) {
        a = a + i;
    }
    return a;
}
""",
                ("method_decl", "array_read", "if_stmt", "for_stmt", "object_call_stmt", "return_stmt"),
            ),
            (
                "go",
                """
package p
func run(x int, arr []int) int {
    a := x + 1
    b := arr[0]
    if b > 0 {
        return o.m(a)
    }
    return b
}
""",
                ("method_decl", "array_read", "if_stmt", "object_call_stmt", "return_stmt"),
            ),
            (
                "php",
                """<?php
class Box {
    function run($x, $arr) {
        $a = $x + 1;
        $this->v = $arr[0];
        $b = $this->v;
        if ($b > 0) {
            return $this->helper($a);
        }
        return $b;
    }
}
""",
                ("class_decl", "method_decl", "field_write", "field_read", "array_read", "if_stmt", "object_call_stmt", "return_stmt"),
            ),
            (
                "rust",
                """
fn run(x: i32, arr: &[i32]) -> i32 {
    let a = x + 1;
    let b = arr[0];
    if b > 0 {
        return o.m(a);
    }
    return b;
}
""",
                ("method_decl", "array_read", "if_stmt", "object_call_stmt", "return_stmt"),
            ),
            (
                "csharp",
                """
class Box {
    int Run(int x, int[] arr) {
        var a = x + 1;
        var b = arr[0];
        if (b > 0) {
            return o.M(a);
        }
        return b;
    }
}
""",
                ("class_decl", "method_decl", "array_read", "if_stmt", "object_call_stmt", "return_stmt"),
            ),
            (
                "ruby",
                """
class Box
  def run(x, arr)
    a = x + 1
    b = arr[0]
    if b > 0
      return o.m(a)
    end
    return b
  end
end
""",
                ("class_decl", "method_decl", "array_read", "if_stmt", "object_call_stmt", "return_stmt"),
            ),
        ]
        for lang, code, expected_ops in cases:
            with self.subTest(lang=lang):
                rows = parse_stage1(lang, code)
                assert_valid_gir_invariants(self, rows, f"{lang}-core")
                present_ops = {r["operation"] for r in rows}
                for expected in expected_ops:
                    self.assertIn(expected, present_ops, f"{lang}: missing {expected} in {sorted(present_ops)}")


class TestCommonParserSharedHandlers(unittest.TestCase):
    def test_common_parser_exports_shared_handlers(self):
        for attr in (
            "is_comment", "is_identifier", "first_named_child",
            "obtain_literal_handler", "is_literal", "literal",
            "check_declaration_handler", "is_declaration", "declaration",
            "check_expression_handler", "is_expression", "expression",
            "check_statement_handler", "is_statement", "statement",
            "regular_literal", "regular_number_literal",
            "this_literal", "super_literal", "empty_statement",
            "binary_expression", "unary_expression", "ternary_expression",
            "return_statement", "break_statement", "continue_statement",
            "throw_statement", "await_expression",
            "if_statement", "while_statement", "dowhile_statement",
            "string_literal", "field_read_expression", "array_read_expression",
            "update_expression", "goto_statement", "yield_statement", "yield_expression",
        ):
            self.assertTrue(hasattr(common_parser.Parser, attr), f"missing common_parser.Parser.{attr}")

    def test_js_bare_return_override_preserved(self):
        rows = parse_stage1("javascript", "function f() { return; }")
        assert_valid_gir_invariants(self, rows, "js-bare-return")
        rets = _ops(rows, "return_stmt")
        self.assertEqual(len(rets), 1)
        self.assertEqual(rets[0].get("name"), "undefined")

    def test_java_constant_folding_override_preserved(self):
        rows = parse_stage1("java", "class C { int m() { int x = 1 + 2; return x; } }")
        assert_valid_gir_invariants(self, rows, "java-const-fold")
        assigns = [r for r in _ops(rows, "assign_stmt") if r.get("target") == "x"]
        self.assertTrue(any(r.get("operand") == "3" for r in assigns), f"expected constant fold 3, got {assigns}")

    def test_go_and_rust_deref_overrides_preserved(self):
        go_rows = parse_stage1("go", "package p\nfunc m(p *int) int { return *p }")
        assert_valid_gir_invariants(self, go_rows, "go-deref")
        self.assertTrue(_ops(go_rows, "mem_read"))

        rust_rows = parse_stage1("rust", "fn m(p: &i32) -> i32 { return *p; }")
        assert_valid_gir_invariants(self, rust_rows, "rust-deref")
        self.assertTrue(_ops(rust_rows, "mem_read"))

    def test_php_null_coalesce_override_preserved(self):
        rows = parse_stage1("php", "<?php $x = $a ?? $b;")
        assert_valid_gir_invariants(self, rows, "php-null-coalesce")
        self.assertTrue(_ops(rows, "if_stmt"))

    def test_shared_ternary_and_await_and_throw_and_loops(self):
        ts_rows = parse_stage1("typescript", "async function f(c: boolean) { let x = c ? 1 : 2; await g(); if (c) { throw e; } while (c) { break; } return x; }")
        assert_valid_gir_invariants(self, ts_rows, "ts-shared")
        ops = {r["operation"] for r in ts_rows}
        for op in ("if_stmt", "await_stmt", "throw_stmt", "while_stmt", "break_stmt", "return_stmt"):
            self.assertIn(op, ops)

        cs_rows = parse_stage1("csharp", "class C { int M(bool c) { int x = c ? 1 : 2; return x; } }")
        assert_valid_gir_invariants(self, cs_rows, "cs-ternary")
        self.assertTrue(_ops(cs_rows, "if_stmt"))

        rb_rows = parse_stage1("ruby", "x = c ? 1 : 2")
        assert_valid_gir_invariants(self, rb_rows, "rb-ternary")
        self.assertTrue(_ops(rb_rows, "if_stmt"))

        js_rows = parse_stage1("javascript", "do { x = 1; } while (c);")
        assert_valid_gir_invariants(self, js_rows, "js-dowhile")
        self.assertTrue(_ops(js_rows, "dowhile_stmt"))

    def test_shared_yield_across_languages(self):
        cases = [
            ("python", "def g(x):\n    yield x\n", None),
            ("javascript", "function* g(x) { yield x; }", None),
            ("typescript", "function* g(x: number) { yield x; }", None),
            ("arkts", "function* g(x: number) { yield x; }", arkts_parser.Parser),
            ("php", "<?php function g($x) { yield $x; }", None),
            ("csharp", "class C { System.Collections.IEnumerable G(int x) { yield return x; } }", None),
            ("ruby", "def g(x)\n  yield x\nend\n", None),
        ]
        for lang, code, override in cases:
            with self.subTest(lang=lang):
                rows = parse_stage1(lang, code, parser_override=override)
                assert_valid_gir_invariants(self, rows, f"{lang}-yield")
                yields = _ops(rows, "yield_stmt")
                self.assertEqual(len(yields), 1, f"{lang}: expected 1 yield_stmt, got {rows}")
                self.assertTrue(yields[0].get("name"), f"{lang}: empty yield name in {yields[0]}")

    def test_shared_goto_across_languages(self):
        cases = [
            ("c", "void f() { goto end; end: return; }", "end"),
            ("go", "package p\nfunc f() { goto end\nend:\n return }", "end"),
            ("php", "<?php function f() { goto end; end: return; }", "end"),
            ("csharp", "class C { void F(int x) { switch (x) { case 1: goto case 2; case 2: break; } } }", "case 2"),
        ]
        for lang, code, expected_name in cases:
            with self.subTest(lang=lang):
                rows = parse_stage1(lang, code)
                assert_valid_gir_invariants(self, rows, f"{lang}-goto")
                gotos = _ops(rows, "goto_stmt")
                self.assertEqual(len(gotos), 1, f"{lang}: expected 1 goto_stmt, got {rows}")
                self.assertEqual(gotos[0].get("name"), expected_name)

    def test_shared_update_expression_across_languages(self):
        cases = [
            ("java", "class C { void f() { int x = 0; int a = ++x; int b = x++; o.f++; arr[0]++; } }", None),
            ("javascript", "function f() { let x = 0; let a = ++x; let b = x++; o.f++; arr[0]++; }", None),
            ("typescript", "function f() { let x = 0; let a = ++x; let b = x++; o.f++; arr[0]++; }", None),
            ("arkts", "function f() { let x = 0; let a = ++x; let b = x++; o.f++; arr[0]++; }", arkts_parser.Parser),
            ("php", "<?php function f() { $x = 0; $a = ++$x; $b = $x++; $o->f++; $arr[0]++; }", None),
        ]
        for lang, code, override in cases:
            with self.subTest(lang=lang):
                rows = parse_stage1(lang, code, parser_override=override)
                assert_valid_gir_invariants(self, rows, f"{lang}-update")
                self.assertTrue(_ops(rows, "field_read"), f"{lang}: missing field_read")
                self.assertTrue(_ops(rows, "field_write"), f"{lang}: missing field_write")
                self.assertTrue(_ops(rows, "array_read"), f"{lang}: missing array_read")
                self.assertTrue(_ops(rows, "array_write"), f"{lang}: missing array_write")
                plus_assigns = [r for r in _ops(rows, "assign_stmt") if r.get("operator") == "+" and r.get("operand2") == "1"]
                self.assertEqual(len(plus_assigns), 4, f"{lang}: expected 4 increment ops, got {plus_assigns}")

    def test_csharp_label_statement_parses_body_once(self):
        rows = parse_stage1("csharp", "class C { void F() { done: x = 1; } }")
        assert_valid_gir_invariants(self, rows, "csharp-label")
        self.assertEqual(len(_ops(rows, "label_stmt")), 1)
        writes = [r for r in _ops(rows, "assign_stmt") if r.get("target") == "x" and r.get("operand") == "1"]
        self.assertEqual(len(writes), 1, f"labeled statement body duplicated: {writes}")

    def test_arkts_inherits_typescript_parser_and_core_constructs(self):
        self.assertTrue(issubclass(arkts_parser.Parser, typescript_parser.Parser))
        self.assertEqual(arkts_parser.Parser.IDENTIFIER_NODE_TYPES, common_parser.Parser.IDENTIFIER_NODE_TYPES)
        p = arkts_parser.Parser(_OPTIONS, types.SimpleNamespace(original_path="test.ets"))
        self.assertNotIn("shorthand_property_identifier", p._literal_map)
        rows = parse_stage1(
            "arkts",
            "class Demo { run(x: number): number { let y = x + 1; this.v = arr[0]; return this.h(y); } }",
            parser_override=arkts_parser.Parser,
        )
        assert_valid_gir_invariants(self, rows, "arkts-core")
        ops = {r["operation"] for r in rows}
        for op in ("class_decl", "method_decl", "field_write", "array_read", "object_call_stmt", "return_stmt"):
            self.assertIn(op, ops)

    def test_batch2a_multilang_gir_fixes(self):
        # 1. JS template string interpolation + plain template + non-global reassignment
        js_rows = parse_stage1("javascript", "let x = 0; x = `hi ${a} and ${b}`; let p = `plain`;")
        assert_valid_gir_invariants(self, js_rows, "js-2a")
        self.assertTrue(any(r.get("operator") == "+" for r in _ops(js_rows, "assign_stmt")))
        plain_assigns = [r for r in _ops(js_rows, "assign_stmt") if r.get("target") == "p"]
        self.assertTrue(any(r.get("operand") == '"plain"' for r in plain_assigns), plain_assigns)
        x_decls = [r for r in _ops(js_rows, "variable_decl") if r.get("name") == "x"]
        self.assertFalse(any("global" in str(r.get("attrs", "")) for r in x_decls), x_decls)

        # 2. TS template string interpolation + object literal as new_object + field_write
        ts_rows = parse_stage1("typescript", "const s = `hi ${a}`; const o = { a: x, b, m() {}, ...rest };")
        assert_valid_gir_invariants(self, ts_rows, "ts-2a")
        self.assertTrue(any(r.get("operator") == "+" for r in _ops(ts_rows, "assign_stmt")))
        self.assertTrue(_ops(ts_rows, "new_object"))
        ts_fws = {r.get("field") for r in _ops(ts_rows, "field_write")}
        self.assertTrue({"a", "b", "m"}.issubset(ts_fws), ts_fws)
        self.assertTrue(_ops(ts_rows, "record_extend"))

        # 3. Java expression field initializer keeps operator assign_stmt in init body
        java_rows = parse_stage1("java", "class C { int x = a + b; }")
        assert_valid_gir_invariants(self, java_rows, "java-2a")
        self.assertTrue(any(r.get("operator") == "+" for r in _ops(java_rows, "assign_stmt")))
        self.assertFalse(any(str(r.get("field", "")).startswith("%v") for r in _ops(java_rows, "field_write")))

        # 4. Python empty string argument preserved (does not shift subsequent args)
        py_rows = parse_stage1("python", 'f("", x)')
        assert_valid_gir_invariants(self, py_rows, "py-2a")
        py_calls = _ops(py_rows, "call_stmt")
        self.assertEqual(len(py_calls), 1)
        self.assertEqual(py_calls[0].get("positional_args"), '[\'""\', \'x\']')

        # 5. Go slice_read, type_cast_stmt, addr_of, switch break, multi-return, composite literal, struct_decl
        go_code = """package p
type S struct { A int; B string }
type I interface { M() }
func f(x any, arr []int) (int, int) {
    s := arr[1:2]
    _ = s
    p := &arr
    _ = p
    t := x.(int)
    _ = t
    st := S{A: 1, B: "ok"}
    _ = st
    m := map[string]int{"k": 2}
    _ = m
    switch 1 {
    case 1:
        g()
    default:
        h()
    }
    return 1, 2
}
"""
        go_rows = parse_stage1("go", go_code)
        assert_valid_gir_invariants(self, go_rows, "go-2a")
        self.assertTrue(_ops(go_rows, "slice_read"))
        self.assertTrue(_ops(go_rows, "type_cast_stmt"))
        self.assertTrue(_ops(go_rows, "addr_of"))
        self.assertTrue(_ops(go_rows, "struct_decl"))
        self.assertTrue(_ops(go_rows, "interface_decl"))
        self.assertTrue(_ops(go_rows, "new_record"))
        self.assertTrue(_ops(go_rows, "record_write"))
        self.assertTrue(_ops(go_rows, "new_object"))
        self.assertTrue(len(_ops(go_rows, "break_stmt")) >= 2)
        self.assertEqual(len(_ops(go_rows, "return_stmt")), 1)
        self.assertTrue(_ops(go_rows, "new_array"))

        # 6. Rust let x = if/match/loop captures value + self_parameter skipped
        rs_code = """
struct S;
impl S {
    fn m(&self, a: i32) -> i32 {
        let x = if a > 0 { 1 } else { 2 };
        let y = match x { 1 => 10, _ => 20 };
        let z = loop { break y; };
        z
    }
}
"""
        rs_rows = parse_stage1("rust", rs_code)
        assert_valid_gir_invariants(self, rs_rows, "rust-2a")
        params = [r.get("name") for r in _ops(rs_rows, "parameter_decl")]
        self.assertEqual(params, ["a"], params)
        for target in ("x", "y", "z"):
            assigns = [r for r in _ops(rs_rows, "assign_stmt") if r.get("target") == target]
            self.assertTrue(assigns and assigns[0].get("operand"), f"missing value for {target}: {assigns}")

        # 7. PHP catch_clause, addr_of, array_write
        php_rows = parse_stage1("php", "<?php $r =& $a; $arr = [1, 2]; try {} catch (E $e) {}")
        assert_valid_gir_invariants(self, php_rows, "php-2a")
        self.assertTrue(_ops(php_rows, "addr_of"))
        self.assertTrue(_ops(php_rows, "array_write"))
        self.assertTrue(_ops(php_rows, "catch_clause"))

        # 8. Smali positional_args, catch_clause, .param doesn't overwrite p1, move-result has no bogus operator
        smali_code = """
.class public LC;
.super Ljava/lang/Object;
.method public f(I)I
    .locals 1
    .param p1, "arg"
    :try_start
    invoke-virtual {p0, p1}, LC;->g(I)I
    move-result v0
    :try_end
    .catchall {:try_start .. :try_end} :handler
    return v0
    :handler
    return p1
.end method
"""
        smali_rows = parse_stage1("smali", smali_code)
        assert_valid_gir_invariants(self, smali_rows, "smali-2a")
        calls = _ops(smali_rows, "call_stmt")
        self.assertTrue(calls and calls[0].get("positional_args"), calls)
        self.assertFalse(any(r.get("target") == "p1" for r in _ops(smali_rows, "assign_stmt")))
        self.assertFalse(any(r.get("operator") in ("result", "exception") for r in _ops(smali_rows, "assign_stmt")))
        self.assertTrue(_ops(smali_rows, "catch_clause"))

        # 9. LLVM positional_args + extractvalue index matches insertvalue
        llvm_code = """
define i32 @f(i32 %x) {
entry:
    %a = insertvalue { i32, i32 } undef, i32 %x, 0
    %b = extractvalue { i32, i32 } %a, 0
    %c = call i32 @g(i32 %b)
    ret i32 %c
}
"""
        llvm_rows = parse_stage1("llvm", llvm_code)
        assert_valid_gir_invariants(self, llvm_rows, "llvm-2a")
        llvm_calls = _ops(llvm_rows, "call_stmt")
        self.assertTrue(llvm_calls and llvm_calls[0].get("positional_args"), llvm_calls)
        ext = _ops(llvm_rows, "array_read")
        self.assertTrue(ext and str(ext[0].get("index")) == "0", ext)

        # 10. ABC stownbyname receiver/key order + callthis*withname -> object_call_stmt
        abc_code = """
.function any &m&.f(any a0, any a1, any a2) <static> {
    stownbyname 0x0, "k", v0
    callthis1withname 0x1, "foo", v0, v1
    return
}
"""
        abc_rows = parse_stage1("abc", abc_code)
        assert_valid_gir_invariants(self, abc_rows, "abc-2a")
        rws = _ops(abc_rows, "record_write")
        self.assertTrue(rws and rws[0].get("receiver_record") == "v0" and rws[0].get("key") == '"k"', rws)
        ocalls = _ops(abc_rows, "object_call_stmt")
        self.assertTrue(ocalls and ocalls[0].get("receiver") == "v0", ocalls)

        # 11. C struct fn-ptr field name + stacked switch case
        c_rows = parse_stage1("c", "struct S { int (*read)(int); }; void f(int x) { switch(x) { case 1: case 2: g(); break; } }")
        assert_valid_gir_invariants(self, c_rows, "c-2a")
        self.assertTrue(any(r.get("name") == "read" for r in _ops(c_rows, "variable_decl")))
        cases = _ops(c_rows, "case_stmt")
        self.assertEqual([str(c.get("condition")) for c in cases], ["1", "2"], cases)

        # 12. Ruby symbols, nil, string interpolation, implicit return
        rb_rows = parse_stage1("ruby", 'def f(a)\n  x = :sym\n  y = nil\n  s = "hi #{a}!"\n  s\nend\n')
        assert_valid_gir_invariants(self, rb_rows, "ruby-2a")
        self.assertTrue(any(r.get("operator") == "+" for r in _ops(rb_rows, "assign_stmt")))
        self.assertTrue(any(r.get("target") == "x" and r.get("operand") == ":sym" for r in _ops(rb_rows, "assign_stmt")))
        self.assertTrue(any(r.get("target") == "y" and r.get("operand") == "nil" for r in _ops(rb_rows, "assign_stmt")))
        self.assertTrue(any(r.get("name") == "s" for r in _ops(rb_rows, "return_stmt")))

    def test_go_composite_literal_no_double_parse(self):
        go_struct = parse_stage1(
            "go",
            "package main\nfunc f() { s := User{Name: getUser()}; _ = s }\n",
        )
        struct_calls = [r.get("name") for r in _ops(go_struct, "call_stmt")]
        self.assertEqual(struct_calls, ["getUser"])

        go_map = parse_stage1(
            "go",
            "package main\nfunc f() { m := map[string]int{getKey(): getVal()}; _ = m }\n",
        )
        map_calls = [r.get("name") for r in _ops(go_map, "call_stmt")]
        self.assertEqual(sorted(map_calls), ["getKey", "getVal"])


class TestLangParserCorpus(unittest.TestCase):
    def test_corpus_stage1_invariants(self):
        root = os.path.join(init_test.TEST_DIR, "lang_parser")
        parsed_count = 0
        for dir_name, lang_name in sorted(_CORPUS_DIR_TO_LANG.items()):
            lang = _LANG_TABLE_BY_NAME[lang_name]
            exts = tuple(lang.extension)
            dir_path = os.path.join(root, dir_name)
            if not os.path.isdir(dir_path):
                continue
            for file_name in sorted(os.listdir(dir_path)):
                if not file_name.endswith(exts):
                    continue
                file_path = os.path.join(dir_path, file_name)
                if not os.path.isfile(file_path) or os.path.getsize(file_path) > _CORPUS_MAX_BYTES:
                    continue
                with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                    code = f.read()
                if not code.strip():
                    continue
                with self.subTest(lang=lang_name, file=file_name):
                    rows = parse_stage1(lang_name, code, file_path=file_path)
                    assert_valid_gir_invariants(self, rows, f"{lang_name}:{file_name}")
                    parsed_count += 1
        self.assertGreaterEqual(parsed_count, 200)


if __name__ == "__main__":
    unittest.main()
