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
from lian.lang import arkts_parser, common_parser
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
