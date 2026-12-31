#!/usr/bin/env python3

import os
import subprocess
import sys
import tempfile
import unittest
from ctypes import c_void_p, cdll
from pathlib import Path
from types import SimpleNamespace

import tree_sitter

from tests import _bootstrap  # noqa: F401
from tests._bootstrap import parse_lang, walk_dicts

from lian.common_structs import BitVectorManager, StmtStatus, Symbol, SymbolStateSpace
from lian.config import config, lang_config
from lian.config.constants import LIAN_INTERNAL
from lian.core.stmt_states import StmtStates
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
from lian.lang.lang_analysis import GIRProcessing
from lian.util.data_model import DataModel


def parse_csharp(code):
    return parse_lang("csharp", code, path="attr.cs")


def _parse_ts(code: str):
    return parse_lang("typescript", code, path="test.ts")


def _make_ts_parser(lang_name):
    return tree_sitter.Parser(lang_config.load_tree_sitter_language(lang_name))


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


class TestCParserArrayDataType(unittest.TestCase):
    def parse_c_gir(self, code: str):
        language = lang_config.load_tree_sitter_language("c")
        parser = tree_sitter.Parser(language)
        tree = parser.parse(code.encode("utf8"))

        options = type("Options", (), {
            "debug": False,
            "print_stmts": False,
            "strict_parse_mode": False,
        })()
        unit_info = type("UnitInfo", (), {"original_path": "array_decl_test.c"})()
        statements = []
        c_parser.Parser(options, unit_info).parse_gir(tree.root_node, statements)
        return statements

    def test_array_declaration_data_type_keeps_declared_size(self):
        statements = self.parse_c_gir(
            "int arr[3];\n"
            "int matrix[2][4];\n"
            "int *ptrs[5];\n"
        )

        decls = [stmt["variable_decl"] for stmt in statements if "variable_decl" in stmt]
        self.assertEqual(decls[0]["data_type"], "int[3]")
        self.assertEqual(decls[1]["data_type"], "int[2][4]")
        self.assertEqual(decls[2]["data_type"], "int*[5]")

    def test_multidimensional_array_initializer_stays_array(self):
        statements = self.parse_c_gir(
            "int matrix[2][3] = {{1, 2, 3}, {4, 5, 6}};\n"
        )

        operations = [
            next(iter(stmt.keys()))
            for stmt in statements
            if isinstance(stmt, dict) and stmt
        ]
        new_arrays = [stmt["new_array"] for stmt in statements if "new_array" in stmt]
        empty_type_structs = [
            stmt["new_struct"]
            for stmt in statements
            if "new_struct" in stmt and not stmt["new_struct"].get("data_type")
        ]

        self.assertGreaterEqual(len(new_arrays), 3)
        self.assertNotIn("new_struct", operations)
        self.assertEqual(empty_type_structs, [])

    def test_struct_initializer_with_array_field_stays_struct(self):
        statements = self.parse_c_gir(
            "struct Buffer { int data[4]; int *cursor; };\n"
            "struct Buffer buf = {{3, 1, 4, 1}, 0};\n"
        )

        struct_news = [stmt["new_struct"] for stmt in statements if "new_struct" in stmt]
        self.assertTrue(
            any(stmt.get("data_type") == "Buffer" for stmt in struct_news),
            msg=f"new_struct statements: {struct_news}",
        )

    def test_anonymous_struct_array_initializer_keeps_element_type(self):
        statements = self.parse_c_gir(
            'static struct { const char *s; int c; } keys[] = {{"x", 1}, {0, 0}};\n'
        )

        struct_news = [stmt["new_struct"] for stmt in statements if "new_struct" in stmt]
        empty_type_structs = [stmt for stmt in struct_news if not stmt.get("data_type")]

        self.assertEqual(empty_type_structs, [])
        self.assertGreaterEqual(len(struct_news), 2)
        self.assertTrue(
            all(stmt.get("data_type", "").startswith("%vv") for stmt in struct_news),
            msg=f"new_struct statements: {struct_news}",
        )


class TestCppParserEntrypoints(unittest.TestCase):
    def test_cpp_qualified_method_is_available_for_entry_point_selection(self):
        lang = next(item for item in lang_config.LANG_TABLE if item.name == "cpp")
        parser = tree_sitter.Parser(lang_config.load_tree_sitter_language("cpp"))
        tree = parser.parse(b"int ProfileModel::importProfilesFromZip() { return 0; }")
        options = type("Options", (), {
            "debug": False,
            "print_stmts": False,
            "strict_parse_mode": False,
        })()
        unit_info = type("UnitInfo", (), {"original_path": "profile_model.cpp"})()
        statements = []

        lang.parser(options, unit_info).parse_gir(tree.root_node, statements)

        self.assertIn(
            "ProfileModel::importProfilesFromZip",
            [stmt["method_decl"]["name"] for stmt in statements if "method_decl" in stmt],
        )

    def test_cpp_constructor_declaration_without_a_type_does_not_abort_parsing(self):
        lang = next(item for item in lang_config.LANG_TABLE if item.name == "cpp")
        parser = tree_sitter.Parser(lang_config.load_tree_sitter_language("cpp"))
        tree = parser.parse(
            b"class ProfileModel { public: ProfileModel(int value); };"
            b"int parseable_function() { return 0; }"
        )
        options = type("Options", (), {
            "debug": False,
            "print_stmts": False,
            "strict_parse_mode": False,
        })()
        unit_info = type("UnitInfo", (), {"original_path": "profile_model.cpp"})()
        statements = []

        lang.parser(options, unit_info).parse_gir(tree.root_node, statements)

        self.assertIn(
            "parseable_function",
            [stmt["method_decl"]["name"] for stmt in statements if "method_decl" in stmt],
        )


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
        writes = [s["field_write"] for s in stmts if "field_write" in s]
        self.assertEqual(len(writes), 15)

        many_literals = [f"k{i}: {i}" for i in range(config.MAX_STATE_FIELDS + 10)]
        many_literals.append("tailDyn: foo()")
        code2 = "const big = { " + ", ".join(many_literals) + " };\n"
        stmts2 = _parse_ts(code2)
        writes2 = [s["field_write"] for s in stmts2 if "field_write" in s]
        self.assertEqual(len(writes2), config.MAX_STATE_FIELDS + 1)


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


class TestParallelFrontendParsing(unittest.TestCase):

    def test_gir_parser_caches_ast_parser_per_language(self):
        from unittest.mock import patch
        from lian.lang.lang_analysis import GIRParser

        c_lang = next(l for l in lang_config.LANG_TABLE if l.name == "c")
        gir_parser = GIRParser(SimpleNamespace(quiet=True, debug=False), None, None, "")
        call_count = 0
        orig_load = lang_config.load_tree_sitter_language

        def counted_load(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            return orig_load(*args, **kwargs)

        with patch("lian.config.lang_config.load_tree_sitter_language", side_effect=counted_load):
            p1 = gir_parser.obtain_ast_parser(c_lang)
            p2 = gir_parser.obtain_ast_parser(c_lang)

        self.assertIs(p1, p2)
        self.assertEqual(call_count, 1)

    def test_load_tree_sitter_language_pypi_priority_fallback_and_zero_warnings(self):
        import types
        import warnings
        from unittest.mock import patch

        # 1. PyPI package takes priority over .so without invoking load_library
        real_so = next(l for l in lang_config.LANG_TABLE if l.name == "python").so_path
        lib = cdll.LoadLibrary(real_so)
        fn = lib.tree_sitter_python
        fn.restype = c_void_p
        fake_mod = types.SimpleNamespace(language=lambda: lang_config._wrap_language_ptr(fn()))
        so_called = False

        def fail_load(_path):
            nonlocal so_called
            so_called = True
            raise AssertionError("should not fall back to .so when PyPI grammar is available")

        with patch.dict(sys.modules, {"tree_sitter_python": fake_mod}):
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("LIAN_PARSER_BACKEND", None)
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always", DeprecationWarning)
                    lang_obj = lang_config.load_tree_sitter_language("python", load_library=fail_load)
                    self.assertIsInstance(lang_obj, tree_sitter.Language)
                    self.assertFalse(so_called)
                    dep_msgs = [str(w.message) for w in caught if issubclass(w.category, DeprecationWarning)]
                    self.assertEqual(dep_msgs, [])

        # 2. LIAN_PARSER_BACKEND=so forces .so fallback via PyCapsule with zero DeprecationWarnings
        with patch.dict(os.environ, {"LIAN_PARSER_BACKEND": "so"}):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", DeprecationWarning)
                lang_obj = lang_config.load_tree_sitter_language("python")
                self.assertIsInstance(lang_obj, tree_sitter.Language)
                dep_msgs = [str(w.message) for w in caught if issubclass(w.category, DeprecationWarning)]
                self.assertEqual(dep_msgs, [])

        # 3. Missing PyPI package + missing .so raises actionable FileNotFoundError
        with patch.dict(os.environ, {"LIAN_PARSER_BACKEND": "so"}):
            with self.assertRaises(FileNotFoundError) as ctx:
                lang_config.load_tree_sitter_language("python", so_path="/nonexistent/python.so")
            self.assertIn("pip install tree-sitter-python", str(ctx.exception))
            self.assertFalse(lang_config.is_language_available("python", so_path="/nonexistent/python.so"))
            self.assertTrue(lang_config.is_language_available("python"))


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


class TestLanguageParsersRegression(unittest.TestCase):
    def _parse_lang(self, lang_name, parser_cls, code_str):
        return parse_lang(lang_name, code_str, path=f"test.{lang_name}", parser_override=parser_cls)

    def test_c_and_cpp_parsers(self):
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

    def test_go_parser(self):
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

    def test_java_parser(self):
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

    def test_csharp_parser(self):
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

    def test_js_and_ts_parsers(self):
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

    def test_python_and_ruby_parsers(self):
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

    def test_php_parser(self):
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

    def test_rust_parser(self):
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

    def test_arkts_abc_llvm_smali_mir_parsers(self):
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

    def test_arkts_inherits_ts_new_object_and_template_string(self):
        # 5. ArkTS inherits TS new_object and template string interpolation cleanly
        ak_stmts = parse_lang("typescript", "const o = { a: x, b }; const s = `hi ${x}`;", "demo.ets", parser_override=arkts_parser.Parser)
        all_ak = list(walk_dicts(ak_stmts))
        self.assertTrue(any("new_object" in d for d in all_ak))
        self.assertTrue(any("assign_stmt" in d and d["assign_stmt"].get("operator") == "+" for d in all_ak))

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

    def test_rust_use_wildcard_emits_dotted_source(self):
        parser = tree_sitter.Parser(lang_config.load_tree_sitter_language("rust"))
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
            parser = tree_sitter.Parser(lang_config.load_tree_sitter_language(lang_name))
            tree = parser.parse(b'export * as from "mod";\n')
            options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
            statements = []
            parser_cls.Parser(options, SimpleNamespace(original_path="bad.js")).parse_gir(tree.root_node, statements)
            self.assertIsInstance(statements, list)

    def test_go_composite_literal_flattens_without_block_error(self):
        from lian.lang import go_parser
        from lian.lang.lang_analysis import GIRProcessing

        parser = tree_sitter.Parser(lang_config.load_tree_sitter_language("go"))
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

        parser = tree_sitter.Parser(lang_config.load_tree_sitter_language("csharp"))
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

        parser = tree_sitter.Parser(lang_config.load_tree_sitter_language("php"))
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

        parser = tree_sitter.Parser(lang_config.load_tree_sitter_language("ruby"))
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

        parser = tree_sitter.Parser(lang_config.load_tree_sitter_language("php"))
        tree = parser.parse(
            b"<?php\nprint 'hello';\n$v = match ($x) { default => 1, , };\n$v2 = match ($x) { ; };\n"
        )
        options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
        php_stmts = []
        php_parser.Parser(options, SimpleNamespace(original_path="m.php")).parse_gir(tree.root_node, php_stmts)
        self.assertGreater(len(php_stmts), 0)
        pickle.dumps(php_stmts)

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


class TestBatch3FrontendAuditFixes(unittest.TestCase):
    _parse_lang = TestLanguageParsersRegression._parse_lang

    def test_rust_tail_if_match_loop_preserve_values(self):
        from lian.lang import rust_parser

        stmts = self._parse_lang(
            "rust",
            rust_parser.Parser,
            "fn f_if(c: bool, x: i32, y: i32) -> i32 { if c { x } else { y } }\n"
            "fn f_match(k: i32, x: i32, y: i32) -> i32 { match k { 1 => x, _ => y } }\n"
            "fn f_loop(x: i32) -> i32 { loop { break x; } }\n"
            "fn f_stmt(c: bool, x: i32) { if c { x; }; }\n",
        )
        methods = {s["method_decl"]["name"]: s["method_decl"]["body"] for s in stmts if "method_decl" in s}
        for name in ("f_if", "f_match", "f_loop"):
            rets = [s["return_stmt"]["name"] for s in methods[name] if "return_stmt" in s]
            self.assertTrue(rets and rets[-1], f"{name} lost tail return value: {methods[name]}")
        self.assertFalse(any("return_stmt" in s for s in methods["f_stmt"]))

    def test_java_and_ts_field_initializers_do_not_turn_temp_assign_into_field_write(self):
        from lian.lang import java_parser, typescript_parser

        j_stmts = self._parse_lang("java", java_parser.Parser, "class C { int x = ++y; }\n")
        j_cls = next(s["class_decl"] for s in j_stmts if "class_decl" in s)
        j_init = next(m["method_decl"]["body"] for m in j_cls["methods"] if m["method_decl"]["name"] == "%class_init")
        j_fields = [s["field_write"]["field"] for s in j_init if "field_write" in s]
        self.assertEqual(j_fields, ["x"])

        ts_stmts = self._parse_lang("typescript", typescript_parser.Parser, "class C { s = `${a}`; n = y++; }\n")
        ts_cls = next(s["class_decl"] for s in ts_stmts if "class_decl" in s)
        ts_fields = [s["field_write"]["field"] for s in ts_cls["init"] if "field_write" in s]
        self.assertEqual(ts_fields, ["s", "n"])

    def test_ts_arkts_object_computed_keys_methods_decorators_and_var_types(self):
        from lian.lang import arkts_parser, typescript_parser

        ts_stmts = self._parse_lang(
            "typescript",
            typescript_parser.Parser,
            "const o = { [getKey()]: tainted };\n"
            "const o1 = { run() { return a; } };\n"
            "const o2 = { run() { return b; } };\n",
        )
        self.assertTrue(any(s.get("call_stmt", {}).get("name") == "getKey" for s in ts_stmts))
        self.assertFalse(any(s.get("field_write", {}).get("field") == "[getKey()]" for s in ts_stmts))
        method_names = [s["method_decl"]["name"] for s in ts_stmts if "method_decl" in s]
        self.assertEqual(len(method_names), 2)
        self.assertEqual(len(set(method_names)), 2)

        ark_stmts = self._parse_lang(
            "typescript",
            arkts_parser.Parser,
            "@Component()\nclass MyPage {}\nlet svc: MyService = getService();\n",
        )
        cls = next(s["class_decl"] for s in ark_stmts if "class_decl" in s)
        self.assertIn("@Component()", cls["attrs"])
        self.assertFalse(any(s.get("call_stmt", {}).get("name") == "Component" for s in ark_stmts))
        vdecl = next(s["variable_decl"] for s in ark_stmts if "variable_decl" in s and s["variable_decl"]["name"] == "svc")
        self.assertEqual(vdecl.get("data_type"), "MyService")

    def test_go_empty_case_break_no_struct_double_parse_and_nested_literals(self):
        from lian.lang import go_parser

        stmts = self._parse_lang(
            "go",
            go_parser.Parser,
            "package p\n"
            "type S struct { buf [N + 1]byte }\n"
            "func f(x int, tainted string) {\n"
            "  switch x {\n"
            "  case 1:\n"
            "  case 2:\n"
            "    sink(tainted)\n"
            "  }\n"
            '  m := map[string]User{"u": {Name: tainted, Role: "user"}}\n'
            '  o := Outer{Inner: {Secret: tainted, Pub: "ok"}}\n'
            "  _ = m; _ = o\n"
            "}\n",
        )
        # struct field type [N + 1]byte parsed only once
        plus_assigns = [s for s in stmts if s.get("assign_stmt", {}).get("operator") == "+"]
        self.assertEqual(len(plus_assigns), 1)

        fn_body = next(s["method_decl"]["body"] for s in stmts if "method_decl" in s)
        sw = next(s["switch_stmt"] for s in fn_body if "switch_stmt" in s)
        case1 = sw["body"][0]["case_stmt"]
        self.assertEqual(case1["body"], [{"break_stmt": {}}])

        # nested untyped literal_value keeps tainted fields
        fws = [s["field_write"] for s in fn_body if "field_write" in s]
        self.assertTrue(any(fw["field"] == "Name" and fw["source"] == "tainted" for fw in fws))
        self.assertTrue(any(fw["field"] == "Secret" and fw["source"] == "tainted" for fw in fws))

    def test_ruby_ensure_not_implicit_return_and_multistmt_interpolation(self):
        from lian.lang import ruby_parser

        stmts = self._parse_lang(
            "ruby",
            ruby_parser.Parser,
            "def f(x)\n"
            "  x + 1\n"
            "rescue => e\n"
            "  0\n"
            "ensure\n"
            "  cleanup()\n"
            "end\n"
            's = "hi #{a = 1; a + b}"\n',
        )
        fn_body = next(s["method_decl"]["body"] for s in stmts if "method_decl" in s)
        plus_target = next(s["assign_stmt"]["target"] for s in fn_body if s.get("assign_stmt", {}).get("operator") == "+")
        rets = [s["return_stmt"]["name"] for s in fn_body if "return_stmt" in s]
        self.assertEqual(rets, [plus_target])
        self.assertTrue(any(s.get("assign_stmt", {}).get("operator") == "+" and s["assign_stmt"].get("operand2") == "b" for s in stmts))



if __name__ == "__main__":
    unittest.main()
