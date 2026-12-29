#!/usr/bin/env python3
import builtins
import os
import sys
import tempfile
from ctypes import c_void_p, cdll
from pathlib import Path
from types import SimpleNamespace

if not hasattr(builtins, "profile"):
    builtins.profile = lambda func: func

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_PATH = str(REPO_ROOT / "src")
if SRC_PATH not in sys.path:
    sys.path.insert(0, SRC_PATH)

TEST_DIR = str(REPO_ROOT / "tests")
FIXTURES_DIR = str(REPO_ROOT / "tests" / "fixtures")
TMP_DIR = tempfile.gettempdir()
OUTPUT_DIR = os.path.join(TMP_DIR, "lian_workspace")

_TS_SYMBOL = {"csharp": "tree_sitter_c_sharp"}
_LANG_CACHE = {}


def parse_lang(lang_name: str, code: str, path: str = "test_file", parser_override=None):
    import tree_sitter
    from lian.config import lang_config
    from lian.lang import (
        abc_parser,
        c_parser,
        csharp_parser,
        go_parser,
        java_parser,
        javascript_parser,
        llvm_parser,
        php_parser,
        python_parser,
        ruby_parser,
        rust_parser,
        smali_parser,
        typescript_parser,
    )

    parser_cls = {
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
    if lang_name not in _LANG_CACHE:
        lang = next(item for item in lang_config.LANG_TABLE if item.name == lang_name)
        lib = cdll.LoadLibrary(lang.so_path)
        sym = _TS_SYMBOL.get(lang_name, f"tree_sitter_{lang_name}")
        fn = getattr(lib, sym)
        fn.restype = c_void_p
        _LANG_CACHE[lang_name] = tree_sitter.Language(fn())
    ts_parser = tree_sitter.Parser(_LANG_CACHE[lang_name])
    tree = ts_parser.parse(code.encode("utf-8"))
    options = SimpleNamespace(debug=False, print_stmts=False, strict_parse_mode=False)
    unit_info = SimpleNamespace(original_path=path)
    statements = []
    cls = parser_override or parser_cls[lang_name]
    cls(options, unit_info).parse_gir(tree.root_node, statements)
    return statements


def walk_dicts(obj):
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from walk_dicts(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk_dicts(item)
