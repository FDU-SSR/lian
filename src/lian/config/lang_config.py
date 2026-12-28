from dataclasses import dataclass
import os
from lian.config.config import LANG_SO_DIR
from lian.platform_rules import parser_filename, platform_key
from lian.lang import (
    abc_parser,
    c_parser,
    csharp_parser,
    go_parser,
    java_parser,
    javascript_parser,
    python_parser,
    ruby_parser,
    php_parser,
    llvm_parser,
    rust_parser,
    smali_parser,
    typescript_parser,
)
import platform
from lian.util import util

@dataclass
class LangConfig:
    name     : str
    parser   : object
    extension: list     = None
    so_path  : str      = ""


LANG_TABLE = [
    LangConfig(name = "abc", extension = [".txt"], parser = abc_parser.Parser),
    LangConfig(name = "c", extension = [".c", ".h", ".i",], parser = c_parser.Parser),
    LangConfig(name = "cpp", extension = [".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".ii"], parser = c_parser.Parser),
    LangConfig(name = "csharp", extension = [".cs"], parser = csharp_parser.Parser),
    LangConfig(name = "go", extension = [".go"], parser = go_parser.Parser),
    LangConfig(name = "java", extension = [".java"], parser = java_parser.Parser),
    LangConfig(name = "javascript", extension = [".js"], parser = javascript_parser.Parser),
    LangConfig(name = "python", extension = [".py"], parser = python_parser.Parser),
    LangConfig(name = "php", extension = [".php"], parser = php_parser.Parser),
    LangConfig(name = "ruby", extension = [".rb"], parser = ruby_parser.Parser),
    LangConfig(name = "rust", extension = [".rs"], parser = rust_parser.Parser),
    LangConfig(name = "smali", extension = [".smali"], parser = smali_parser.Parser),
    LangConfig(name = "typescript", extension = [".ts", ".tsx"], parser = typescript_parser.Parser),
    LangConfig(name = "llvm", extension = [".ll"], parser = llvm_parser.Parser),
]

def get_platform_key() -> str:
    return platform_key()

# 为每种语言设置正确的so文件路径
for lang in LANG_TABLE:
    # 使用当前系统检测到的目录，如果不存在则回退到默认目录
    lang.so_path = os.path.join(LANG_SO_DIR, get_platform_key(), parser_filename(lang.name))
    # 如果so文件不存在，就报错
    # if not os.path.exists(lang.so_path):
    #     util.error_and_quit(f"Failed to initialize the AST parser find so file \"{lang.so_path}\"")

LANG_EXTENSIONS = {}
EXTENSIONS_LANG = {}
def update_lang_extensions(lang_table, lang_list):
    global LANG_EXTENSIONS
    global EXTENSIONS_LANG

    LANG_EXTENSIONS.clear()
    EXTENSIONS_LANG.clear()

    for line in lang_table:
        LANG_EXTENSIONS[line.name] = list(line.extension or [])

    # Adjust the attribution of .h files
    if "c" in lang_list:
        if ".h" in LANG_EXTENSIONS.get("cpp", []):
            LANG_EXTENSIONS["cpp"].remove(".h")
    elif "cpp" in lang_list:
        if ".h" in LANG_EXTENSIONS.get("c", []):
            LANG_EXTENSIONS["c"].remove(".h")
        if ".h" not in LANG_EXTENSIONS.get("cpp", []):
            LANG_EXTENSIONS.setdefault("cpp", []).append(".h")

    for lang, exts in LANG_EXTENSIONS.items():
        for each_ext in exts:
            if each_ext not in EXTENSIONS_LANG:
                EXTENSIONS_LANG[each_ext] = lang
