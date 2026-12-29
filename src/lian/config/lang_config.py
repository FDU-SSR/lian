from dataclasses import dataclass
import os
from lian.config.config import LANG_SO_DIR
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
    system = platform.system().lower()
    machine = platform.machine().lower()

    # ---------- Linux ----------
    if system == "linux":
        if machine in ("x86_64", "amd64"):
            return "linux_x86_64"
        if machine in ("i386", "i686"):
            return "linux_x86_32"
        # if machine in ("aarch64", "arm64"):
        #     return "linux_arm64"
        # if machine in ("armv7l", "armv6l"):
        #     return "linux_arm32"

    # ---------- Windows ----------
    if system == "windows":
        if machine in ("x86_64", "amd64"):
            return "windows_x86_64"
        if machine in ("x86", "i386", "i686"):
            return "windows_x86_32"

    # ---------- macOS ----------
    if system == "darwin":
        if machine == "x86_64":
            return "darwin_x86_64"
        if machine == "arm64":
            return "darwin_arm64"

    # ---------- Fallback ----------
    return "generic"

# 为每种语言设置正确的so文件路径
for lang in LANG_TABLE:
    # 使用当前系统检测到的目录，如果不存在则回退到默认目录
    lang.so_path = os.path.join(LANG_SO_DIR, get_platform_key(), f"{lang.name}.so")
    # 如果so文件不存在，就报错
    # if not os.path.exists(lang.so_path):
    #     util.error_and_quit(f"Failed to initialize the AST parser find so file \"{lang.so_path}\"")

LANG_EXTENSIONS = {}
EXTENSIONS_LANG = {}
AUTO_DETECT_SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules",
    ".venv", "venv", "lian_workspace", "dist", "build",
}
AUTO_DETECT_EXCLUDED_LANGS = {"abc"}


def detect_languages(in_paths) -> list[str]:
    if isinstance(in_paths, str):
        paths = [in_paths]
    else:
        paths = list(in_paths or ())

    ext_to_lang = {}
    for entry in LANG_TABLE:
        if entry.name in AUTO_DETECT_EXCLUDED_LANGS:
            continue
        for ext in (entry.extension or ()):
            ext_to_lang.setdefault(ext.lower(), entry.name)

    cpp_exts = {".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".ii"}
    found_exts = set()

    def _scan(path: str):
        if not path or os.path.islink(path):
            return
        if os.path.isfile(path):
            ext = os.path.splitext(path)[1].lower()
            if ext in ext_to_lang:
                found_exts.add(ext)
            return
        if not os.path.isdir(path):
            return
        stack = [path]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for item in it:
                        if item.is_dir(follow_symlinks=False):
                            if item.name not in AUTO_DETECT_SKIP_DIRS:
                                stack.append(item.path)
                        elif item.is_file(follow_symlinks=False):
                            ext = os.path.splitext(item.name)[1].lower()
                            if ext in ext_to_lang:
                                found_exts.add(ext)
            except OSError:
                continue

    for p in paths:
        _scan(p)

    detected = set()
    has_c = ".c" in found_exts or ".i" in found_exts
    has_cpp = bool(found_exts & cpp_exts)
    for ext in found_exts:
        if ext == ".h":
            detected.add("cpp" if (has_cpp and not has_c) else "c")
        else:
            detected.add(ext_to_lang[ext])
    return sorted(detected)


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
