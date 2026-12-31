from dataclasses import dataclass
import ctypes
import importlib
import importlib.util
import os
from lian.config.config import LANG_SO_DIR
from lian.lang import (
    abc_parser,
    c_parser,
    cpp_parser,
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
    LangConfig(name = "cpp", extension = [".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".ii"], parser = cpp_parser.Parser),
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
        if machine in ("aarch64", "arm64"):
            return "linux_arm64"
        if machine in ("armv7l", "armv6l"):
            return "linux_arm32"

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

PYPI_GRAMMAR_SPECS = {
    "python": ("tree_sitter_python", "language"),
    "javascript": ("tree_sitter_javascript", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "java": ("tree_sitter_java", "language"),
    "go": ("tree_sitter_go", "language"),
    "rust": ("tree_sitter_rust", "language"),
    "c": ("tree_sitter_c", "language"),
    "cpp": ("tree_sitter_cpp", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"),
    "php": ("tree_sitter_php", "language_php"),
    "ruby": ("tree_sitter_ruby", "language"),
}

PYPI_GRAMMAR_PACKAGES = {
    name: ("tree-sitter-c-sharp" if name == "csharp" else f"tree-sitter-{name}")
    for name in PYPI_GRAMMAR_SPECS
}

_PYCAPSULE_NEW = ctypes.pythonapi.PyCapsule_New
_PYCAPSULE_NEW.restype = ctypes.py_object
_PYCAPSULE_NEW.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]


def _wrap_language_ptr(ptr):
    if isinstance(ptr, int):
        return _PYCAPSULE_NEW(ptr, b"tree_sitter.Language", None)
    return ptr


def _resolve_so_path(lang_name: str, so_path: str = "") -> str:
    if so_path:
        return so_path
    for entry in LANG_TABLE:
        if entry.name == lang_name:
            return entry.so_path
    return os.path.join(LANG_SO_DIR, get_platform_key(), f"{lang_name}.so")


def is_language_available(lang_name: str, so_path: str = "") -> bool:
    if os.environ.get("LIAN_PARSER_BACKEND") != "so" and lang_name in PYPI_GRAMMAR_SPECS:
        mod_name = PYPI_GRAMMAR_SPECS[lang_name][0]
        if importlib.util.find_spec(mod_name) is not None:
            return True
    resolved = _resolve_so_path(lang_name, so_path)
    return bool(resolved and os.path.isfile(resolved))


def load_tree_sitter_language(lang_name: str, so_path: str = "", load_library=None):
    import tree_sitter

    if os.environ.get("LIAN_PARSER_BACKEND") != "so" and lang_name in PYPI_GRAMMAR_SPECS:
        mod_name, attr_name = PYPI_GRAMMAR_SPECS[lang_name]
        try:
            mod = importlib.import_module(mod_name)
            lang_ptr = getattr(mod, attr_name)()
            return tree_sitter.Language(_wrap_language_ptr(lang_ptr))
        except (ImportError, ModuleNotFoundError):
            pass

    resolved = _resolve_so_path(lang_name, so_path)
    if not resolved or not os.path.isfile(resolved):
        hint = ""
        if lang_name in PYPI_GRAMMAR_PACKAGES:
            pkg = PYPI_GRAMMAR_PACKAGES[lang_name]
            hint = f" Install '{pkg}' (e.g. `pip install {pkg}` or `pip install -e .`)."
        raise FileNotFoundError(
            f"Parser library not found for language '{lang_name}': {resolved}.{hint}"
        )

    lib = (load_library or ctypes.cdll.LoadLibrary)(resolved)
    sym_name = "tree_sitter_c_sharp" if lang_name == "csharp" else f"tree_sitter_{lang_name}"
    lang_fn = getattr(lib, sym_name)
    lang_fn.restype = ctypes.c_void_p
    return tree_sitter.Language(_wrap_language_ptr(lang_fn()))


# 为每种语言设置正确的so文件路径
for lang in LANG_TABLE:
    lang.so_path = os.path.join(LANG_SO_DIR, get_platform_key(), f"{lang.name}.so")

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
