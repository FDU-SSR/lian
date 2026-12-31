#!/usr/bin/env python3

import ast
import os
import re
import shutil
import subprocess
import hashlib
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from lian.util import util
from lian.config import constants, config, lang_config
from lian.taint.guard_analysis import TEST_DIR_NAMES, is_test_basename
import lian.util.data_model as dm

SymbolKind = constants.LIAN_SYMBOL_KIND
LANG_EXTENSIONS = lang_config.LANG_EXTENSIONS
EXTENSIONS_LANG = lang_config.EXTENSIONS_LANG


def _use_direct_source_mode(options):
    return (
        not getattr(options, "enable_header_preprocess", False)
        and not getattr(options, "incremental", False)
        and not getattr(options, "strict_parse_mode", False)
    )


_PY_IMPORT_FALLBACK_RE = re.compile(
    r"^\s*(?:from\s+(\.*[\w.]*)\s+import\s+([^\n#;]+)|import\s+([^\n#;]+))",
    re.MULTILINE,
)
_REL_IMPORT_RE = re.compile(
    r"""(?:from|require\s*\(|import)\s*['"](\.{1,2}/[^'"]+)['"]"""
)
_SCOPE_PKG_ROOTS = ("", "src", "lib", "python")
_C_CPP_SCOPE_EXTS = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".inl", ".inc"
})
_C_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*["<]([^">]+)[">]', re.MULTILINE)
_C_INCLUDE_ROOTS = ("", "include", "src", "inc")


def _extract_import_targets(file_path, root_real, lang_exts):
    """Return candidate imported realpaths inside root_real for a single source file."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
    except OSError:
        return []

    ext = os.path.splitext(file_path)[1].lower()
    cur_dir = os.path.dirname(file_path)
    targets = []
    seen = set()

    def _add_if_valid(cand):
        if not cand or not os.path.isfile(cand):
            return
        real = os.path.realpath(cand)
        if real == root_real or not real.startswith(root_real + os.sep):
            return
        if os.path.splitext(real)[1].lower() not in lang_exts:
            return
        if real not in seen:
            seen.add(real)
            targets.append(real)

    def _resolve_py_mod(base_dirs, mod_path, imported_names=()):
        parts = [p for p in mod_path.split(".") if p]
        for base in base_dirs:
            mod_fs = os.path.join(base, *parts) if parts else base
            if parts:
                _add_if_valid(mod_fs + ".py")
                _add_if_valid(os.path.join(mod_fs, "__init__.py"))
            for name in imported_names:
                name = name.strip().split(" as ", 1)[0].strip()
                if not name or name == "*" or not name.isidentifier():
                    continue
                sub_fs = os.path.join(mod_fs, name)
                _add_if_valid(sub_fs + ".py")
                _add_if_valid(os.path.join(sub_fs, "__init__.py"))

    if ext == ".py":
        abs_roots = [os.path.join(root_real, sub) if sub else root_real for sub in _SCOPE_PKG_ROOTS]
        abs_roots = [d for d in abs_roots if os.path.isdir(d)]
        try:
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name:
                            _resolve_py_mod(abs_roots, alias.name)
                elif isinstance(node, ast.ImportFrom):
                    names = [alias.name for alias in node.names if alias.name]
                    if node.level and node.level > 0:
                        base = cur_dir
                        for _ in range(node.level - 1):
                            parent = os.path.dirname(base)
                            if parent == base:
                                break
                            base = parent
                        _resolve_py_mod([base], node.module or "", names)
                    elif node.module:
                        _resolve_py_mod(abs_roots, node.module, names)
        except SyntaxError:
            for m in _PY_IMPORT_FALLBACK_RE.finditer(text):
                from_mod, from_names, imp_names = m.group(1), m.group(2), m.group(3)
                if from_mod is not None:
                    level = len(from_mod) - len(from_mod.lstrip("."))
                    mod_rest = from_mod.lstrip(".")
                    names = [n.strip() for n in (from_names or "").split(",") if n.strip()]
                    if level > 0:
                        base = cur_dir
                        for _ in range(level - 1):
                            base = os.path.dirname(base)
                        _resolve_py_mod([base], mod_rest, names)
                    elif mod_rest:
                        _resolve_py_mod(abs_roots, mod_rest, names)
                elif imp_names:
                    for item in imp_names.split(","):
                        name = item.strip().split(" as ", 1)[0].strip()
                        if name:
                            _resolve_py_mod(abs_roots, name)
        return targets

    if ext in _C_CPP_SCOPE_EXTS:
        for m in _C_INCLUDE_RE.finditer(text):
            inc = m.group(1).strip().replace("\\", "/")
            if not inc:
                continue
            _add_if_valid(os.path.normpath(os.path.join(cur_dir, inc)))
            for sub in _C_INCLUDE_ROOTS:
                base_dir = os.path.join(root_real, sub) if sub else root_real
                _add_if_valid(os.path.normpath(os.path.join(base_dir, inc)))
        return targets

    for m in _REL_IMPORT_RE.finditer(text):
        rel_spec = m.group(1)
        base = os.path.normpath(os.path.join(cur_dir, rel_spec))
        _add_if_valid(base)
        for cand_ext in sorted(lang_exts):
            _add_if_valid(base + cand_ext)
            _add_if_valid(os.path.join(base, "index" + cand_ext))
    return targets


def _expand_scope_files(root_dir, seed_files, lang_exts, *, hops=1, max_files=60, include_siblings=0, inbound_out=None):
    """Expand seed files along local imports while preserving ancestor __init__.py files.

    Optional include_siblings adds up to N same-directory peer files to `selected` (NOT `seeds`)
    so sibling parity analysis sees neighbor classes without wasting entry-point analysis on them.

    Returns (selected_realpaths, seed_realpaths).
    """
    root_real = os.path.realpath(root_dir)
    max_files = max(1, int(max_files))
    hops = max(0, int(hops))
    include_siblings = max(0, int(include_siblings or 0))
    selected = set()
    seeds = set()

    def _add_ancestor_inits(fpath):
        if ".py" not in lang_exts:
            return
        cur = os.path.dirname(fpath)
        while cur.startswith(root_real + os.sep) or cur == root_real:
            init_py = os.path.join(cur, "__init__.py")
            if os.path.isfile(init_py):
                init_real = os.path.realpath(init_py)
                if init_real.startswith(root_real + os.sep):
                    selected.add(init_real)
            if cur == root_real:
                break
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent

    for raw in seed_files or ():
        item = str(raw).strip()
        if not item:
            continue
        if os.path.isabs(item):
            cand = item
        else:
            cand = os.path.join(root_real, item.replace("\\", "/").lstrip("./"))
        if not os.path.isfile(cand):
            continue
        real = os.path.realpath(cand)
        if not real.startswith(root_real + os.sep):
            continue
        if os.path.splitext(real)[1].lower() not in lang_exts:
            continue
        seeds.add(real)
        selected.add(real)
        _add_ancestor_inits(real)

    # First reserve capacity for import hops so siblings never starve real callees.
    frontier = deque(sorted(seeds))
    visited_expanded = set()
    for _ in range(hops):
        if not frontier or len(selected) >= max_files:
            break
        next_frontier = deque()
        while frontier and len(selected) < max_files:
            cur_file = frontier.popleft()
            if cur_file in visited_expanded:
                continue
            visited_expanded.add(cur_file)
            for tgt in _extract_import_targets(cur_file, root_real, lang_exts):
                if tgt in selected:
                    continue
                selected.add(tgt)
                _add_ancestor_inits(tgt)
                next_frontier.append(tgt)
                if len(selected) >= max_files:
                    break
        frontier = next_frontier

    # 1-hop inbound importer expansion (Python): pull in callers/views importing seed helpers.
    if hops >= 1 and ".py" in lang_exts and seeds and len(selected) < max_files:
        generic_stems = {
            "__init__", "utils", "helpers", "common", "base",
            "types", "models", "core", "constants",
        }
        seed_stems = set()
        search_roots = []
        seen_roots = set()
        for s in sorted(seeds):
            bn = os.path.basename(s)
            stem = os.path.splitext(bn)[0]
            if stem == "__init__":
                parent_stem = os.path.basename(os.path.dirname(s))
                if len(parent_stem) >= 3 and parent_stem not in generic_stems:
                    seed_stems.add(parent_stem)
            elif len(stem) >= 3 and stem not in generic_stems:
                seed_stems.add(stem)
            rel = os.path.relpath(s, root_real)
            parts = rel.split(os.sep)
            sroot = os.path.join(root_real, parts[0]) if len(parts) > 1 else os.path.dirname(s)
            if sroot not in seen_roots and os.path.isdir(sroot):
                seen_roots.add(sroot)
                search_roots.append(sroot)

        if seed_stems and search_roots:
            inbound_cap = min(8, max_files - len(selected))
            imp_rx = re.compile(
                r"\b(?:from\s+[\w.]*|import\s+[\w.,\s]*)\b(?:"
                + "|".join(re.escape(st) for st in sorted(seed_stems))
                + r")\b"
            )
            skip_dirs = set(lang_config.AUTO_DETECT_SKIP_DIRS) | TEST_DIR_NAMES | {"__pycache__"}
            scanned = 0
            added_inbound = 0
            for sroot in search_roots:
                if added_inbound >= inbound_cap or len(selected) >= max_files or scanned >= 400:
                    break
                for dirpath, dirnames, filenames in os.walk(sroot):
                    dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not d.startswith("."))
                    for fname in sorted(filenames):
                        if added_inbound >= inbound_cap or len(selected) >= max_files or scanned >= 400:
                            break
                        if os.path.splitext(fname)[1].lower() not in lang_exts or is_test_basename(fname):
                            continue
                        fpath = os.path.join(dirpath, fname)
                        real = os.path.realpath(fpath)
                        if real in selected or not real.startswith(root_real + os.sep):
                            continue
                        scanned += 1
                        try:
                            with open(real, "r", encoding="utf-8", errors="ignore") as fh:
                                head = fh.read(16384)
                        except OSError:
                            continue
                        if not imp_rx.search(head):
                            continue
                        if set(_extract_import_targets(real, root_real, lang_exts)) & seeds:
                            selected.add(real)
                            if inbound_out is not None:
                                inbound_out.add(real)
                            _add_ancestor_inits(real)
                            added_inbound += 1

    if include_siblings > 0 and len(selected) < max_files:
        seed_dirs = sorted({os.path.dirname(s) for s in seeds})
        for sdir in seed_dirs:
            if len(selected) >= max_files:
                break
            base_dir_name = os.path.basename(sdir).lower()
            if base_dir_name in TEST_DIR_NAMES or base_dir_name == "__pycache__":
                continue
            try:
                entries = sorted(os.listdir(sdir))
            except OSError:
                continue
            if sdir == root_real and len(entries) > 30:
                continue
            added_in_dir = 0
            for name in entries:
                if added_in_dir >= include_siblings or len(selected) >= max_files:
                    break
                if is_test_basename(name):
                    continue
                ext = os.path.splitext(name)[1].lower()
                if ext not in lang_exts:
                    continue
                fpath = os.path.join(sdir, name)
                if not os.path.isfile(fpath):
                    continue
                real = os.path.realpath(fpath)
                if real in selected or not real.startswith(root_real + os.sep):
                    continue
                selected.add(real)
                _add_ancestor_inits(real)
                added_in_dir += 1

    return selected, seeds


class WorkspaceBuilder:
    def __init__(self, options):
        self.dst_file_to_src_file = {}
        self.options = options
        self.clang_installed = False
        self.c_like_extensions = LANG_EXTENSIONS.get('c', []) + LANG_EXTENSIONS.get('cpp', [])
        self.required_subdirs = [
            config.SOURCE_CODE_DIR, config.EXTERNS_DIR, config.FRONTEND_DIR,
            config.SEMANTIC_P1_DIR, config.SEMANTIC_P2_DIR, config.SEMANTIC_P3_DIR,
            config.STATE_FLOW_GRAPH_P2_DIR, config.STATE_FLOW_GRAPH_P3_DIR,
            config.TAINT_OUTPUT_DIR,
        ]
        self.header_keywords = sorted({
            "stdio.h", "stdlib.h", "string.h", "math.h", "ctype.h", "time.h",
            "assert.h", "errno.h", "limits.h", "locale.h", "setjmp.h", "signal.h",
            "stdarg.h", "stddef.h", "stdint.h", "stdio_ext.h", "float.h", "iso646.h",
            "wchar.h", "wctype.h", "fenv.h", "inttypes.h", "complex.h", "tgmath.h",
            "stdalign.h", "stdatomic.h", "stdnoreturn.h", "threads.h", "uchar.h",
            "iostream", "iomanip", "fstream", "sstream", "cmath", "cstdlib", "cstdio",
            "cstring", "cctype", "cwchar", "climits", "cfloat", "cstdarg", "cstdbool",
            "csignal", "cerrno", "ciso646", "cwctype", "csetjmp", "ctime", "cassert",
            "cfenv", "cstdalign", "cstdint", "cinttypes", "clocale", "ccomplex",
            "cuchar", "stdexcept", "string", "vector", "deque", "list", "set", "map",
            "unordered_map", "unordered_set", "stack", "queue", "algorithm", "iterator",
            "numeric", "utility", "memory", "functional", "bitset", "locale",
            "mutex", "thread", "future", "condition_variable", "chrono",
            "random", "ratio", "complex", "tuple", "array", "new", "type_traits",
            "typeinfo", "initializer_list", "scoped_allocator", "system_error", "iosfwd",
            "ios", "istream", "ostream", "exception",
            "codecvt", "cstddef", "compare", "coroutine",
            "memory_resource", "version", "concepts", "ranges", "span", "stop_token",
            "syncstream", "any", "optional", "variant",
        })
        self._header_keywords_re = re.compile(
            r"\b(?:" + "|".join(re.escape(k) for k in self.header_keywords) + r")\b"
        )

    def cleanup_directory(self, path):
        if not os.path.exists(path):
            return
        for filename in os.listdir(path):
            file_path = os.path.join(path, filename)
            try:
                if os.path.isfile(file_path) or os.path.islink(file_path):
                    os.unlink(file_path)
                elif os.path.isdir(file_path):
                    shutil.rmtree(file_path)
            except Exception as e:
                util.error_and_quit(f"Failed to delete {file_path}. Reason: {e}")

    def prepare_directory(self, path):
        verbose = (
            not self.options.quiet
            and getattr(self.options, "output_format", "text") == "text"
        )
        if verbose:
            print(f"The workspace directory : {path}")

        if not os.path.exists(path):
            os.makedirs(path)
            if verbose:
                print(f"Directory created at: {path}")
            return

    def manage_directory(self):
        path = os.path.abspath(self.options.workspace)
        if not os.path.exists(path):
            self.prepare_directory(path)
            return

        if not self.options.force:
            if not self.options.incremental:
                util.error_and_quit(f"The target directory already exists. Use --force/-f to overwrite.")
        else:
            if not self.options.quiet and getattr(self.options, "output_format", "text") == "text":
                util.warn(f"With the force mode flag, the workspace is being rewritten")

            self.prepare_directory(path)
            self.cleanup_directory(path)

    def obtain_file_extension(self, file_path):
        return os.path.splitext(file_path)[1].lower()

    def preprocess_c_like_file(self, file_path):
        # check if the file exists
        if not os.path.isfile(file_path):
            util.error(f"Error: The file does not exist or the path is invalid: {file_path}")
            return

        extension = self.obtain_file_extension(file_path)
        if extension not in self.c_like_extensions:
            return

        file_path_name = os.path.splitext(file_path)[0]
        new_file_path = f"{file_path_name}_processed{extension}"

        # Create a new file to store the modified content
        with open(new_file_path, 'w') as new_file:
            with open(file_path, 'r') as f:
                for line in f:
                    # skip the #include <
                    if re.match(r'^\s*#include\s*<', line):
                        continue
                    # skip the keywords only on #include lines
                    if line.lstrip().startswith('#include') and self._header_keywords_re.search(line):
                        continue

                    new_file.write(line)

        # Prepare the include headers if provided
        include_flags = []
        if self.options.included_headers:
            include_flags.append('-I')
            include_flags.append(self.options.included_headers)

        # Depending on the language type, choose the right Clang command
        try:
            if extension in LANG_EXTENSIONS.get('c', []) :
                preprocessed_file = f"{file_path_name}.i"
                subprocess.run(['clang', '-P', '-E', new_file_path, '-o', preprocessed_file] + include_flags, check=True)
            elif extension in LANG_EXTENSIONS.get('cpp', []):
                preprocessed_file = f"{file_path_name}.ii"
                subprocess.run(['clang++', '-P', '-E', new_file_path, '-o', preprocessed_file] + include_flags, check=True)
        except subprocess.CalledProcessError:
            return

    def rescan_c_like_files(self, target_path):
        if os.path.isdir(target_path):
            for root, dirs, files in os.walk(target_path):
                for file in files:
                    file_path = os.path.join(root, file)
                    if os.path.isdir(file_path):
                        self.rescan_c_like_files(file_path)
                    elif os.path.isfile(file_path):
                        self.preprocess_c_like_file(file_path)

        elif os.path.isfile(target_path):
            self.preprocess_c_like_file(target_path)

    def change_c_like_files(self, src_dir_path):
        if "c" in self.options.lang or "cpp" in self.options.lang:
            if self.options.enable_header_preprocess:
                if not self.clang_installed:
                    self.clang_installed = shutil.which('clang') is not None and shutil.which('clang++') is not None
                if self.clang_installed:
                    self.rescan_c_like_files(src_dir_path)

                    LANG_EXTENSIONS["c"] = [".i"]
                    LANG_EXTENSIONS["cpp"] = [".ii"]

    def _place_workspace_file(self, src_file, dst_file):
        if self.options.strict_parse_mode:
            return
        if not self.options.enable_header_preprocess and not self.options.incremental:
            try:
                try:
                    os.symlink(src_file, dst_file)
                except FileExistsError:
                    os.unlink(dst_file)
                    os.symlink(src_file, dst_file)
                return
            except OSError:
                pass
        shutil.copyfile(src_file, dst_file)

    def copytree_with_extension(self, src, dst_path, place_files=True, apply_scope=True):
        if os.path.islink(src):
            return

        lang_exts = set(self.options.lang_extensions)
        if os.path.isdir(src):
            src_real = os.path.realpath(src)
            dst_abs = os.path.abspath(dst_path)
            workspace_real = os.path.realpath(self.options.workspace)
            scope_files = (getattr(self.options, "scope_files", None) or []) if apply_scope else []
            if scope_files:
                inbound_added = set()
                selected, _seeds = _expand_scope_files(
                    src_real,
                    scope_files,
                    lang_exts,
                    hops=getattr(self.options, "scope_hops", 1),
                    max_files=getattr(self.options, "max_scope_files", 60),
                    include_siblings=getattr(self.options, "include_sibling_files", 0),
                    inbound_out=inbound_added,
                )
                prev_inbound = list(getattr(self.options, "_inbound_scope_files", ()) or ())
                merged_inbound = sorted({
                    *prev_inbound,
                    *(os.path.relpath(p, src_real).replace(os.sep, "/") for p in inbound_added),
                })
                if merged_inbound:
                    self.options._inbound_scope_files = merged_inbound
                for src_file in sorted(selected):
                    if src_file == workspace_real or src_file.startswith(workspace_real + os.sep):
                        continue
                    rel = os.path.relpath(src_file, src_real)
                    dst_file = os.path.join(dst_abs, rel)
                    if place_files:
                        os.makedirs(os.path.dirname(dst_file), exist_ok=True)
                        self._place_workspace_file(src_file, dst_file)
                    self.dst_file_to_src_file[dst_file] = src_file
                return
            skip_dirs = lang_config.AUTO_DETECT_SKIP_DIRS

            def _scan_dir(pair):
                cur_src, cur_dst = pair
                subdirs = []
                matched = []
                try:
                    with os.scandir(cur_src) as it:
                        for entry in it:
                            name = entry.name
                            if entry.is_dir(follow_symlinks=False):
                                if name not in skip_dirs and os.path.realpath(entry.path) != workspace_real:
                                    subdirs.append((name, entry.path, os.path.join(cur_dst, name)))
                            elif entry.is_file(follow_symlinks=False):
                                if os.path.splitext(name)[1].lower() in lang_exts:
                                    matched.append((name, entry.path, os.path.join(cur_dst, name)))
                except OSError:
                    return cur_dst, [], []
                subdirs.sort(key=lambda item: item[0])
                matched.sort(key=lambda item: item[0])
                return (
                    cur_dst,
                    [(src_sub, dst_sub) for _, src_sub, dst_sub in subdirs],
                    [(src_file, dst_file) for _, src_file, dst_file in matched],
                )

            frontier = [(src_real, dst_abs)]
            pool = None
            try:
                while frontier:
                    if len(frontier) == 1:
                        scanned = [_scan_dir(frontier[0])]
                    else:
                        if pool is None:
                            pool = ThreadPoolExecutor(max_workers=24)
                        scanned = list(pool.map(_scan_dir, frontier))
                    next_frontier = []
                    for cur_dst, subdirs, matched in scanned:
                        if subdirs:
                            next_frontier.extend(subdirs)
                        if not matched:
                            continue
                        if place_files:
                            os.makedirs(cur_dst, exist_ok=True)
                        for src_file, dst_file in matched:
                            if place_files:
                                self._place_workspace_file(src_file, dst_file)
                            self.dst_file_to_src_file[dst_file] = src_file
                    frontier = next_frontier
            finally:
                if pool is not None:
                    pool.shutdown(wait=True)
        elif os.path.isfile(src):
            ext = os.path.splitext(src)[1].lower()
            if ext in lang_exts:
                dst_abs = os.path.abspath(dst_path)
                if place_files:
                    os.makedirs(dst_abs, exist_ok=True)
                src_file = os.path.realpath(src)
                dst_file = os.path.join(dst_abs, os.path.basename(src))
                if place_files:
                    self._place_workspace_file(src_file, dst_file)
                self.dst_file_to_src_file[dst_file] = src_file

    def backup_workspace(self):
        workspace_path = self.options.workspace
        if not os.path.exists(workspace_path):
            return
        bak_subdir = os.path.join(workspace_path, config.BACKUP_DIR)

        self.cleanup_directory(bak_subdir)
        os.makedirs(bak_subdir, exist_ok = True)
        for subdir in self.required_subdirs:
            subdir_path = os.path.join(workspace_path, subdir)
            if not os.path.exists(subdir_path):
                continue
            subdir_bak_path = os.path.join(bak_subdir, subdir)
            shutil.copytree(subdir_path, subdir_bak_path)
        metadata_db_path = os.path.join(workspace_path, config.METADATA_DB_PATH)
        metadata_db_bak_path = os.path.join(bak_subdir, config.METADATA_DB_PATH)
        if os.path.exists(metadata_db_path):
            shutil.copy2(metadata_db_path, metadata_db_bak_path)
        module_symbol_path = os.path.join(workspace_path, config.MODULE_SYMBOLS_PATH)
        module_symbol_bak_path = os.path.join(bak_subdir, config.MODULE_SYMBOLS_PATH)
        if os.path.exists(module_symbol_path):
            shutil.copy2(module_symbol_path, module_symbol_bak_path)

    def run(self):
        workspace_path = self.options.workspace
        self.manage_directory()

        # backup the previous workspace. the backup should be empty if forced mode is used.
        if self.options.incremental:
            util.debug("Running under incremental mode, backing up previous workspace")
            self.backup_workspace()
            for subdir in self.required_subdirs:
                subdir_path = os.path.join(workspace_path, subdir)
                if os.path.exists(subdir_path):
                    shutil.rmtree(subdir_path)
            for fname in (
                config.METADATA_DB_PATH,
                config.METADATA_DB_PATH + "-wal",
                config.METADATA_DB_PATH + "-shm",
                config.METADATA_DB_PATH + "-journal",
                config.MODULE_SYMBOLS_PATH,
            ):
                fpath = os.path.join(workspace_path, fname)
                if os.path.isfile(fpath):
                    os.unlink(fpath)
        # util.error_and_quit("Q")
        #build the sub-directories
        for subdir in self.required_subdirs:
            subdir_path = os.path.join(workspace_path, subdir)
            os.makedirs(subdir_path, exist_ok=True)

        place_src_files = not _use_direct_source_mode(self.options)
        src_dir_path = os.path.join(workspace_path, config.SOURCE_CODE_DIR)
        workspace_real = os.path.realpath(workspace_path)
        for path in self.options.in_path:
            real_path = os.path.realpath(path)
            if real_path == workspace_real or real_path.startswith(workspace_real + os.sep):
                continue
            if os.path.isdir(path):
                path_name = os.path.basename(os.path.normpath(path))
                self.copytree_with_extension(path, os.path.join(src_dir_path, path_name), place_files=place_src_files)
            else:
                self.copytree_with_extension(path, src_dir_path, place_files=place_src_files)

        self.change_c_like_files(src_dir_path)

        if not self.options.nomock:
            externs_dir_path = os.path.join(workspace_path, config.EXTERNS_DIR)
            for lang in (self.options.lang or ()):
                lang_mock_dir = os.path.join(config.EXTERNS_MOCK_CODE_DIR, str(lang))
                if os.path.isdir(lang_mock_dir):
                    self.copytree_with_extension(
                        lang_mock_dir,
                        os.path.join(externs_dir_path, str(lang)),
                        apply_scope=False,
                    )

        return self.dst_file_to_src_file

class ModuleSymbolsBuilder:
    def __init__(self, options, loader, dst_file_to_src_file=None):
        self.global_module_id = config.START_INDEX
        self.module_symbol_results = []
        self.options = options
        self.loader = loader
        self.dst_file_to_src_file = {} if dst_file_to_src_file is None else dst_file_to_src_file

        self.target_src_path = os.path.join(self.options.workspace, config.SOURCE_CODE_DIR)

    @staticmethod
    def _make_unit_record(unit_id, unit_name, unit_ext, parent_module_id, unit_path,
                          original_path, is_extern, exported_name, unit_hash):
        return {
            "module_id": unit_id,
            "unit_id": unit_id,
            "symbol_name": unit_name,
            "unit_ext": unit_ext,
            "lang": EXTENSIONS_LANG.get(unit_ext, "unknown"),
            "parent_module_id": parent_module_id,
            "symbol_type": SymbolKind.UNIT_SYMBOL,
            "unit_path": unit_path,
            "original_path": original_path,
            "is_extern": is_extern,
            "exported_name": exported_name,
            "hash": unit_hash,
        }

    def generate_module_id(self):
        result = self.global_module_id
        self.global_module_id += 1
        return result

    def file_hash(self, file_path):
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
        return sha256.hexdigest()

    def scan_modules_by_scanning_workspace_dir(self, module_path, prefix_path,  parent_module_id = 0, is_extern = False):
        if util.is_empty(module_path):
            return

        # Only scan current directory, _not_ recursively
        for entry in os.scandir(module_path):
            # scan all folders and build the module-level symbols
            if entry.is_dir():
                module_id = self.generate_module_id()
                self.module_symbol_results.append({
                    "module_id": module_id,
                    "symbol_name": entry.name,
                    "unit_path": entry.path,
                    "parent_module_id": parent_module_id,
                    "symbol_type": SymbolKind.MODULE_SYMBOL,
                    "is_extern": is_extern
                })
                self.scan_modules_by_scanning_workspace_dir(entry.path, prefix_path, module_id, is_extern)

            # scan each .gl file, and extract the unit-level symbols
            elif entry.is_file():
                unit_id = self.generate_module_id()
                unit_name, unit_ext = os.path.splitext(entry.name)
                unit_ext = unit_ext.lower()

                exported_name = entry.path.replace(prefix_path, "")
                exported_name = os.path.splitext(exported_name)[0]
                exported_name = exported_name.replace(os.path.sep, ".")

                unit_hash = self.file_hash(entry.path)
                norm_entry_path = os.path.abspath(entry.path)
                original_path = (
                    self.dst_file_to_src_file.get(norm_entry_path)
                    or self.dst_file_to_src_file.get(entry.path, "")
                )

                self.module_symbol_results.append(self._make_unit_record(
                    unit_id, unit_name, unit_ext, parent_module_id,
                    entry.path, original_path, is_extern, exported_name, unit_hash,
                ))

    def scan_modules_by_scanning_module_symbol_table(self):
        self.file_path_to_id = {}
        target_src_abs = os.path.abspath(self.target_src_path)
        target_src_prefix = target_src_abs + os.sep
        for dst_file in self.dst_file_to_src_file:
            if not dst_file.startswith(target_src_prefix):
                continue
            remaining_path = dst_file[len(target_src_prefix):]
            path_list = remaining_path.split(os.sep)
            counter = 0
            while counter < len(path_list):
                parent_path = os.path.join(target_src_abs, os.sep.join(path_list[:counter]))
                parent_module_id = self.file_path_to_id.get(parent_path, 0)
                real_path = os.path.join(parent_path, path_list[counter])
                if real_path in self.file_path_to_id:
                    counter += 1
                    continue

                module_id = self.generate_module_id()
                self.file_path_to_id[real_path] = module_id

                if counter != len(path_list) - 1:
                    # this is directory
                    self.module_symbol_results.append({
                        "module_id": module_id,
                        "symbol_name": path_list[counter],
                        "unit_path": real_path,
                        "parent_module_id": parent_module_id,
                        "symbol_type": SymbolKind.MODULE_SYMBOL,
                        "is_extern": False
                    })
                else:
                    # this is unit file
                    unit_id = module_id
                    unit_name, unit_ext = os.path.splitext(path_list[counter])
                    unit_ext = unit_ext.lower()

                    exported_name = ".".join([*path_list[:-1], unit_name])

                    src_path = self.dst_file_to_src_file.get(dst_file, "")
                    unit_hash = self.file_hash(src_path) if src_path and os.path.isfile(src_path) else ""
                    self.module_symbol_results.append(self._make_unit_record(
                        unit_id, unit_name, unit_ext, parent_module_id,
                        dst_file, src_path,
                        False, exported_name, unit_hash,
                    ))

                counter += 1

    def run(self):
        if self.options.strict_parse_mode:
            self.scan_modules_by_scanning_module_symbol_table()
            if len(self.module_symbol_results) == 0:
                util.error_and_quit("No target file found.")
            self.loader.save_module_symbols(self.module_symbol_results)
            return

        if _use_direct_source_mode(self.options):
            self.scan_modules_by_scanning_module_symbol_table()
        else:
            target_path = os.path.join(self.options.workspace, config.SOURCE_CODE_DIR + "/")
            self.scan_modules_by_scanning_workspace_dir(module_path = target_path, prefix_path = target_path)
        if len(self.module_symbol_results) == 0:
            util.error_and_quit("No target file found.")
        target_path = os.path.join(self.options.workspace, config.EXTERNS_DIR + "/")
        self.scan_modules_by_scanning_workspace_dir(module_path = target_path, prefix_path = target_path, is_extern = True)
        self.loader.save_module_symbols(self.module_symbol_results)

def run(options, loader):
    loader.close()
    dst_file_to_src_file = WorkspaceBuilder(options).run()
    ModuleSymbolsBuilder(options, loader, dst_file_to_src_file).run()
    loader.export()
