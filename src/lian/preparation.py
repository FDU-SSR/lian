#!/usr/bin/env python3

import os
import sys
import re
import shutil
import tempfile
import subprocess
import hashlib
from concurrent.futures import ThreadPoolExecutor
from lian.util import util
from lian.util.path_filter import is_gitignored, is_included, load_gitignore
from lian.config import constants, config, lang_config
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
        self.header_keywords = [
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
            "numeric", "utility", "memory", "functional", "bitset", "locale", "stdexcept",
            "cassert", "mutex", "thread", "future", "condition_variable", "chrono",
            "random", "ratio", "complex", "tuple", "array", "new", "type_traits",
            "typeinfo", "initializer_list", "scoped_allocator", "system_error", "iosfwd",
            "ios", "istream", "ostream", "limits", "exception", "functional", "locale",
            "codecvt", "cstddef", "cstdint", "compare", "coroutine", "iterator",
            "memory_resource", "version", "concepts", "ranges", "span", "stop_token",
            "syncstream", "any", "optional", "variant"
        ]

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
        if not self.options.quiet:
            print(f"The workspace directory : {path}")

        if not os.path.exists(path):
            os.makedirs(path)
            if not self.options.quiet:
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
            if not self.options.quiet:
                util.warn(f"With the force mode flag, the workspace is being rewritten")

            self.prepare_directory(path)

            for filename in os.listdir(path):
                file_path = os.path.join(path, filename)
                try:
                    if os.path.isfile(file_path) or os.path.islink(file_path):
                        os.unlink(file_path)
                    elif os.path.isdir(file_path):
                        shutil.rmtree(file_path)
                except Exception as e:
                    util.error_and_quit(f"Failed to delete {file_path}. Reason: {e}")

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
        with open(new_file_path, 'w', encoding='utf-8') as new_file:
            with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                for line in f:
                    # skip the #include <
                    if re.match(r'^\s*#include\s*<', line):
                        continue
                    # skip the keywords only on #include lines
                    if line.lstrip().startswith('#include') and any(
                        re.search(fr'\b{re.escape(keyword)}\b', line) for keyword in self.header_keywords
                    ):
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

    def copytree_with_extension(self, src, dst_path, place_files=True):
        if os.path.islink(src):
            return

        lang_exts = set(self.options.lang_extensions)
        if os.path.isdir(src):
            src_real = os.path.realpath(src)
            dst_abs = os.path.abspath(dst_path)
            workspace_real = os.path.realpath(self.options.workspace)
            skip_dirs = {".git", ".hg", ".svn", "__pycache__"}
            exclude_dirs = set(getattr(self.options, "exclude_dirs", []) or [])
            include_paths = list(getattr(self.options, "include_paths", []) or [])
            respect_gitignore = bool(getattr(self.options, "respect_gitignore", False))
            gitignore_patterns = load_gitignore(src_real) if respect_gitignore else []

            def _scan_dir(pair):
                cur_src, cur_dst = pair
                subdirs = []
                matched = []
                try:
                    with os.scandir(cur_src) as it:
                        for entry in it:
                            name = entry.name
                            rel = os.path.relpath(entry.path, src_real).replace(os.sep, "/")
                            if entry.is_dir(follow_symlinks=False):
                                if os.path.realpath(entry.path) == workspace_real:
                                    continue
                                if is_included(rel, include_paths):
                                    subdirs.append((name, entry.path, os.path.join(cur_dst, name)))
                                    continue
                                if name in skip_dirs or name in exclude_dirs:
                                    continue
                                if gitignore_patterns and is_gitignored(rel, gitignore_patterns):
                                    continue
                                subdirs.append((name, entry.path, os.path.join(cur_dst, name)))
                            elif entry.is_file(follow_symlinks=False):
                                if os.path.splitext(name)[1].lower() not in lang_exts:
                                    continue
                                if not is_included(rel, include_paths):
                                    if gitignore_patterns and is_gitignored(rel, gitignore_patterns):
                                        continue
                                    if any(part in exclude_dirs for part in rel.split("/")[:-1]):
                                        continue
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
        # util.error_and_quit("Q")
        #build the sub-directories
        for subdir in self.required_subdirs:
            subdir_path = os.path.join(workspace_path, subdir)
            os.makedirs(subdir_path, exist_ok=True)

        place_src_files = not _use_direct_source_mode(self.options)
        src_dir_path = os.path.join(workspace_path, config.SOURCE_CODE_DIR)
        for path in self.options.in_path:
            real_path = os.path.realpath(path)
            if config.DEFAULT_WORKSPACE in real_path:
                continue
            if os.path.isdir(path):
                path_name = os.path.basename(path)
                self.copytree_with_extension(path, os.path.join(src_dir_path, path_name), place_files=place_src_files)
            else:
                self.copytree_with_extension(path, src_dir_path, place_files=place_src_files)

        self.change_c_like_files(src_dir_path)

        if not self.options.nomock:
            externs_dir_path = os.path.join(workspace_path, config.EXTERNS_DIR)
            self.copytree_with_extension(config.EXTERNS_MOCK_CODE_DIR, externs_dir_path)

        return self.dst_file_to_src_file

class ModuleSymbolsBuilder:
    def __init__(self, options, loader, dst_file_to_src_file=None):
        self.global_module_id = config.START_INDEX
        self.module_symbol_results = []
        self.options = options
        self.loader = loader
        self.file_counter = 0
        self.dst_file_to_src_file = {} if dst_file_to_src_file is None else dst_file_to_src_file

        self.target_src_path = os.path.join(self.options.workspace, config.SOURCE_CODE_DIR)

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

        incremental = bool(getattr(self.options, "incremental", False))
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
                self.file_counter += 1
                unit_id = self.generate_module_id()
                unit_name, unit_ext = os.path.splitext(entry.name)
                unit_ext = unit_ext.lower()

                exported_name = entry.path.replace(prefix_path, "")
                exported_name = os.path.splitext(exported_name)[0]
                exported_name = exported_name.replace(os.path.sep, ".")

                unit_hash = self.file_hash(entry.path) if incremental else ""
                norm_entry_path = os.path.abspath(entry.path)
                original_path = (
                    self.dst_file_to_src_file.get(norm_entry_path)
                    or self.dst_file_to_src_file.get(entry.path, "")
                )

                self.module_symbol_results.append({
                    "module_id": unit_id,
                    "unit_id": unit_id,
                    "symbol_name": unit_name,
                    "unit_ext": unit_ext,
                    "lang": EXTENSIONS_LANG.get(unit_ext, "unknown"),
                    "parent_module_id": parent_module_id,
                    "symbol_type": SymbolKind.UNIT_SYMBOL,
                    "unit_path": entry.path,
                    "original_path": original_path,
                    "is_extern": is_extern,
                    "exported_name": exported_name,
                    "hash": unit_hash
                })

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
                    self.file_counter += 1
                    unit_id = module_id
                    unit_name, unit_ext = os.path.splitext(path_list[counter])
                    unit_ext = unit_ext.lower()

                    exported_name = path_list[:-1]
                    exported_name.append(unit_name)
                    exported_name = ".".join(exported_name)

                    self.module_symbol_results.append({
                        "module_id": unit_id,
                        "unit_id": unit_id,
                        "symbol_name": unit_name,
                        "unit_ext": unit_ext,
                        "lang": EXTENSIONS_LANG.get(unit_ext, "unknown"),
                        "parent_module_id": parent_module_id,
                        "symbol_type": SymbolKind.UNIT_SYMBOL,
                        "unit_path": dst_file,
                        "original_path": self.dst_file_to_src_file.get(dst_file, ""),
                        "is_extern": False,
                        "exported_name": exported_name,
                        "hash": "",
                    })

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
    dst_file_to_src_file = WorkspaceBuilder(options).run()
    ModuleSymbolsBuilder(options, loader, dst_file_to_src_file).run()
    loader.export()
