"""Analysis workspace: saved runs, source snapshots, analysis execution and status."""
from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from lian_skill_runtime import __version__
from lian_skill_runtime.agent.errors import EXIT_ANALYSIS, EXIT_ENV, EXIT_STATE, EXIT_USAGE, LianError
from lian_skill_runtime.agent.languages import extensions_for, supported_languages
from lian_skill_runtime.agent.value_trace import collect_file_stats, project_snapshot
from lian_skill_runtime.engine import load_engine, run_analysis

if os.name == "nt":
    import msvcrt
else:
    import fcntl

DEFAULT_TIMEOUT = 600
DEFAULT_OPTIONS = {
    "additional_settings": "",
    "default_settings": "",
    "enable_p2": False,
    "enable_context_budget": False,
    "cores": 1,
    "scope_files": [],
    "scope_hops": 1,
    "max_scope_files": 60,
    "include_sibling_files": 0,
    "entry_methods": [],
    "auto_entry_on_scope": False,
    "max_auto_entries": 40,
    "max_entry_seconds": 0,
    "max_total_context": 0,
    "max_global_seconds": 0,
    "taint_entry_params": False,
    "incremental": False,
    "enable_extern_mocks": False,
}


def default_workspace_dir() -> Path:
    fallback = (str(Path(tempfile.gettempdir()) / "lian_workspace") if os.name == "nt" else "/tmp/lian_workspace")
    value = os.environ.get("LIAN_WORKSPACE") or fallback
    return Path(os.path.expanduser(value)).resolve()


def _norm_str_list(value: object, *, as_path: bool = False) -> list[str]:
    if not value:
        return []
    raw_items = [value] if isinstance(value, str) else list(value)  # type: ignore[arg-type]
    items: list[str] = []
    for raw in raw_items:
        for part in str(raw).split(","):
            s = part.strip()
            if as_path:
                s = s.replace("\\", "/").lstrip("./")
            if s:
                items.append(s)
    return sorted(set(items))


def _scope_run_suffix(options: dict) -> str:
    has_scope = bool(
        options.get("scope_files")
        or options.get("entry_methods")
        or options.get("auto_entry_on_scope")
        or options.get("taint_entry_params")
    )
    if not has_scope:
        return ""
    return json.dumps({
        "sf": options.get("scope_files") or [],
        "sh": options.get("scope_hops", 1),
        "ms": options.get("max_scope_files", 60),
        "sib": int(options.get("include_sibling_files", 0) or 0),
        "em": options.get("entry_methods") or [],
        "ae": bool(options.get("auto_entry_on_scope", False)),
        "ma": int(options.get("max_auto_entries", 40) if options.get("max_auto_entries") is not None else 40),
        "te": bool(options.get("taint_entry_params", False)),
        "p2": bool(options.get("enable_p2", False)),
        "cb": bool(options.get("enable_context_budget", False)),
        "es": int(options.get("max_entry_seconds", 0) or 0),
        "tc": int(options.get("max_total_context", 0) or 0),
        "gs": int(options.get("max_global_seconds", 0) or 0),
        "emock": bool(options.get("enable_extern_mocks", False)),
        "ds": str(options.get("default_settings") or ""),
        "as": str(options.get("additional_settings") or ""),
    }, sort_keys=True)


def run_key(path: str, language: str, scope_key: str = "") -> str:
    """A folder name for one analyzed path, e.g. 'taint.py-python-1a2b3c4d'."""
    name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(path.rstrip(os.sep)) or "root")
    raw = f"{path}|{language}" if not scope_key else f"{path}|{language}|{scope_key}"
    digest = hashlib.sha1(raw.encode()).hexdigest()[:8]
    return f"{name}-{language}-{digest}"


def normalize_options(options: dict | None) -> dict:
    options = options or {}
    cores = options.get("cores", 1)
    try:
        cores = max(1, int(cores))
    except (TypeError, ValueError):
        cores = 1
    try:
        scope_hops = max(0, int(options.get("scope_hops", 1)))
    except (TypeError, ValueError):
        scope_hops = 1
    try:
        max_scope_files = max(1, int(options.get("max_scope_files", 60)))
    except (TypeError, ValueError):
        max_scope_files = 60
    try:
        include_sibling_files = max(0, int(options.get("include_sibling_files", 0) or 0))
    except (TypeError, ValueError):
        include_sibling_files = 0
    try:
        max_auto_entries = max(0, int(40 if options.get("max_auto_entries") is None else options.get("max_auto_entries")))
    except (TypeError, ValueError):
        max_auto_entries = 40
    try:
        max_entry_seconds = max(0, int(options.get("max_entry_seconds", 0) or 0))
    except (TypeError, ValueError):
        max_entry_seconds = 0
    try:
        max_total_context = max(0, int(options.get("max_total_context", 0) or 0))
    except (TypeError, ValueError):
        max_total_context = 0
    try:
        max_global_seconds = max(0, int(options.get("max_global_seconds", 0) or 0))
    except (TypeError, ValueError):
        max_global_seconds = 0
    return {
        "additional_settings": str(options.get("additional_settings") or ""),
        "default_settings": str(options.get("default_settings") or ""),
        "enable_p2": bool(options.get("enable_p2", False)),
        "enable_context_budget": bool(options.get("enable_context_budget", False)),
        "cores": cores,
        "scope_files": _norm_str_list(options.get("scope_files"), as_path=True),
        "scope_hops": scope_hops,
        "max_scope_files": max_scope_files,
        "include_sibling_files": include_sibling_files,
        "entry_methods": _norm_str_list(options.get("entry_methods"), as_path=False),
        "auto_entry_on_scope": bool(options.get("auto_entry_on_scope", False)),
        "max_auto_entries": max_auto_entries,
        "max_entry_seconds": max_entry_seconds,
        "max_total_context": max_total_context,
        "max_global_seconds": max_global_seconds,
        "taint_entry_params": bool(options.get("taint_entry_params", False)),
        "incremental": bool(options.get("incremental", False)),
        "enable_extern_mocks": bool(options.get("enable_extern_mocks", False)),
    }


def _scoped_files_for(path: str, exts: list[str], options: dict | None) -> list[Path] | None:
    opts = normalize_options(options)
    if not opts["scope_files"]:
        return None
    root = Path(path).resolve()
    if not root.is_dir():
        return None
    load_engine()
    from lian.preparation import _expand_scope_files
    selected, _seeds = _expand_scope_files(
        str(root),
        opts["scope_files"],
        {e.lower() for e in exts},
        hops=opts["scope_hops"],
        max_files=opts["max_scope_files"],
        include_siblings=opts["include_sibling_files"],
    )
    return [Path(p) for p in sorted(selected)]


def _compute_snapshot(path: str, exts: list[str], options: dict | None, scan: dict | None, scoped: list[Path] | None = None) -> str:
    if scoped is None:
        scoped = _scoped_files_for(path, exts, options)
    if scoped is None:
        sc = scan or {}
        return project_snapshot(
            path, exts,
            include=sc.get("include") or None,
            respect_gitignore=sc.get("respect_gitignore", True),
        )
    root = Path(path).resolve()
    digest = hashlib.sha256()
    for fp in scoped:
        rel = fp.relative_to(root).as_posix()
        fd = hashlib.sha256()
        with fp.open("rb") as stream:
            for chunk in iter(lambda: stream.read(128 * 1024), b""):
                fd.update(chunk)
        digest.update(json.dumps([rel, fd.hexdigest()]).encode("utf-8"))
    return digest.hexdigest()


def _compute_file_stats(path: str, exts: list[str], options: dict | None, scan: dict | None, scoped: list[Path] | None = None) -> dict | None:
    if scoped is None:
        scoped = _scoped_files_for(path, exts, options)
    if scoped is None:
        sc = scan or {}
        return collect_file_stats(
            path, exts,
            include=sc.get("include") or None,
            respect_gitignore=sc.get("respect_gitignore", True),
        )
    root = Path(path).resolve()
    stats: dict[str, list[int]] = {}
    for fp in scoped:
        st = fp.stat()
        stats[fp.relative_to(root).as_posix()] = [st.st_mtime_ns, st.st_size]
    return stats


def settings_snapshot(options: dict | None) -> str:
    """Hash YAML files under default_settings/additional_settings so rule edits invalidate cache."""
    from lian_skill_runtime.engine import ENGINE_ROOT

    opts = normalize_options(options)
    digest = hashlib.sha256()
    found_any = False
    for key in ("default_settings", "additional_settings"):
        raw = opts.get(key) or ""
        if not raw:
            if key == "default_settings":
                builtin = ENGINE_ROOT / "default_settings"
                if builtin.is_dir():
                    raw = str(builtin)
                else:
                    continue
            else:
                continue
        root = Path(raw).expanduser().resolve()
        if not root.is_dir():
            digest.update(f"{key}:missing:{root}\n".encode("utf-8"))
            found_any = True
            continue
        found_any = True
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
            for name in sorted(filenames):
                if not name.endswith((".yaml", ".yml")):
                    continue
                fp = Path(dirpath) / name
                if fp.is_symlink() or not fp.is_file():
                    continue
                rel = fp.relative_to(root).as_posix()
                digest.update(f"{key}:{rel}\n".encode("utf-8"))
                try:
                    digest.update(fp.read_bytes())
                except OSError:
                    digest.update(b"<unreadable>")
                digest.update(b"\n")
    return digest.hexdigest() if found_any else ""


class Workspace:
    def __init__(self, directory: str | os.PathLike | None = None):
        self.dir = Path(directory).expanduser().resolve() if directory else default_workspace_dir()
        self.runs_file = self.dir / "runs.json"
        self._loaded = {"results": None, "loader": None, "root": None}
        self._thread_lock = threading.RLock()
        self._lock_local = threading.local()

    # -- locking and persistence -------------------------------------------------
    @contextmanager
    def lock(self, exclusive: bool = True):
        local = self._lock_local
        depth = getattr(local, "depth", 0)
        is_excl = getattr(local, "exclusive", False)
        if depth > 0:
            if exclusive and not is_excl:
                raise RuntimeError("Cannot upgrade shared workspace lock to exclusive lock in the same process.")
            local.depth = depth + 1
            try:
                yield
            finally:
                local.depth = depth
            return
        with self._thread_lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            with open(self.dir / ".workspace.lock", "a+b") as handle:
                if os.name == "nt":
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                    local.depth = 1
                    local.exclusive = True
                    try:
                        yield
                    finally:
                        local.depth = 0
                        local.exclusive = False
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
                    fcntl.flock(handle, mode)
                    local.depth = 1
                    local.exclusive = exclusive
                    try:
                        yield
                    finally:
                        local.depth = 0
                        local.exclusive = False
                        fcntl.flock(handle, fcntl.LOCK_UN)

    def load_runs(self) -> dict:
        if self.runs_file.exists():
            try:
                with open(self.runs_file, encoding="utf-8") as handle:
                    data = json.load(handle)
                if isinstance(data, dict):
                    data.setdefault("current", None)
                    data.setdefault("runs", {})
                    return data
            except (OSError, json.JSONDecodeError):
                pass
        return {"current": None, "runs": {}}

    def save_runs(self, data: dict):
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.runs_file.with_name(self.runs_file.name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        os.replace(tmp, self.runs_file)

    # -- run selection and loader -------------------------------------------------
    def current_run_info(self) -> dict | None:
        data = self.load_runs()
        run = data["runs"].get(data["current"] or "")
        if run:
            return run
        if os.path.isdir(self.dir / "frontend"):
            langs = (os.environ.get("LIAN_LANGS", "python") or "python").split(",")
            return {"key": None, "path": "(results made by hand, outside this server)",
                    "language": langs[0], "results": str(self.dir)}
        return None

    def select_run(self, run_id: str | None = None, project: str | None = None,
                   language: str | None = None) -> dict:
        data = self.load_runs()
        runs = data.get("runs", {})
        if run_id:
            if run_id in runs:
                return runs[run_id]
            matches = [key for key in runs if key.startswith(run_id)]
            if len(matches) == 1:
                return runs[matches[0]]
            raise LianError(f"no saved run with id {run_id}" + (f" (matches: {', '.join(matches)})" if matches else ""),
                            code=EXIT_STATE, fix="Run `lian runs list` to see saved run ids.")
        if project:
            full = os.path.abspath(os.path.expanduser(project))
            matches = [(key, run) for key, run in runs.items()
                       if os.path.abspath(run.get("path", "")) == full
                       and (not language or run.get("language") == language)]
            if not matches:
                raise LianError(f"no saved analysis for {full}" + (f" ({language})" if language else ""),
                                code=EXIT_STATE,
                                fix=f"Run `lian analyze {project} --language {language or 'python'}` first.")
            if data.get("current") in dict(matches):
                return dict(matches)[data["current"]]
            matches.sort(key=lambda item: item[1].get("finished", ""), reverse=True)
            return matches[0][1]
        run = runs.get(data.get("current") or "")
        if not run:
            raise LianError("There are no lian results yet. Run `lian analyze <path>` (or the run_lian MCP tool) first.",
                            code=EXIT_STATE)
        return run

    def get_loader(self, run: dict | None = None):
        if run is None:
            run = self.current_run_info()
        if run is None or not os.path.isdir(os.path.join(run["results"], "frontend")):
            raise LianError("There are no lian results yet. Run `lian analyze <path>` (or the run_lian MCP tool) first.",
                            code=EXIT_STATE)
        if self._loaded["results"] != run["results"]:
            self.clear_loader_cache()
            with contextlib.redirect_stdout(sys.stderr):
                load_engine()
                from lian.args_parser import ArgsParser
                from lian.util.loader import Loader
                opts = ArgsParser().obtain_default_options()
                opts.workspace = run["results"]
                opts.lang = [run["language"]]
                opts.lang_extensions = extensions_for(run["language"]) or [".py"]
                loader = Loader(opts)
                loader.restore()
                all_mods = [loader.convert_module_id_to_module_info(u) for u in loader.get_all_unit_ids()]
                non_ext_files = [
                    m.original_path for m in all_mods
                    if m is not None and m.original_path and not getattr(m, "is_extern", False)
                ]
                files = non_ext_files or [m.original_path for m in all_mods if m is not None and m.original_path]
            root = os.path.commonpath(files) if files else ""
            if len(files) == 1:
                root = os.path.dirname(files[0])
            self._loaded.update(results=run["results"], loader=loader, root=root)
        return self._loaded["loader"]

    @property
    def root(self) -> str:
        return self._loaded.get("root") or ""

    def clear_loader_cache(self):
        old = self._loaded.get("loader")
        if old is not None and hasattr(old, "close"):
            old.close()
        self._loaded.update(results=None, loader=None, root=None)

    def _snapshot_matches(self, run: dict) -> bool:
        scan = run.get("scan") or {}
        exts = extensions_for(run.get("language", "python")) or [".py"]
        opts = run.get("options") or {}
        saved_stats = run.get("file_stats")
        saved_rels = run.get("scoped_rel_files")
        if isinstance(saved_stats, dict) and saved_stats and isinstance(saved_rels, list) and saved_rels:
            root = Path(run["path"]).resolve()
            try:
                cur_stats: dict[str, list[int]] = {}
                for rel in saved_rels:
                    st = (root / rel).stat()
                    cur_stats[rel] = [st.st_mtime_ns, st.st_size]
                if cur_stats == saved_stats:
                    return True
            except OSError:
                return False
        elif isinstance(saved_stats, dict) and saved_stats:
            cur_stats = _compute_file_stats(run["path"], exts, opts, scan)
            if cur_stats is not None and cur_stats == saved_stats:
                return True
        snapshot = _compute_snapshot(run["path"], exts, opts, scan)
        return snapshot == run.get("snapshot")

    def ensure_fresh(self, run: dict):
        """Raise when the analyzed sources changed since this run was published."""
        if not run.get("snapshot"):
            return
        try:
            fresh = self._snapshot_matches(run)
        except OSError as exc:
            raise LianError(f"Could not read the current source: {exc}", code=EXIT_STATE) from exc
        if not fresh:
            prefix = "Python source" if run.get("language") == "python" else "Source"
            raise LianError(f"{prefix} changed since analysis. Run Lian again on {run['path']}.",
                            code=EXIT_STATE,
                            fix=f"Run `lian analyze {run['path']}` and retry the query.")
        if run.get("settings_snapshot", "") != settings_snapshot(run.get("options")):
            raise LianError(f"Settings rules changed since analysis. Run Lian again on {run['path']}.",
                            code=EXIT_STATE,
                            fix=f"Run `lian analyze {run['path']}` and retry the query.")

    # -- engine invocation --------------------------------------------------------
    @staticmethod
    def _engine_error(log: str, returncode: int | None, language: str, path: str, timeout: int) -> str:
        if returncode is None:
            return f"Lian did not finish within {timeout} seconds. Try a smaller folder or a single file."
        if "Failed to load AST parser" in log:
            return f"Lian has no compiled {language} parser on this computer."
        if "No target file found" in log:
            return f"Lian found no {language} files in {path}. Check the path and the language."
        useful = [line for line in log.splitlines()
                  if "Pandas4Warning" not in line and "copy_on_write" not in line]
        return "Lian failed. last lines of its output: \n" + "\n".join(useful[-20:])

    def _publish(self, meta: dict, log: str, started: float, generation: Path | None,
                 seconds: float | None = None) -> dict:
        path, language, key, results = meta["path"], meta["language"], meta["key"], meta["results"]
        with contextlib.redirect_stdout(sys.stderr):
            exts = extensions_for(language) or [".py"]
            scan = meta.get("scan") or {}
            opts = meta.get("options") or {}
            scoped = _scoped_files_for(path, exts, opts)
            snapshot = _compute_snapshot(path, exts, opts, scan, scoped=scoped)
            file_stats = _compute_file_stats(path, exts, opts, scan, scoped=scoped)
        if snapshot != meta["snapshot"]:
            prefix = "Python sources" if language == "python" else "Sources"
            raise LianError(f"The {prefix} changed during analysis. Run Lian again.", code=EXIT_STATE,
                            fix=f"Run `lian analyze {path}` again when the files are stable.")
        data = self.load_runs()
        flows_file = os.path.join(results, "taint", "taint_data_flow.json")
        flows = 0
        if os.path.exists(flows_file):
            with open(flows_file, encoding="utf-8") as handle:
                flows = len(json.load(handle))
        parsed_count = log.count("GIR-Parsing:")
        if parsed_count == 0:
            db_path = os.path.join(results, "metadata.db")
            if os.path.isfile(db_path):
                import sqlite3

                conn = sqlite3.connect(db_path, timeout=10.0)
                try:
                    row = conn.execute(
                        "SELECT COUNT(*) FROM module_symbols WHERE unit_id > 0 AND COALESCE(is_extern, 0) = 0"
                    ).fetchone()
                    parsed_count = int(row[0]) if row else 0
                finally:
                    conn.close()
        total_files = len(scoped) if scoped is not None else parsed_count
        norm_opts = normalize_options(meta.get("options"))
        scoped_rel_files = sorted(file_stats.keys()) if (scoped is not None and isinstance(file_stats, dict)) else None
        info = {
            "key": key, "path": path, "language": language, "results": results,
            "snapshot": snapshot, "file_stats": file_stats, "finished": time.strftime("%Y-%m-%d %H:%M:%S"),
            "files": total_files, "parsed_files": parsed_count, "taint_flows": flows,
            "seconds": round(seconds if seconds is not None else time.time() - started, 1),
            "engine_version": __version__, "engine_layout": "stock-checkout",
            "options": norm_opts,
            "settings_snapshot": settings_snapshot(meta.get("options")),
            "scan": {"include": list(meta.get("scan", {}).get("include") or []),
                     "respect_gitignore": bool(meta.get("scan", {}).get("respect_gitignore", True))},
            "global_budget_exhausted": "[GlobalCap]" in log,
            "extern_mocks_active": bool(norm_opts.get("enable_extern_mocks", False)),
            "scope_truncated": bool(scoped is not None and len(scoped) >= int(norm_opts.get("max_scope_files", 60))),
        }
        if scoped_rel_files is not None:
            info["scoped_rel_files"] = scoped_rel_files
        previous = data["runs"].get(key)
        data["runs"][key] = info
        data["current"] = key
        self.save_runs(data)
        self.clear_loader_cache()
        if previous:
            self._cleanup_generation(previous.get("results", ""), keep=results)
        return {
            "analyzed": path, "language": language, "files": info["files"],
            "taint_flows": flows, "seconds": info["seconds"], "saved_runs": len(data["runs"]),
            "run_id": key, "status": "analyzed",
        }

    def _cleanup_generation(self, previous_results: str, keep: str):
        if not previous_results:
            return
        previous_generation = Path(previous_results).parent
        try:
            if (previous_generation.parent.parent == self.dir / "runs"
                    and previous_generation.name.startswith("analysis-")
                    and Path(previous_results).name == "lian_workspace"
                    and not previous_generation.is_symlink()
                    and previous_results != keep):
                shutil.rmtree(previous_generation, ignore_errors=True)
        except OSError:
            pass

    def _existing_reusable(self, path: str, language: str, options: dict, snapshot: str,
                           include: list, respect_gitignore: bool) -> dict | None:
        data = self.load_runs()
        run = data["runs"].get(run_key(path, language, _scope_run_suffix(options)))
        if not run:
            return None
        if run.get("snapshot") != snapshot:
            return None
        if run.get("engine_version") != __version__ or run.get("engine_layout") != "stock-checkout":
            return None
        _exec_only_keys = {"cores", "incremental"}
        saved_opts = {k: v for k, v in normalize_options(run.get("options")).items() if k not in _exec_only_keys}
        cur_opts = {k: v for k, v in options.items() if k not in _exec_only_keys}
        if saved_opts != cur_opts:
            return None
        if run.get("settings_snapshot", "") != settings_snapshot(options):
            return None
        if not os.path.isdir(os.path.join(run.get("results", ""), "frontend")):
            return None
        scan = run.get("scan") or {}
        if list(scan.get("include") or []) != list(include or []):
            return None
        if bool(scan.get("respect_gitignore", True)) != bool(respect_gitignore):
            return None
        return run

    def analyze(self, path: str, language: str, options: dict | None = None, *,
                force: bool = False, timeout: int = DEFAULT_TIMEOUT, include: list | None = None,
                respect_gitignore: bool = True) -> dict:
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.exists(path):
            raise LianError(f"{path} does not exist", code=EXIT_USAGE)
        exts = extensions_for(language)
        if not exts:
            raise LianError(f"Unsupported language {language}. Use one of: {', '.join(supported_languages())}.",
                            code=EXIT_USAGE)
        from lian_skill_runtime.engine import is_parser_available
        if not is_parser_available(language):
            raise LianError(f"Lian has no compiled {language} parser on this computer.", code=EXIT_ENV,
                            fix="Install a wheel/checkout that ships the parser for this platform and language.")
        options = normalize_options(options)
        include = list(include or [])
        scan = {"include": include, "respect_gitignore": respect_gitignore}
        try:
            snapshot = _compute_snapshot(path, exts, options, scan)
        except OSError as exc:
            raise LianError(f"Could not read the source before analysis: {exc}", code=EXIT_USAGE) from exc
        key = run_key(path, language, _scope_run_suffix(options))
        if not force:
            with self.lock(exclusive=True):
                existing = self._existing_reusable(path, language, options, snapshot, include, respect_gitignore)
                if existing:
                    data = self.load_runs()
                    data["current"] = key
                    self.save_runs(data)
                    self.clear_loader_cache()
                    return {
                        "analyzed": path, "language": language, "files": existing.get("files", 0),
                        "taint_flows": existing.get("taint_flows", 0), "seconds": 0,
                        "saved_runs": len(data["runs"]), "run_id": key, "status": "reused",
                    }
        with self.lock(exclusive=True):
            slot = self.dir / "runs" / key
            slot.mkdir(parents=True, exist_ok=True)
            generation = Path(tempfile.mkdtemp(prefix="analysis-", dir=str(slot)))
            active_marker = generation / ".active.pid"
            active_marker.write_text(str(os.getpid()), encoding="utf-8")
            runs_map = self.load_runs().get("runs", {})
            prev_results = (runs_map.get(key) or {}).get("results", "")
            if options.get("incremental") and not (prev_results and os.path.isdir(os.path.join(prev_results, "frontend"))):
                norm_path = os.path.abspath(os.path.expanduser(path))
                candidates = [
                    r for r in runs_map.values()
                    if isinstance(r, dict)
                    and r.get("engine_version") == __version__
                    and os.path.abspath(os.path.expanduser(str(r.get("path") or ""))) == norm_path
                    and r.get("language") == language
                    and r.get("results")
                    and os.path.isdir(os.path.join(str(r["results"]), "frontend"))
                ]
                candidates.sort(key=lambda r: str(r.get("finished") or ""), reverse=True)
                if candidates:
                    prev_results = str(candidates[0]["results"])
            results = str(generation / "lian_workspace")
            if options.get("incremental") and prev_results and os.path.isdir(os.path.join(prev_results, "frontend")):
                try:
                    shutil.copytree(prev_results, results, ignore=shutil.ignore_patterns("backup", "bak"))
                except OSError:
                    shutil.rmtree(results, ignore_errors=True)
        started = time.time()
        try:
            try:
                proc = run_analysis(path, language, results, options, scan, timeout)
                log, returncode = proc.stdout + proc.stderr, proc.returncode
            except subprocess.TimeoutExpired:
                log, returncode = "", None
            except (OSError, ValueError) as exc:
                log, returncode = str(exc), 1
            if returncode != 0 or returncode is None:
                raise LianError(self._engine_error(log, returncode, language, path, timeout),
                                code=EXIT_ANALYSIS,
                                fix="Try a smaller folder or a single file, or check `lian doctor`.")
            if not os.path.isdir(os.path.join(results, "frontend")):
                raise LianError("Lian did not produce a frontend workspace.", code=EXIT_ANALYSIS)
            meta = {"path": path, "language": language, "key": key, "results": results,
                    "snapshot": snapshot, "options": options, "scan": scan}
            with self.lock(exclusive=True):
                active_marker.unlink(missing_ok=True)
                return self._publish(meta, log, started, generation)
        finally:
            with self.lock(exclusive=True):
                active_marker.unlink(missing_ok=True)
                published = self.load_runs()["runs"].get(key)
                if not published or published.get("results") != results:
                    shutil.rmtree(generation, ignore_errors=True)

    # -- async analysis jobs ------------------------------------------------------
    def _jobs(self) -> list[dict]:
        jobs = []
        base = self.dir / "runs"
        if not base.is_dir():
            return jobs
        for job_file in sorted(base.glob("*/analysis-*/job.json")):
            try:
                job = json.loads(job_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            job["_job_file"] = str(job_file)
            job["_generation"] = str(job_file.parent)
            done = Path(job.get("done", ""))
            if done.is_file():
                try:
                    job["_done"] = json.loads(done.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    job["_done"] = None
                job["_state"] = "done"
            elif self._pid_alive(job.get("pid")):
                job["_state"] = "running"
            else:
                job["_state"] = "lost"
            jobs.append(job)
        jobs.sort(key=lambda item: item.get("started", ""), reverse=True)
        return jobs

    @staticmethod
    def _pid_alive(pid) -> bool:
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return False
        if pid <= 0:
            return False
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        # A zombie process still answers kill(pid, 0); treat it as not running.
        try:
            stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            state = stat.rsplit(")", 1)[1].split()[0]
            if state == "Z":
                return False
        except (OSError, IndexError):
            pass
        return True

    def _find_job(self, path: str, language: str | None = None, run_id: str | None = None) -> dict | None:
        full = os.path.abspath(os.path.expanduser(path)) if path else ""
        for job in self._jobs():
            if run_id and job.get("key") != run_id:
                continue
            if job.get("path") != full:
                continue
            if language and job.get("language") != language:
                continue
            return job
        return None

    def analyze_async(self, path: str, language: str, options: dict | None = None, *,
                      timeout: int = DEFAULT_TIMEOUT, include: list | None = None,
                      respect_gitignore: bool = True) -> dict:
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.exists(path):
            raise LianError(f"{path} does not exist", code=EXIT_USAGE)
        exts = extensions_for(language)
        if not exts:
            raise LianError(f"Unsupported language {language}.", code=EXIT_USAGE)
        options = normalize_options(options)
        include = list(include or [])
        scan = {"include": include, "respect_gitignore": respect_gitignore}
        snapshot = _compute_snapshot(path, exts, options, scan)
        key = run_key(path, language, _scope_run_suffix(options))
        existing = self._existing_reusable(path, language, options, snapshot, include, respect_gitignore)
        if existing:
            data = self.load_runs()
            data["current"] = key
            self.save_runs(data)
            return {"status": "reused", "run_id": key, "analyzed": path, "language": language,
                    "files": existing.get("files", 0), "taint_flows": existing.get("taint_flows", 0)}
        slot = self.dir / "runs" / key
        slot.mkdir(parents=True, exist_ok=True)
        generation = Path(tempfile.mkdtemp(prefix="analysis-", dir=str(slot)))
        results = str(generation / "lian_workspace")
        log = str(generation / "engine.log")
        done = str(generation / "done.json")
        job_file = generation / "job.json"
        scan = {"include": include, "respect_gitignore": respect_gitignore}
        cmd = [sys.executable, "-m", "lian_skill_runtime.agent.job_runner", str(job_file)]
        job = {"path": path, "language": language, "key": key, "results": results,
               "snapshot": snapshot, "options": options, "scan": scan,
               "started": time.strftime("%Y-%m-%d %H:%M:%S"), "log": log, "done": done,
               "job_file": str(job_file), "timeout": timeout}
        job_file.write_text(json.dumps(job, indent=2), encoding="utf-8")
        with open(generation / "runner.log", "ab") as runner_log:
            popen_kwargs = {"stdout": runner_log, "stderr": subprocess.STDOUT}
            if os.name == "nt":
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                popen_kwargs["start_new_session"] = True
            process = subprocess.Popen(cmd, **popen_kwargs)
        job["pid"] = process.pid
        updated_job = job_file.with_suffix(".tmp")
        updated_job.write_text(json.dumps(job, indent=2), encoding="utf-8")
        updated_job.replace(job_file)
        return {"status": "running", "run_id": key, "analyzed": path, "language": language,
                "pid": process.pid, "log": log, "job_file": str(job_file),
                "note": "Use `lian status --project <path> --wait` to collect the result."}

    def _is_active_sync_generation(self, generation: Path) -> bool:
        marker = generation / ".active.pid"
        if not marker.is_file():
            return False
        try:
            return self._pid_alive(marker.read_text(encoding="utf-8").strip())
        except OSError:
            return False

    def _finalize_job(self, job: dict) -> dict | None:
        job_file = Path(job["_job_file"])
        if not job_file.is_file():
            return None
        try:
            fresh = json.loads(job_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        fresh["_job_file"] = str(job_file)
        fresh["_generation"] = str(job_file.parent)
        done_path = Path(fresh.get("done", ""))
        if done_path.is_file():
            try:
                done = json.loads(done_path.read_text(encoding="utf-8")) or {}
            except (OSError, json.JSONDecodeError):
                done = {}
            state = "done"
        elif self._pid_alive(fresh.get("pid")):
            return {"_still_running": True, "pid": fresh.get("pid")}
        else:
            done = {}
            state = "lost"
        log_path = Path(fresh.get("log", ""))
        log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
        results = fresh["results"]
        generation = Path(fresh["_generation"])
        if state == "lost":
            shutil.rmtree(generation, ignore_errors=True)
            raise LianError("The background analysis exited without producing a result.",
                            code=EXIT_ANALYSIS, fix=f"Inspect {log_path} or rerun `lian analyze {fresh['path']}`.")
        if done.get("returncode", 1) != 0 or done.get("error"):
            shutil.rmtree(generation, ignore_errors=True)
            message = self._engine_error(log, 1, fresh["language"], fresh["path"], int(fresh.get("timeout", DEFAULT_TIMEOUT)))
            if done.get("error"):
                message = f"Background analysis failed: {done['error']}\n{message}"
            raise LianError(message, code=EXIT_ANALYSIS, fix="Check `lian doctor` or rerun with a smaller folder.")
        if not os.path.isdir(os.path.join(results, "frontend")):
            shutil.rmtree(generation, ignore_errors=True)
            raise LianError("Lian did not produce a frontend workspace.", code=EXIT_ANALYSIS)
        try:
            result = self._publish(fresh, log, 0, generation, seconds=done.get("seconds"))
        except LianError:
            shutil.rmtree(generation, ignore_errors=True)
            raise
        for name in ("job.json", "done.json"):
            try:
                (generation / name).unlink()
            except OSError:
                pass
        return result

    # -- status / runs / workspace ------------------------------------------------
    def status(self, project: str, language: str | None = None, wait: bool = False,
               timeout: int = DEFAULT_TIMEOUT) -> dict:
        full = os.path.abspath(os.path.expanduser(project))
        with self.lock(exclusive=False):
            job = self._find_job(full, language)
        if job:
            if job.get("_state") in ("done", "lost"):
                with self.lock(exclusive=True):
                    finalized = self._finalize_job(job)
                if isinstance(finalized, dict) and finalized.get("_still_running"):
                    job["_state"] = "running"
                    job["pid"] = finalized.get("pid")
                else:
                    job = None
            if job and job.get("_state") == "running" and not wait:
                return {"project": full, "status": "running", "run_id": job["key"],
                        "language": job["language"], "pid": job.get("pid"), "log": job.get("log")}
            if job:
                deadline = time.time() + timeout
                while job and job.get("_state") == "running":
                    if time.time() > deadline:
                        raise LianError(f"Timed out after {timeout} seconds waiting for the analysis to finish.",
                                        code=EXIT_ANALYSIS,
                                        fix=f"Check `lian status --project {project}` again, or inspect {job.get('log')}.")
                    time.sleep(1)
                    with self.lock(exclusive=False):
                        job = self._find_job(full, language)
                if job and job.get("_state") in ("done", "lost"):
                    with self.lock(exclusive=True):
                        finalized = self._finalize_job(job)
                    if isinstance(finalized, dict) and finalized.get("_still_running"):
                        return {"project": full, "status": "running", "run_id": job["key"],
                                "language": job["language"], "pid": finalized.get("pid"), "log": job.get("log")}
        with self.lock(exclusive=False):
            data = self.load_runs()
        runs = [(key, run) for key, run in data["runs"].items()
                if os.path.abspath(run.get("path", "")) == full
                and (not language or run.get("language") == language)]
        if not runs:
            return {"project": full, "status": "not_analyzed", "run_id": None,
                    "source_snapshot_valid": False, "settings_snapshot_valid": False, "last_success": None}
        if data.get("current") in dict(runs):
            key, run = data["current"], dict(runs)[data["current"]]
        else:
            runs.sort(key=lambda item: item[1].get("finished", ""), reverse=True)
            key, run = runs[0]
        try:
            snapshot_valid = self._snapshot_matches(run)
        except OSError:
            snapshot_valid = False
        settings_valid = run.get("settings_snapshot", "") == settings_snapshot(normalize_options(run.get("options")))
        if not snapshot_valid or not settings_valid:
            state = "stale"
        elif not os.path.isdir(os.path.join(run.get("results", ""), "frontend")):
            state = "incompatible"
        else:
            state = "valid"
        return {
            "project": full, "status": state, "run_id": key, "language": run.get("language"),
            "source_snapshot_valid": snapshot_valid,
            "settings_snapshot_valid": settings_valid,
            "options": normalize_options(run.get("options")),
            "engine_version": run.get("engine_version"),
            "results": run.get("results"),
            "last_success": {k: run.get(k) for k in ("finished", "files", "taint_flows", "seconds")},
        }

    def current_run_payload(self) -> dict:
        data = self.load_runs()
        run = self.current_run_info()
        saved = [{"run_id": k, "path": r["path"], "language": r["language"],
                  "finished": r.get("finished"), "files": r.get("files"),
                  "taint_flows": r.get("taint_flows"), "current": k == data["current"]}
                 for k, r in sorted(data["runs"].items(),
                                    key=lambda kv: kv[1].get("finished", ""), reverse=True)]
        current = None
        if run:
            current = {"run_id": run.get("key"), "path": run.get("path"), "language": run.get("language")}
            current.update({k: run[k] for k in ("finished", "files", "taint_flows") if k in run})
        return {"current": current, "saved_runs": saved,
                "note": None if current else "nothing is loaded. Run `lian analyze <path>` first."}

    def use_run(self, target: str, language: str = "python") -> dict:
        data = self.load_runs()
        runs = data["runs"]
        if target in runs:
            matches = [target]
        else:
            prefix = [key for key in runs if key.startswith(target)]
            if len(prefix) == 1 and len(target) >= 8:
                matches = prefix
            else:
                full = os.path.abspath(os.path.expanduser(target))
                matches = [k for k, r in runs.items() if r.get("language") == language
                           and (r.get("path") == full
                                or os.path.basename(r.get("path", "").rstrip(os.sep)) == target.rstrip(os.sep))]
        if not matches:
            known = ", ".join(r.get("path", "") for r in runs.values()) or "none"
            raise LianError(f"no saved {language} run for {target}. saved runs: {known}. Run `lian analyze` to create one.",
                            code=EXIT_STATE)
        if len(matches) > 1:
            raise LianError(f"{target} matches several saved runs; use the full path: "
                            + ", ".join(runs[k].get("path", "") for k in matches), code=EXIT_STATE)
        data["current"] = matches[0]
        self.save_runs(data)
        self.clear_loader_cache()
        run = runs[matches[0]]
        return {"now_reading": run["path"], "run_id": matches[0], "language": run["language"],
                "finished": run["finished"], "taint_flows": run["taint_flows"]}

    def workspace_payload(self) -> dict:
        payload = self.current_run_payload()
        return {"workspace_dir": str(self.dir), **payload}

    def clean(self, keep: int | None = None, dry_run: bool = False) -> dict:
        data = self.load_runs()
        runs = data["runs"]
        published = {key: run.get("results", "") for key, run in runs.items()}
        active_gens = {Path(j["_generation"]).resolve() for j in self._jobs() if j.get("_state") == "running"}
        remove_generations = []
        for slot in sorted((self.dir / "runs").glob("*")) if (self.dir / "runs").is_dir() else []:
            if not slot.is_dir():
                continue
            keep_results = {published[k] for k in published if Path(published[k]).parent.parent == slot}
            for generation in sorted(slot.glob("analysis-*")):
                if (generation.is_dir()
                        and generation.resolve() not in active_gens
                        and not self._is_active_sync_generation(generation)
                        and not any(Path(r).parent == generation for r in keep_results)):
                    remove_generations.append(generation)
        remove_runs = []
        if keep is not None and keep >= 0 and len(runs) > keep:
            ordered = sorted(runs.items(), key=lambda item: item[1].get("finished", ""), reverse=True)
            for key, run in ordered[keep:]:
                if key == data.get("current") and keep > 0:
                    continue
                slot = self.dir / "runs" / key
                if slot.is_dir() and any(
                    g.is_dir() and (g.resolve() in active_gens or self._is_active_sync_generation(g))
                    for g in slot.glob("analysis-*")
                ):
                    continue
                remove_runs.append((key, run))
        removed = []
        if not dry_run:
            for generation in remove_generations:
                shutil.rmtree(generation, ignore_errors=True)
                removed.append(str(generation))
            for key, run in remove_runs:
                runs.pop(key, None)
                if data.get("current") == key:
                    data["current"] = None
                slot = self.dir / "runs" / key
                shutil.rmtree(slot, ignore_errors=True)
                removed.append(str(slot))
            self.save_runs(data)
            self.clear_loader_cache()
        return {"workspace_dir": str(self.dir), "dry_run": dry_run,
                "orphaned_generations": [str(g) for g in remove_generations],
                "removed_runs": [key for key, _ in remove_runs], "removed": removed}
