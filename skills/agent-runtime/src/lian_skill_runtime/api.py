"""Public Python API for the agent-facing Lian commands.

Each function returns the same ``dict`` that the corresponding CLI command prints
with ``--json`` (same keys, same ``status`` values, same error envelope). Errors are
returned as an error envelope with ``status``/``error``/``exit_code``/``fix`` rather
than raised, mirroring a failed CLI call.

Example::

    from lian_skill_runtime.api import analyze, status, query

    result = analyze("project/", force=True)
    print(result["run_id"], result["status"])
    print(status("project/")["status"])
    methods = query("methods", project="project/", file="app.py")
    trace = query(
        "trace-value",
        path=result["analyzed"],
        source_file="app.py", source_line=10, source_symbol="user_input",
        use_file="db.py", use_line=4, use_symbol="value",
    )
"""
from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

from lian_skill_runtime import __version__
from lian_skill_runtime import capabilities as _capabilities
from lian_skill_runtime.agent import cli as _cli
from lian_skill_runtime.agent.errors import EXIT_ENV, EXIT_USAGE, LianError
from lian_skill_runtime.agent.queries import QueryService
from lian_skill_runtime.agent.workspace import Workspace, normalize_options
from lian_skill_runtime.engine import is_parser_available

__all__ = ["analyze", "status", "query", "QuerySession", "extract_security_slice", "capabilities", "__version__"]


def _error(command: str, error: LianError) -> dict:
    payload = {**error.details, "status": error.status, "error": error.message,
               "message": error.message, "exit_code": error.code}
    if error.fix:
        payload["fix"] = error.fix
    return _cli.envelope(command, payload)


def capabilities() -> dict:
    """Return the same payload as ``lian capabilities --json``."""
    return _cli.envelope("capabilities", {"capabilities": _capabilities.current_capabilities()})


def analyze(path: str, language: str | None = None, *, workspace: str | os.PathLike | None = None,
            force: bool = False, timeout: int = 600, async_mode: bool = False,
            include: list[str] | None = None, respect_gitignore: bool = True,
            additional_settings: str = "", default_settings: str = "",
            enable_p2: bool = False, enable_context_budget: bool = False,
            cores: int = 1, scope_files: list[str] | None = None,
            scope_hops: int = 1, max_scope_files: int = 60,
            include_sibling_files: int = 0,
            entry_methods: list[str] | None = None,
            auto_entry_on_scope: bool = False,
            max_auto_entries: int = 40,
            max_entry_seconds: int = 0,
            max_total_context: int = 0,
            max_global_seconds: int = 0,
            taint_entry_params: bool = False,
            incremental: bool = False,
            enable_extern_mocks: bool = False) -> dict[str, Any]:
    """Analyze a file or project. Mirrors ``lian analyze <path> --json``."""
    command = "analyze"
    ws: Workspace | None = None
    try:
        ws = Workspace(workspace)
        include = list(include or [])
        full = os.path.abspath(os.path.expanduser(str(path)))
        if not os.path.exists(full):
            raise LianError(f"{full} does not exist", code=EXIT_USAGE)
        chosen = _cli.choose_language(full, language, include, respect_gitignore)
        if not is_parser_available(chosen):
            raise LianError(f"Lian has no compiled {chosen} parser on this computer.",
                            code=EXIT_ENV,
                            fix="Install a wheel/checkout that ships the parser for this platform and language.")
        settings: dict[str, str] = {}
        for name, value in (("additional_settings", additional_settings),
                            ("default_settings", default_settings)):
            if value:
                resolved = Path(value).expanduser().resolve()
                if not resolved.is_dir():
                    raise LianError(f"{name} directory does not exist: {value}", code=EXIT_USAGE)
                settings[name] = str(resolved)
            else:
                settings[name] = ""
        options = normalize_options({
            **settings, "enable_p2": enable_p2,
            "enable_context_budget": enable_context_budget, "cores": cores,
            "scope_files": scope_files or [], "scope_hops": scope_hops,
            "max_scope_files": max_scope_files,
            "include_sibling_files": include_sibling_files,
            "entry_methods": entry_methods or [],
            "auto_entry_on_scope": auto_entry_on_scope,
            "max_auto_entries": max_auto_entries,
            "max_entry_seconds": max_entry_seconds,
            "max_total_context": max_total_context,
            "max_global_seconds": max_global_seconds,
            "taint_entry_params": taint_entry_params,
            "incremental": incremental,
            "enable_extern_mocks": enable_extern_mocks,
        })
        if async_mode:
            with ws.lock(exclusive=True):
                result = ws.analyze_async(full, chosen, options, timeout=timeout,
                                          include=include, respect_gitignore=respect_gitignore)
        else:
            result = ws.analyze(full, chosen, options, force=force, timeout=timeout,
                                include=include, respect_gitignore=respect_gitignore)
        return _cli.envelope("analyze", {**result, "workspace": str(ws.dir)})
    except LianError as error:
        return _error(command, error)
    finally:
        if ws is not None:
            ws.clear_loader_cache()


def status(project: str, language: str | None = None, *, workspace: str | os.PathLike | None = None,
           wait: bool = False, timeout: int = 600) -> dict[str, Any]:
    """Check whether a project's saved analysis is reusable. Mirrors ``lian status --json``."""
    command = "status"
    ws: Workspace | None = None
    try:
        ws = Workspace(workspace)
        result = ws.status(project, language, wait=bool(wait), timeout=timeout)
        return _cli.envelope("status", {**result, "workspace": str(ws.dir)})
    except LianError as error:
        return _error(command, error)
    finally:
        if ws is not None:
            ws.clear_loader_cache()


def _require(kwargs: dict, name: str):
    if name not in kwargs or kwargs[name] is None:
        raise LianError(f"missing required argument '{name}'", code=EXIT_USAGE)
    return kwargs[name]


def _as_int(value: Any, name: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise LianError(f"invalid integer for '{name}': {value!r}", code=EXIT_USAGE) from exc


def _dispatch_query(ws: Workspace, service: QueryService, what: str, params: dict[str, Any]) -> dict[str, Any]:
    kind = str(what).replace("_", "-")
    command = f"query {kind}"
    if kind == "methods":
        result = service.list_methods(params.get("file", ""), params.get("name_contains", ""),
                                      _as_int(params.get("offset", 0), "offset"),
                                      _as_int(params.get("limit", 100), "limit"))
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "find-method":
        result = service.find_method(str(_require(params, "name")))
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "method-source":
        result = service.get_method_source(str(_require(params, "function")), params.get("file", ""))
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "callers":
        result = service.find_callers(str(_require(params, "method_name")))
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "callees":
        result = service.find_callees(str(_require(params, "method_name")), params.get("file", ""))
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "call-path":
        result = service.call_path(str(_require(params, "from_function")),
                                   str(_require(params, "to_function")),
                                   params.get("from_file", ""), params.get("to_file", ""))
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "trace-value":
        result = service.trace_value(
            str(_require(params, "path")), str(_require(params, "source_file")),
            _as_int(_require(params, "source_line"), "source_line"), str(_require(params, "source_symbol")),
            str(_require(params, "use_file")), _as_int(_require(params, "use_line"), "use_line"),
            str(_require(params, "use_symbol")), language=params.get("language"))
        return _cli.envelope(command, result)
    if kind == "flows-from":
        result = service.flows_from(
            str(_require(params, "path")), str(_require(params, "source_file")),
            _as_int(_require(params, "source_line"), "source_line"), str(_require(params, "source_symbol")),
            language=params.get("language"))
        return _cli.envelope(command, result)
    if kind == "flows-to":
        result = service.flows_to(
            str(_require(params, "path")), str(_require(params, "use_file")),
            _as_int(_require(params, "use_line"), "use_line"), str(_require(params, "use_symbol")),
            language=params.get("language"))
        return _cli.envelope(command, result)
    if kind == "taint-flows":
        result = service.list_taint_flows(params.get("file", ""))
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "sibling-parity":
        result = service.sibling_parity(
            params.get("target_files"),
            min_siblings=_as_int(params.get("min_siblings", 2), "min_siblings"),
        )
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "reach-boundary":
        result = service.reach_boundary(str(_require(params, "symbol")), params.get("file", ""))
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "security-slice":
        result = service.security_slice(
            params.get("target_files"),
            max_call_chains=_as_int(params.get("max_call_chains", 30), "max_call_chains"),
            max_taint_flows=_as_int(params.get("max_taint_flows", 100), "max_taint_flows"),
            max_sibling_diffs=_as_int(params.get("max_sibling_diffs", 40), "max_sibling_diffs"),
        )
        meta = service.active_run()
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), **result})
    if kind == "annotate":
        meta = service.active_run()
        annotate_kind = params.get("kind", "flows")
        if annotate_kind == "flows":
            text = service.annotate_flows(_as_int(params.get("flow", 0), "flow"), params.get("file", ""),
                                          _as_int(params.get("context", 1), "context"))
        elif annotate_kind == "calls":
            method_name = _require(params, "method_name")
            text = service.annotate_calls(str(method_name), params.get("file", ""),
                                          _as_int(params.get("context", 1), "context"))
        elif annotate_kind == "all":
            text = service.annotate_all(params.get("file", ""))
        else:
            raise LianError(f"unknown annotate kind: {annotate_kind}", code=EXIT_USAGE)
        return _cli.envelope(command, {"run_id": meta.get("key"), "project": meta.get("path"),
                                       "language": meta.get("language"), "kind": annotate_kind,
                                       "text": text})
    raise LianError(f"unknown query command: {kind}", code=EXIT_USAGE)


class QuerySession:
    """Persistent read-only query session keeping one Lian Loader warm across calls."""

    def __init__(self, workspace: str | os.PathLike, *, run_id: str | None = None,
                 project: str | None = None, language: str | None = None):
        self.ws = Workspace(workspace)
        self.run_id = run_id
        self.project = project
        self.language = language
        self._service: QueryService | None = None
        self._runs_mtime_ns: int | None = None
        self._lock = threading.RLock()

    def _current_runs_fingerprint(self) -> tuple[int, int, int] | None:
        try:
            st = self.ws.runs_file.stat()
            return (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def query(self, what: str, **params) -> dict[str, Any]:
        kind = str(what).replace("_", "-")
        command = f"query {kind}"
        try:
            with self._lock:
                with self.ws.lock(exclusive=False):
                    cur_fp = self._current_runs_fingerprint()
                    if self._service is not None and cur_fp != self._runs_mtime_ns:
                        self._service = None
                        self.ws.clear_loader_cache()
                    if self._service is None:
                        run = self.ws.select_run(self.run_id, self.project, self.language) if (self.run_id or self.project) else None
                        self._service = QueryService(self.ws, run)
                        self._runs_mtime_ns = cur_fp
                    if self.language and "language" not in params:
                        params = {**params, "language": self.language}
                    return _dispatch_query(self.ws, self._service, what, params)
        except LianError as error:
            return _error(command, error)

    def close(self) -> None:
        with self._lock:
            self._service = None
            self._runs_mtime_ns = None
            self.ws.clear_loader_cache()

    def __enter__(self) -> "QuerySession":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def query(what: str, *, workspace: str | os.PathLike | None = None,
          run_id: str | None = None, project: str | None = None,
          language: str | None = None, **params) -> dict[str, Any]:
    """Run a semantic query. Mirrors ``lian query <what> ... --json``.

    ``what`` is one of: methods, find-method, method-source, callers, callees,
    call-path, trace-value, flows-from, flows-to, taint-flows, annotate.
    Pass ``project`` or ``run_id`` to select a saved run; otherwise the current run is used.
    """
    kind = str(what).replace("_", "-")
    command = f"query {kind}"
    ws = Workspace(workspace)
    try:
        with ws.lock(exclusive=False):
            run = ws.select_run(run_id, project, language) if (run_id or project) else None
            service = QueryService(ws, run)
            if language and "language" not in params:
                params = {**params, "language": language}
            return _dispatch_query(ws, service, what, params)
    except LianError as error:
        return _error(command, error)
    finally:
        ws.clear_loader_cache()


def extract_security_slice(
    path: str,
    language: str | None = None,
    *,
    workspace: str | os.PathLike | None = None,
    target_files: list[str] | None = None,
    entry_methods: list[str] | None = None,
    scope_hops: int = 1,
    max_scope_files: int = 60,
    include_sibling_files: int = 0,
    auto_entry_on_scope: bool = True,
    max_auto_entries: int = 40,
    max_entry_seconds: int = 0,
    max_total_context: int = 0,
    max_global_seconds: int = 0,
    taint_entry_params: bool = True,
    enable_context_budget: bool = True,
    incremental: bool = True,
    enable_extern_mocks: bool = False,
    cores: int = 1,
    timeout: int = 60,
    force: bool = False,
    additional_settings: str = "",
    default_settings: str = "",
    max_call_chains: int = 30,
    max_taint_flows: int = 100,
    max_sibling_diffs: int = 40,
) -> dict[str, Any]:
    """Run scoped Lian analysis and return one unified security slice in a single call."""
    analysis = analyze(
        path,
        language,
        workspace=workspace,
        force=force,
        timeout=timeout,
        additional_settings=additional_settings,
        default_settings=default_settings,
        enable_context_budget=enable_context_budget,
        cores=cores,
        scope_files=target_files,
        scope_hops=scope_hops,
        max_scope_files=max_scope_files,
        include_sibling_files=include_sibling_files,
        entry_methods=entry_methods,
        auto_entry_on_scope=auto_entry_on_scope,
        max_auto_entries=max_auto_entries,
        max_entry_seconds=max_entry_seconds,
        max_total_context=max_total_context,
        max_global_seconds=max_global_seconds,
        taint_entry_params=taint_entry_params,
        incremental=incremental,
        enable_extern_mocks=enable_extern_mocks,
    )
    if analysis.get("status") not in ("analyzed", "reused"):
        return analysis
    sliced = query(
        "security-slice",
        workspace=workspace,
        run_id=analysis.get("run_id"),
        target_files=target_files,
        max_call_chains=max_call_chains,
        max_taint_flows=max_taint_flows,
        max_sibling_diffs=max_sibling_diffs,
    )
    if sliced.get("status") != "ok":
        return sliced
    return {**sliced, "analysis": analysis}
