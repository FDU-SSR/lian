"""Command-line interface for the agent-facing Lian commands.

Commands: doctor, capabilities, analyze, status, query, runs, workspace, mcp.
The legacy engine commands (lang, semantic, taint, run) are handled by lian.main.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from lian_skill_runtime import __version__
from lian_skill_runtime import capabilities as capabilities_mod
from lian_skill_runtime.agent.errors import (
    EXIT_ANALYSIS, EXIT_ENV, EXIT_OK, EXIT_STATE, EXIT_USAGE, LianError,
)
from lian_skill_runtime.agent.languages import (
    AUTO_DETECT_LANGUAGES, LANG_EXTENSIONS, detect_languages, extensions_for, supported_languages,
)
from lian_skill_runtime.agent.queries import QueryService
from lian_skill_runtime.agent.workspace import DEFAULT_TIMEOUT, Workspace, normalize_options, run_key
from lian_skill_runtime.engine import (
    ENGINE_ROOT, engine_environment, engine_main_path, is_parser_available, load_engine,
)

COMMANDS = {"doctor", "capabilities", "analyze", "status", "query", "runs", "workspace", "mcp"}


def _json_mode(args) -> bool:
    return bool(getattr(args, "json", False))


def envelope(command: str, payload: dict, status: str = "ok") -> dict:
    base = {"schema_version": 1, "command": command, "status": status, "version": __version__}
    base.update(payload)
    return base


def emit(args, payload: dict, human: str):
    if _json_mode(args):
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(human)


def fail(args, command: str, error: LianError) -> int:
    if _json_mode(args):
        payload = envelope(command, {**error.details, "status": error.status,
                                     "error": error.message, "message": error.message,
                                     "exit_code": error.code})
        if error.fix:
            payload["fix"] = error.fix
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"error: {error.message}", file=sys.stderr)
        if error.fix:
            print(f"fix: {error.fix}", file=sys.stderr)
    return error.code


def workspace_for(args) -> Workspace:
    return Workspace(getattr(args, "workspace", None))


# ---------------------------------------------------------------------------
# doctor / capabilities
# ---------------------------------------------------------------------------

def run_doctor(args) -> int:
    checks = []

    def check(name, ok, detail, fix="", warning=False):
        entry = {"name": name, "status": "ok" if ok else ("warning" if warning else "failed"),
                 "detail": detail}
        if fix and not ok:
            entry["fix"] = fix
        checks.append(entry)

    check("package", True, f"lian-analyzer {__version__} (Python {platform.python_version()})")
    caps = capabilities_mod.current_capabilities()
    platform_supported = bool(caps.get("platform_supported"))
    from lian_skill_runtime.platform_rules import SUPPORTED_PLATFORMS, parser_files, platform_label
    supported_text = ", ".join(SUPPORTED_PLATFORMS)
    check("platform", platform_supported,
          f"{platform.system().lower()} {platform.machine().lower()} -> {caps['platform']}"
          + ("" if platform_supported else " (unsupported_platform: no verified parser or query for this platform)"),
          f"Run on a supported platform ({supported_text}) or install a matching Lian wheel.")
    parser_dir = Path(caps["parser_dir"])
    verified_parse = [lang for lang, meta in caps.get("parse", {}).items() if meta.get("verified")]
    has_python = bool(caps.get("parse", {}).get("python", {}).get("verified"))
    platform_dir = parser_dir / caps["platform"]
    package_dir = ENGINE_ROOT.resolve()
    parser_details = []
    for so_file in parser_files(parser_dir, caps["platform"]):
        resolved = so_file.resolve()
        try:
            resolved.relative_to(package_dir)
            source = "bundled-package"
        except ValueError:
            source = "LIAN_HOME override" if os.environ.get("LIAN_HOME", "").strip() else "external-directory"
        meta = caps.get("parse", {}).get(so_file.stem, {})
        parser_details.append({
            "language": so_file.stem,
            "file": str(so_file),
            "version": meta.get("version") or __version__,
            "source": source,
            "sha256": hashlib.sha256(so_file.read_bytes()).hexdigest(),
            "verified": bool(meta.get("verified")),
        })
    parser_source = parser_details[0]["source"] if parser_details else "none"
    parser_version = parser_details[0]["version"] if parser_details else __version__
    check("parser", has_python,
          f"{len(verified_parse)} verified of {len(parser_details)} parser(s) in {parser_dir}; "
          f"version {parser_version}; source {parser_source}; "
          f"missing: {', '.join(caps['missing_parsers']) or 'none'}",
          f"Install a wheel/checkout that ships the {platform_label(caps['platform'])} Python parser, "
          "or rebuild with `python3 scripts/build-skill.py wheel`.")
    settings_dir = None
    try:
        from lian.config import config
        settings_dir = Path(config.DEFAULT_SETTINGS)
        required = [settings_dir / name for name in
                    ("source.yaml", "sink.yaml", "propagation.yaml", "entry.yaml")]
        missing = [p.name for p in required if not p.is_file()]
        check("settings", not missing, f"{settings_dir}" + (f"; missing: {', '.join(missing)}" if missing else ""),
              "Reinstall lian-analyzer; the default settings were not packaged correctly.")
    except Exception as exc:  # noqa: BLE001
        check("settings", False, f"could not resolve default settings: {exc}",
              "Reinstall lian-analyzer.")

    if has_python:
        with tempfile.TemporaryDirectory(prefix="lian-doctor-") as scratch:
            root = Path(scratch)
            sample = root / "check.py"
            sample.write_text("def check(value):\n    return value\n", encoding="utf-8")
            results = root / "lian_workspace"
            try:
                proc = subprocess.run(
                    [sys.executable, str(engine_main_path()), "lang", "-l", "python", "--nomock",
                     "--strict-parse-mode", "-w", str(results), str(sample)],
                    cwd=ENGINE_ROOT, env=engine_environment(), text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
                output = proc.stdout or ""
                ok = (proc.returncode == 0 and "Failed to load AST parser" not in output
                      and any((results / "frontend").glob("*")))
                tail = "; ".join(output.strip().splitlines()[-2:])
                check("parser_smoke", ok, "parsed a minimal Python sample" if ok else tail[-300:],
                      "Verify the parser binary and dependencies, then rerun `lian doctor`.")
            except (OSError, subprocess.SubprocessError) as exc:
                check("parser_smoke", False, str(exc), "Verify the parser binary and dependencies.")
    else:
        checks.append({"name": "parser_smoke", "status": "skipped", "detail": "no python parser available"})

    from lian_skill_runtime.agent.compat import MIN_SKILL_ENGINE_VERSION, skill_engine_compatible
    compatible = skill_engine_compatible()
    check("skill_compatibility", compatible,
          f"Skill requires lian-analyzer>={MIN_SKILL_ENGINE_VERSION}; engine {__version__} is "
          + ("compatible" if compatible else "too old"),
          f"Upgrade lian-analyzer to >={MIN_SKILL_ENGINE_VERSION} (pip install -U lian-analyzer).")
    mcp_available = importlib.util.find_spec("mcp") is not None
    checks.append({"name": "mcp", "status": "ok" if mcp_available else "warning",
                   "detail": "mcp package importable" if mcp_available else "mcp package not installed",
                   **({} if mcp_available else {"fix": "Install with `pip install lian-analyzer[mcp]` or `pip install mcp`."})})

    ws = workspace_for(args)
    try:
        ws.dir.mkdir(parents=True, exist_ok=True)
        probe = ws.dir / f".doctor-{os.getpid()}"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        check("workspace", True, f"{ws.dir} is writable")
    except OSError as exc:
        check("workspace", False, f"{ws.dir}: {exc}", "Set LIAN_WORKSPACE or --workspace to a writable directory.")

    failed = any(item["status"] == "failed" for item in checks)
    status = "failed" if failed else "ok"
    first_fix = next((item["fix"] for item in checks if item.get("fix") and item["status"] == "failed"), "")
    payload = envelope("doctor", {"status": status, "platform": caps["platform"],
                                  "platform_status": "supported" if platform_supported else "unsupported_platform",
                                  "checks": checks, "capabilities": caps,
                                  "parser_details": parser_details,
                                  **({"fix": first_fix} if first_fix else {})})
    lines = [f"{item['status']:7} {item['name']}: {item['detail']}" for item in checks]
    if parser_details:
        lines.append(f"parser version {parser_version}, source {parser_source}, sha256: "
                     + ", ".join(f"{item['language']}={item['sha256'][:12]}" for item in parser_details))
    if first_fix:
        lines.append(f"fix: {first_fix}")
    lines.append(f"lian doctor: {status}")
    emit(args, payload, "\n".join(lines))
    return EXIT_OK if not failed else EXIT_ENV


def run_capabilities(args) -> int:
    caps = capabilities_mod.current_capabilities()
    payload = envelope("capabilities", {"capabilities": caps})
    verified_parse = [lang for lang, meta in caps.get("parse", {}).items() if meta.get("verified")]
    unverified_parse = [lang for lang, meta in caps.get("parse", {}).items()
                        if meta.get("available") and not meta.get("verified")]
    lines = [f"lian-analyzer {__version__}",
             f"platform: {caps['platform']} ({'supported' if caps.get('platform_supported') else 'unsupported_platform'})",
             f"parse verified ({len(verified_parse)}): {', '.join(verified_parse) or 'none'}",
             f"parse available but unverified: {', '.join(unverified_parse) or 'none'}",
             f"missing parsers: {', '.join(caps['missing_parsers']) or 'none'}"]
    for language, queries in caps.get("query", {}).items():
        names = [f"{name} ({meta.get('version') or 'unversioned'})" for name, meta in queries.items()
                 if meta.get("verified")]
        lines.append(f"verified semantic queries [{language}]: {', '.join(names) or 'none'}")
    lines.append("parse verification means a minimal sample parsed; it does not imply semantic query support.")
    emit(args, payload, "\n".join(lines))
    return EXIT_OK


# ---------------------------------------------------------------------------
# analyze / status
# ---------------------------------------------------------------------------

def choose_language(path: str, requested: str | None, include: list[str], respect_gitignore: bool) -> str:
    if requested:
        if requested not in LANG_EXTENSIONS:
            raise LianError(f"Unsupported language {requested}. Use one of: {', '.join(supported_languages())}.",
                            code=EXIT_USAGE)
        return requested
    counts = detect_languages(path, include=include, respect_gitignore=respect_gitignore)
    counts = {lang: count for lang, count in counts.items() if lang in AUTO_DETECT_LANGUAGES}
    if not counts:
        raise LianError(f"No analyzable source files found in {path}.",
                        code=EXIT_ANALYSIS,
                        fix="Pass --language explicitly (for example --language python) or check the path.",
                        status="no_source_files")
    if len(counts) > 1:
        candidates = ", ".join(f"{lang}={count}" for lang, count in sorted(counts.items()))
        raise LianError(f"Multiple languages detected in {path}: {candidates}. Pass --language to choose.",
                        code=EXIT_USAGE,
                        fix=f"Run `lian analyze {path} --language <language>`.",
                        status="ambiguous_languages",
                        details={"candidates": counts})
    return next(iter(counts))


def run_analyze(args) -> int:
    ws = workspace_for(args)
    include = list(args.include or [])
    respect = not args.no_gitignore
    path = os.path.abspath(os.path.expanduser(args.path))
    if not os.path.exists(path):
        raise LianError(f"{path} does not exist", code=EXIT_USAGE)
    language = choose_language(path, args.language, include, respect)
    if not is_parser_available(language):
        from lian_skill_runtime.platform_rules import platform_label
        raise LianError(f"Lian has no compiled {language} parser on this computer.",
                        code=EXIT_ENV,
                        fix=f"Install a wheel/checkout that ships the {platform_label()} parser for this language.")
    settings = {}
    for option_name, value in (("additional_settings", args.additional_settings),
                               ("default_settings", args.default_settings)):
        if value:
            resolved = Path(value).expanduser().resolve()
            if not resolved.is_dir():
                raise LianError(f"{option_name} directory does not exist: {value}", code=EXIT_USAGE)
            settings[option_name] = str(resolved)
        else:
            settings[option_name] = ""
    options = normalize_options({
        **settings,
        "enable_p2": args.enable_p2,
        "enable_context_budget": args.enable_context_budget,
        "cores": args.cores,
        "scope_files": args.scope_files,
        "scope_hops": args.scope_hops,
        "max_scope_files": args.max_scope_files,
        "entry_methods": args.entry_methods,
        "auto_entry_on_scope": args.auto_entry_on_scope,
        "taint_entry_params": args.taint_entry_params,
        "incremental": args.incremental,
    })
    if args.async_mode:
        with ws.lock(exclusive=True):
            result = ws.analyze_async(path, language, options, timeout=args.timeout,
                                      include=include, respect_gitignore=respect)
    else:
        result = ws.analyze(path, language, options, force=args.force, timeout=args.timeout,
                            include=include, respect_gitignore=respect)
    result = dict(result)
    payload = envelope("analyze", {**result, "workspace": str(ws.dir)})
    if result.get("status") == "running":
        human = (f"analysis started: {path} ({language})\nrun id: {result['run_id']}\n"
                 f"pid: {result.get('pid')}\nlog: {result.get('log')}\n"
                 f"check with: lian status --project {path} --wait")
    elif result.get("status") == "reused":
        human = (f"reused existing analysis: {path} ({language})\nrun id: {result['run_id']}\n"
                 f"files: {result.get('files')}  taint flows: {result.get('taint_flows')}")
    else:
        human = (f"analyzed: {path} ({language})\nrun id: {result['run_id']}\n"
                 f"files: {result.get('files')}  taint flows: {result.get('taint_flows')}  "
                 f"seconds: {result.get('seconds')}")
    emit(args, payload, human)
    return EXIT_OK


def run_status(args) -> int:
    ws = workspace_for(args)
    result = ws.status(args.project, args.language, wait=bool(args.wait), timeout=args.timeout)
    payload = envelope("status", {**result, "workspace": str(ws.dir)})
    lines = [f"project: {result['project']}", f"status: {result['status']}"]
    if result.get("run_id"):
        lines.append(f"run id: {result['run_id']} ({result.get('language')})")
    if result.get("status") == "stale":
        lines.append("source or rules changed since the last successful analysis; run `lian analyze` again.")
    if result.get("status") == "running":
        lines.append(f"pid: {result.get('pid')}  log: {result.get('log')}")
    if result.get("status") == "not_analyzed":
        lines.append(f"run `lian analyze {args.project}` first.")
    emit(args, payload, "\n".join(lines))
    return EXIT_OK


# ---------------------------------------------------------------------------
# query
# ---------------------------------------------------------------------------

def _service(args, ws: Workspace | None = None) -> QueryService:
    ws = ws if ws is not None else workspace_for(args)
    run = None
    if getattr(args, "run_id", None) or getattr(args, "project", None):
        run = ws.select_run(getattr(args, "run_id", None), getattr(args, "project", None),
                            getattr(args, "language", None))
    return QueryService(ws, run)


def run_query(args) -> int:
    command = f"query {args.query_command}"
    ws = workspace_for(args)
    try:
        with ws.lock(exclusive=False):
            service = _service(args, ws)
            return _dispatch_query(args, service, command)
    except LianError as error:
        return fail(args, command, error)
    finally:
        ws.clear_loader_cache()


def _dispatch_query(args, service: QueryService, command: str) -> int:
    kind = args.query_command
    if kind == "methods":
        result = service.list_methods(args.file, args.name_contains, args.offset, args.limit)
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        lines = [f"{result['total']} method(s) (offset {result['offset']}, returned {result['returned']})"]
        lines += [f"{m['file']}:{m['line']}  {m['name']}  (method_id {m['method_id']})" for m in result["methods"]]
        if result["next_offset"] is not None:
            lines.append(f"next page: --offset {result['next_offset']}")
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "find-method":
        result = service.find_method(args.name)
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        lines = [f"{args.name}: {len(result['matches'])} match(es)"]
        lines += [f"{m['file']}:{m['line']}  (method_id {m['method_id']})" for m in result["matches"]]
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "method-source":
        result = service.get_method_source(args.function, args.file)
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        lines = [f"{result['name']} at {result['file']}:{result['line']}"] + [result.get("code", result.get("note", ""))]
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "callers":
        result = service.find_callers(args.method_name)
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        lines = [f"callers of {args.method_name}:"] + ([*result["callers"]] or ["(none found)"])
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "callees":
        result = service.find_callees(args.method_name, args.file)
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        lines = [f"calls made by {args.method_name} at {result['location']}:"]
        lines += [f"{c['callee']}  {c['file']}:{c['line']}  (defined at {c['callee_definition']})"
                  for c in result["callees"]] or ["(none found)"]
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "call-path":
        result = service.call_path(args.from_function, args.to_function, args.from_file, args.to_file)
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        lines = [f"{result['from']} -> {result['to']}: {result['total_paths']} path(s)"]
        for index, path in enumerate(result["paths"], 1):
            lines.append(f"path {index}:")
            lines += [f"  {step['caller']} -> {step['callee']}  {step['file']}:{step['line']}" for step in path]
        if result.get("note"):
            lines.append(result["note"])
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "trace-value":
        result = service.trace_value(args.path, args.source_file, args.source_line, args.source_symbol,
                                     args.use_file, args.use_line, args.use_symbol,
                                     language=getattr(args, "language", None))
        payload = envelope(command, result)
        lines = [f"status: {result['status']}",
                 f"source: {result['source']['file']}:{result['source']['line']}  {result['source']['symbol']}",
                 f"use: {result['use']['file']}:{result['use']['line']}  {result['use']['symbol']}",
                 f"observed paths: {len(result['paths'])} (omitted: {result['paths_omitted']})"]
        for index, path in enumerate(result["paths"], 1):
            lines.append(f"path {index}: " + " -> ".join(f"{s['file']}:{s['line']} ({s['operation']})" for s in path))
        if result["reaching_definitions"]:
            lines.append("reaching definitions: " + ", ".join(
                f"{d['file']}:{d['line']} ({d['operation']})" for d in result["reaching_definitions"]))
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "flows-from":
        result = service.flows_from(args.path, args.source_file, args.source_line, args.source_symbol,
                                    language=getattr(args, "language", None))
        payload = envelope(command, result)
        lines = [f"status: {result['status']}",
                 f"source: {result['source']['file']}:{result['source']['line']}  {result['source']['symbol']}",
                 f"reachable read sites: {len(result['uses'])} (omitted: {result['uses_omitted']})"]
        lines += [f"  {u['file']}:{u['line']}  {u['symbol']} ({u['operation']})" for u in result["uses"]]
        if result["paths"]:
            lines.append("example paths:")
            for index, path in enumerate(result["paths"][:5], 1):
                lines.append(f"  {index}: " + " -> ".join(f"{s['file']}:{s['line']} ({s['operation']})" for s in path))
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "flows-to":
        result = service.flows_to(args.path, args.use_file, args.use_line, args.use_symbol,
                                  language=getattr(args, "language", None))
        payload = envelope(command, result)
        lines = [f"status: {result['status']}",
                 f"use: {result['use']['file']}:{result['use']['line']}  {result['use']['symbol']}",
                 f"candidate definitions: {len(result['sources'])} (omitted: {result['sources_omitted']})"]
        lines += [f"  {u['file']}:{u['line']}  {u['symbol']} ({u['operation']})" for u in result["sources"]]
        if result["paths"]:
            lines.append("example paths:")
            for index, path in enumerate(result["paths"][:5], 1):
                lines.append(f"  {index}: " + " -> ".join(f"{s['file']}:{s['line']} ({s['operation']})" for s in path))
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "taint-flows":
        result = service.list_taint_flows(args.file)
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        lines = [f"{result['total_flows']} taint flow(s), {result['shown']} shown"]
        for flow in result["flows"]:
            tag = "UNGUARDED" if flow.get("unguarded") else f"guarded({len(flow.get('guards_on_path') or [])})"
            lines.append(f"flow {flow['flow']} [{tag}]: {flow['source']} -> {flow['sink']}")
            lines.append(f"  source: {flow['source_code']}")
            lines.append(f"  sink:   {flow['sink_code']}")
            if flow["steps"]:
                lines.append("  steps:  " + ", ".join(flow["steps"]))
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "sibling-parity":
        result = service.sibling_parity(args.target_files or None, min_siblings=args.min_siblings)
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        lines = [f"{result['total']} sibling parity diff(s)"]
        for d in result["diffs"]:
            lines.append(f"  {d['file']} :: {d['target_class']} (base={d['base_class']}, sibs={d['sibling_count']})")
        emit(args, payload, "\n".join(lines))
        return EXIT_OK
    if kind == "security-slice":
        result = service.security_slice(
            args.target_files or None,
            max_call_chains=args.max_call_chains,
            max_taint_flows=args.max_taint_flows,
            max_sibling_diffs=args.max_sibling_diffs,
        )
        run = service.active_run()
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), **result})
        s = result["summary"]
        human = (
            f"security slice: files={s['analyzed_files']} entries={s['entry_points']} "
            f"cross_calls={s['cross_file_calls']} flows={s['taint_flows']} "
            f"unguarded={s['unguarded_flows']} sibling_diffs={s['sibling_diffs']}"
        )
        emit(args, payload, human)
        return EXIT_OK
    if kind == "annotate":
        run = service.active_run()
        if args.kind == "flows":
            text = service.annotate_flows(args.flow, args.file, args.context)
        elif args.kind == "calls":
            if not args.method_name:
                raise LianError("--method-name is required for `annotate --kind calls`.", code=EXIT_USAGE)
            text = service.annotate_calls(args.method_name, args.file, args.context)
        else:
            text = service.annotate_all(args.file)
        payload = envelope(command, {"run_id": run.get("key"), "project": run.get("path"),
                                     "language": run.get("language"), "kind": args.kind, "text": text})
        emit(args, payload, text)
        return EXIT_OK
    raise LianError(f"unknown query command: {kind}", code=EXIT_USAGE)


# ---------------------------------------------------------------------------
# runs / workspace / mcp
# ---------------------------------------------------------------------------

def run_runs(args) -> int:
    ws = workspace_for(args)
    command = f"runs {args.runs_command}"
    try:
        with ws.lock():
            if args.runs_command == "list":
                result = ws.workspace_payload()
                payload = envelope(command, result)
                current = result.get("current")
                lines = [f"workspace: {result['workspace_dir']}",
                         f"current: {current['path'] if current else 'none'}"]
                if current:
                    lines.append(f"  run id: {current.get('run_id')}  language: {current.get('language')}")
                lines.append(f"saved runs: {len(result['saved_runs'])}")
                for run in result["saved_runs"]:
                    mark = "*" if run["current"] else " "
                    lines.append(f" {mark} {run['run_id']}  {run['path']}  ({run['language']}, {run['finished']})")
                emit(args, payload, "\n".join(lines))
                return EXIT_OK
            result = ws.use_run(args.target, args.language)
            payload = envelope(command, result)
            emit(args, payload, f"now reading: {result['now_reading']} ({result['language']}, run {result['run_id']})")
            return EXIT_OK
    except LianError as error:
        return fail(args, command, error)


def run_workspace(args) -> int:
    ws = workspace_for(args)
    command = f"workspace {args.workspace_command}"
    try:
        with ws.lock():
            if args.workspace_command == "list":
                result = ws.workspace_payload()
                payload = envelope(command, result)
                lines = [f"workspace: {result['workspace_dir']}",
                         f"current: {result['current']['path'] if result.get('current') else 'none'}",
                         f"saved runs: {len(result['saved_runs'])}"]
                emit(args, payload, "\n".join(lines))
                return EXIT_OK
            result = ws.clean(keep=args.keep, dry_run=args.dry_run)
            payload = envelope(command, result)
            action = "would remove" if args.dry_run else "removed"
            lines = [f"workspace: {result['workspace_dir']}",
                     f"orphaned generations {action}: {len(result['orphaned_generations'])}"]
            lines += [f"  {item}" for item in result["orphaned_generations"]]
            if result["removed_runs"]:
                lines.append(f"saved runs {action}: {', '.join(result['removed_runs'])}")
            emit(args, payload, "\n".join(lines))
            return EXIT_OK
    except LianError as error:
        return fail(args, command, error)


def run_mcp(args) -> int:
    if args.mcp_command != "serve":
        print("usage: lian mcp serve", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "workspace", None):
        os.environ["LIAN_WORKSPACE"] = str(Path(args.workspace).expanduser().resolve())
    try:
        from lian_skill_runtime.agent.mcp_server import run as serve
    except ImportError as exc:
        print(f"error: the MCP server needs the 'mcp' package: {exc}", file=sys.stderr)
        print("fix: pip install 'lian-analyzer[mcp]' (or pip install mcp)", file=sys.stderr)
        return EXIT_ENV
    serve()
    return EXIT_OK


# ---------------------------------------------------------------------------
# argument parser and entry
# ---------------------------------------------------------------------------

def _add_common(parser, workspace=True):
    parser.add_argument("--json", action="store_true", help="print one JSON object on stdout")
    if workspace:
        parser.add_argument("--workspace", help="analysis workspace directory (default: $LIAN_WORKSPACE "
                                                "or /tmp/lian_workspace)")


def _add_query_selector(parser):
    parser.add_argument("--run-id", help="saved run id to query (default: current run)")
    parser.add_argument("--project", help="project path to query (selects its saved run)")
    parser.add_argument("--language", help="language of the project run to select")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lian", description="Lian program analysis CLI for humans and AI agents")
    parser.add_argument("--version", action="version", version=f"lian {__version__}")
    parser.add_argument("--workspace", dest="_global_workspace", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)

    doctor = sub.add_parser("doctor", help="check installation, parsers, settings, MCP and workspace")
    _add_common(doctor)

    caps = sub.add_parser("capabilities", help="report verified languages, parsers and queries")
    _add_common(caps, workspace=False)

    analyze = sub.add_parser("analyze", help="analyze a file or project")
    analyze.add_argument("path")
    analyze.add_argument("-l", "--language", help="language (default: auto-detect)")
    analyze.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds before analysis is stopped")
    analyze.add_argument("--async", dest="async_mode", action="store_true", help="run in the background")
    analyze.add_argument("--force", "-f", action="store_true", help="re-run even when a valid result exists")
    analyze.add_argument("--include", action="append", default=[], help="include a normally excluded path/pattern")
    analyze.add_argument("--no-gitignore", action="store_true", help="do not skip .gitignore-listed files")
    analyze.add_argument("--additional-settings", help="extra source/sink/entry settings directory")
    analyze.add_argument("--default-settings", help="override the default settings directory")
    analyze.add_argument("--enable-p2", action="store_true")
    analyze.add_argument("--enable-context-budget", action="store_true")
    analyze.add_argument("--cores", "-c", type=int, default=1)
    analyze.add_argument("--scope-files", action="append", default=[], help="limit analysis to target file(s) and their local import neighborhood")
    analyze.add_argument("--scope-hops", type=int, default=1, help="import-expansion hop depth from --scope-files")
    analyze.add_argument("--max-scope-files", type=int, default=60, help="maximum files in a scoped slice")
    analyze.add_argument("--entry-methods", action="append", default=[], help="extra entry method(s) as method or path:method")
    analyze.add_argument("--auto-entry-on-scope", action="store_true", help="register methods in seed --scope-files as entries")
    analyze.add_argument("--taint-entry-params", action="store_true", help="treat entry-point formal parameters as taint sources")
    analyze.add_argument("-inc", "--incremental", action="store_true", help="reuse prior analysis results incrementally")
    _add_common(analyze)

    status = sub.add_parser("status", help="check whether a project's saved analysis is reusable")
    status.add_argument("--project", required=True)
    status.add_argument("-l", "--language")
    status.add_argument("--wait", action="store_true", help="wait for a background analysis to finish")
    status.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    _add_common(status)

    query = sub.add_parser("query", help="run semantic queries on a saved analysis")
    qsub = query.add_subparsers(dest="query_command", required=True)

    def qparser(name, help_text):
        p = qsub.add_parser(name, help=help_text)
        _add_common(p)
        _add_query_selector(p)
        return p

    p = qparser("methods", "list analyzed functions")
    p.add_argument("--file")
    p.add_argument("--name-contains", default="")
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--limit", type=int, default=100)
    p = qparser("find-method", "find functions by exact name")
    p.add_argument("name")
    p = qparser("method-source", "print one function's source")
    p.add_argument("function")
    p.add_argument("--file")
    p = qparser("callers", "list functions that call a function")
    p.add_argument("method_name")
    p = qparser("callees", "list calls made by a function")
    p.add_argument("method_name")
    p.add_argument("--file")
    p = qparser("call-path", "show call chains between two functions")
    p.add_argument("from_function")
    p.add_argument("to_function")
    p.add_argument("--from-file")
    p.add_argument("--to-file")
    p = qparser("trace-value", "trace a Python value from a definition to a use")
    p.add_argument("--path", required=True, help="project or file path that was analyzed")
    p.add_argument("--source-file", required=True)
    p.add_argument("--source-line", type=int, required=True)
    p.add_argument("--source-symbol", required=True)
    p.add_argument("--use-file", required=True)
    p.add_argument("--use-line", type=int, required=True)
    p.add_argument("--use-symbol", required=True)
    p = qparser("flows-from", "list read sites reachable from a value definition")
    p.add_argument("--path", required=True, help="project or file path that was analyzed")
    p.add_argument("--source-file", required=True)
    p.add_argument("--source-line", type=int, required=True)
    p.add_argument("--source-symbol", required=True)
    p = qparser("flows-to", "list definitions that can reach a value use")
    p.add_argument("--path", required=True, help="project or file path that was analyzed")
    p.add_argument("--use-file", required=True)
    p.add_argument("--use-line", type=int, required=True)
    p.add_argument("--use-symbol", required=True)
    p = qparser("taint-flows", "list taint flows found by the analysis")
    p.add_argument("--file")
    p = qparser("sibling-parity", "compare sibling subclasses for missing common checks")
    p.add_argument("--target-file", dest="target_files", action="append", default=[])
    p.add_argument("--min-siblings", type=int, default=2)
    p = qparser("security-slice", "export deps, cross-file calls, guarded flows, and sibling parity")
    p.add_argument("--target-file", dest="target_files", action="append", default=[])
    p.add_argument("--max-call-chains", type=int, default=30)
    p.add_argument("--max-taint-flows", type=int, default=100)
    p.add_argument("--max-sibling-diffs", type=int, default=40)
    p = qparser("annotate", "annotate source code with definitions, calls and taint flows")
    p.add_argument("--kind", choices=["flows", "calls", "all"], default="flows")
    p.add_argument("--flow", type=int, default=0)
    p.add_argument("--file")
    p.add_argument("--context", type=int, default=1)
    p.add_argument("--method-name")

    runs = sub.add_parser("runs", help="list saved runs or switch the current run")
    rsub = runs.add_subparsers(dest="runs_command", required=True)
    r = rsub.add_parser("list", help="show the current run and all saved runs")
    _add_common(r)
    r = rsub.add_parser("use", help="switch the current run")
    r.add_argument("target", help="run id, analyzed path or its folder name")
    r.add_argument("-l", "--language", default="python")
    _add_common(r)

    workspace = sub.add_parser("workspace", help="inspect or clean the analysis workspace")
    wsub = workspace.add_subparsers(dest="workspace_command", required=True)
    w = wsub.add_parser("list", help="show the workspace directory and saved runs")
    _add_common(w)
    w = wsub.add_parser("clean", help="remove orphaned analysis generations and old runs")
    w.add_argument("--keep", type=int, default=None, help="keep only the newest N runs")
    w.add_argument("--dry-run", action="store_true")
    _add_common(w)

    mcp = sub.add_parser("mcp", help="run the Lian MCP server")
    msub = mcp.add_subparsers(dest="mcp_command", required=True)
    m = msub.add_parser("serve", help="serve the Lian MCP tools over stdio")
    _add_common(m)

    return parser


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    global_workspace = None
    if argv[:1] == ["--workspace"] and len(argv) >= 3:
        global_workspace, argv = argv[1], argv[2:]
    elif argv[:1] == ["-w"] and len(argv) >= 3 and argv[2] in COMMANDS:
        global_workspace, argv = argv[1], argv[2:]
    parser = build_parser()
    args = parser.parse_args(argv)
    if global_workspace and getattr(args, "workspace", None) is None and hasattr(args, "workspace"):
        args.workspace = global_workspace
    command = args.command
    try:
        if command == "doctor":
            return run_doctor(args)
        if command == "capabilities":
            return run_capabilities(args)
        if command == "analyze":
            return run_analyze(args)
        if command == "status":
            return run_status(args)
        if command == "query":
            return run_query(args)
        if command == "runs":
            return run_runs(args)
        if command == "workspace":
            return run_workspace(args)
        if command == "mcp":
            return run_mcp(args)
    except LianError as error:
        return fail(args, command, error)
    return EXIT_USAGE
