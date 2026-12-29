"""Semantic queries over a saved Lian analysis, shared by the CLI and the MCP server."""
from __future__ import annotations

import contextlib
import json
import math
import os
import sys
from collections import defaultdict
from pathlib import Path

from lian_skill_runtime.agent.errors import EXIT_QUERY, EXIT_STATE, LianError
from lian_skill_runtime.agent.value_trace import flows_from_graphs, flows_to_graphs, trace_graphs
from lian_skill_runtime.agent.workspace import Workspace, run_key


def _quiet():
    return contextlib.redirect_stdout(sys.stderr)


def to_line(row):
    """Lian's row (index 0 may be NaN) -> editor line (index = 1), or None."""
    if row is None or (isinstance(row, float) and math.isnan(row)):
        return None
    return int(row) + 1


def add_note(notes, file, line, label):
    """Remember a label for one line of one file, without repeating it."""
    if line is None:
        return
    if label not in notes[(file, line)]:
        notes[(file, line)].append(label)


def code_at(file, line):
    """The text of one line of a file, stripped."""
    try:
        with open(file, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        return lines[line - 1].strip() if 1 <= line <= len(lines) else ""
    except OSError:
        return ""


def render_notes(notes, context=1, whole=False):
    """Print code with '<--' markers around each marked line."""
    out = []
    for file in sorted({file for file, line in notes}):
        try:
            with open(file, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError as exc:
            out.append(f"== {file} (unreadable: {exc})")
            out.append("")
            continue
        marked = [line for f2, line in notes if f2 == file]
        out.append(f"== {file}")
        last = 0
        for n in range(1, len(lines) + 1):
            if whole or any(abs(n - m) <= context for m in marked):
                if last and n > last + 1:
                    out.append("     ...")
                labels = notes.get((file, n), [])
                arrow = "   <-- " + ", ".join(labels) if labels else ""
                out.append(f"{n:4} | {lines[n - 1]}{arrow}")
                last = n
        out.append("")
    return out


class QueryService:
    """Query one saved run. If no run is given, the workspace's current run is used."""

    def __init__(self, workspace: Workspace, run: dict | None = None):
        self.ws = workspace
        self._run = run

    def set_run(self, run: dict | None):
        self._run = run

    def active_run(self) -> dict:
        if self._run is None:
            self._run = self.ws.select_run()
        return self._run

    def loader(self):
        run = self.active_run()
        self.ws.ensure_fresh(run)
        return self.ws.get_loader(run)

    # -- location helpers ---------------------------------------------------------
    def short(self, file):
        root = self.ws.root
        return os.path.relpath(file, root) if root else file

    def file_matches(self, path, query):
        query = (query or "").strip()
        if not query:
            return True
        return (path == os.path.abspath(os.path.expanduser(query))
                or os.path.basename(path) == query
                or path.endswith(os.sep + query.lstrip(os.sep)))

    def method_info(self, loader, method_id):
        stmt = loader.get_stmt_gir(method_id)
        unit_id = loader.convert_method_id_to_unit_id(method_id)
        mod = loader.convert_module_id_to_module_info(unit_id)
        return {
            "method_id": int(method_id),
            "name": loader.convert_method_id_to_method_name(method_id),
            "file": mod.original_path if mod is not None else "",
            "line": to_line(stmt.start_row) if stmt is not None else None,
        }

    def real_path(self, loader, stmt_id):
        unit_id = loader.convert_stmt_id_to_unit_id(stmt_id)
        return loader.convert_module_id_to_module_info(unit_id).original_path

    def where(self, loader, method_id):
        info = self.method_info(loader, method_id)
        return f"{self.short(info['file'])}:{info['line']}" if info["line"] else self.short(info["file"])

    def all_methods(self, loader):
        result = []
        for unit_id in loader.get_all_unit_ids():
            for method_id in loader.convert_unit_id_to_method_ids(unit_id):
                info = self.method_info(loader, method_id)
                if info["line"] is not None:
                    result.append(info)
        return sorted(result, key=lambda m: (m["file"], m["line"]))

    def resolve_method(self, loader, function, file="", file_option="file"):
        function = str(function).strip()
        if function.isdigit():
            stmt = loader.get_stmt_gir(int(function))
            if stmt is None or stmt.operation != "method_decl":
                raise LianError(f"{function} is not a method_id. pass a function name instead.")
            return int(function)
        ids = [i for i in loader.convert_method_name_to_method_ids(function)
               if self.file_matches(self.method_info(loader, i)["file"], file)]
        if not ids:
            raise LianError(f"there is no function named {function}" + (f" in {file}" if file else "")
                            + ". use list_methods or find_method to check the name.")
        if len(ids) > 1:
            places = "; ".join(f"{self.where(loader, i)} (method_id {i})" for i in ids)
            raise LianError(f"{function} is defined in several places: {places}. pass {file_option}= to pick one.")
        return int(ids[0])

    def all_call_sites(self, loader):
        return {(s.caller_id, s.call_stmt_id, s.callee_id) for path in loader.get_call_paths_p3() for s in path}

    def call_line(self, loader, call_stmt_id):
        stmt = loader.get_stmt_gir(call_stmt_id)
        return self.real_path(loader, call_stmt_id), to_line(stmt.start_row) if stmt is not None else None

    def read_flows(self, run=None):
        run = run or self.active_run()
        path = os.path.join(run["results"], "taint", "taint_data_flow.json")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def flow_files(self, loader, flow):
        files = {self.real_path(loader, flow["source_stmt_id"]), self.real_path(loader, flow["sink_stmt_id"])}
        files.update(self.real_path(loader, step["stmt_id"]) for step in (flow.get("data_flow") or []))
        return files

    def pick_flows(self, loader, flows, flow=0, file=""):
        picked = []
        for n, f in enumerate(flows, 1):
            if flow and n != flow:
                continue
            if file and not any(self.file_matches(p, file) for p in self.flow_files(loader, f)):
                continue
            picked.append(n)
        return picked

    def add_taint_notes(self, notes, loader, flows, only=None):
        for n, f in enumerate(flows, 1):
            if only is not None and n not in only:
                continue
            source_file = self.real_path(loader, f["source_stmt_id"])
            sink_file = self.real_path(loader, f["sink_stmt_id"])
            add_note(notes, source_file, f["source_line"], f"SOURCE of flow {n}")
            for step in f["data_flow"]:
                if step["stmt_id"] == f["sink_stmt_id"]:
                    continue
                step_file = self.real_path(loader, step["stmt_id"])
                if (step_file, step["start_line"]) in ((source_file, f["source_line"]), (sink_file, f["sink_line"])):
                    continue
                add_note(notes, step_file, step["start_line"], f"step of flow {n}")
            add_note(notes, sink_file, f["sink_line"], f"SINK of flow {n}")

    # -- tool implementations -----------------------------------------------------
    def list_methods(self, file: str = "", name_contains: str = "", offset: int = 0, limit: int = 100) -> dict:
        loader = self.loader()
        with _quiet():
            methods = []
            for unit_id in loader.get_all_unit_ids():
                mod = loader.convert_module_id_to_module_info(unit_id)
                unit_file = mod.original_path if mod is not None else ""
                if file and not self.file_matches(unit_file, file):
                    continue
                for method_id in loader.convert_unit_id_to_method_ids(unit_id):
                    name = loader.convert_method_id_to_method_name(method_id)
                    if name_contains and name_contains not in name:
                        continue
                    stmt = loader.get_stmt_gir(method_id)
                    line = to_line(stmt.start_row) if stmt is not None else None
                    if line is not None:
                        methods.append({
                            "method_id": int(method_id),
                            "name": name,
                            "file": unit_file,
                            "line": line,
                        })
            methods.sort(key=lambda m: (m["file"], m["line"]))
        limit = max(1, min(limit, 500))
        page = methods[offset:offset + limit]
        more = offset + limit < len(methods)
        return {"total": len(methods), "offset": offset, "returned": len(page),
                "next_offset": offset + limit if more else None,
                "methods": [{"name": m["name"], "file": self.short(m["file"]), "line": m["line"],
                             "method_id": m["method_id"]} for m in page]}

    def find_method(self, name: str) -> dict:
        loader = self.loader()
        with _quiet():
            found = [self.method_info(loader, method_id)
                     for method_id in loader.convert_method_name_to_method_ids(name)]
        return {"name": name,
                "matches": [{"file": self.short(m["file"]), "line": m["line"], "method_id": m["method_id"]}
                            for m in found]}

    def get_method_source(self, function: str, file: str = "") -> dict:
        loader = self.loader()
        with _quiet():
            method_id = self.resolve_method(loader, function, file)
            lines = loader.get_stmt_source_code_with_comment(method_id)
            info = self.method_info(loader, method_id)
        info["file"] = self.short(info["file"])
        if not lines:
            info["note"] = "no source lines: this is lian's made-up function for a file's top level code"
            return info
        info["code"] = "\n".join(lines)
        return info

    def _no_entry_note(self, loader) -> str:
        if not list(loader.get_entry_points()):
            return ("no entry points were analyzed (for pure libraries or web handlers with no "
                    "top-level calls, pass an entry.yaml via additional_settings).")
        return ""

    def find_callers(self, method_name: str) -> dict:
        loader = self.loader()
        with _quiet():
            if not loader.convert_method_name_to_method_ids(method_name):
                raise LianError(f"there is no function named {method_name}. use list_methods or find_method to check the name.")
            names = loader.get_callers(method_name, phase="p3", match_by="name")
            note = self._no_entry_note(loader) if not names else ""
        result = {"function": method_name, "callers": sorted(names)}
        if note:
            result["note"] = note
        return result

    def find_callees(self, method_name: str, file: str = "") -> dict:
        loader = self.loader()
        with _quiet():
            method_id = self.resolve_method(loader, method_name, file)
            sites = loader.get_call_sites_by_caller_in_p3(method_id)
            callees = []
            for caller_id, stmt_id, callee_id in sites:
                call_file, line = self.call_line(loader, stmt_id)
                callees.append({
                    "callee": loader.convert_method_id_to_method_name(callee_id),
                    "file": self.short(call_file),
                    "line": line,
                    "callee_definition": self.where(loader, callee_id),
                })
            callees.sort(key=lambda item: (item["file"], item["line"] or 0, item["callee"]))
            result = {"function": method_name, "location": self.where(loader, method_id), "callees": callees}
            if not callees:
                result["note"] = self._no_entry_note(loader) or "lian found no calls made by this function."
        return result

    def call_path(self, from_function: str, to_function: str, from_file: str = "", to_file: str = "") -> dict:
        loader = self.loader()
        with _quiet():
            start = self.resolve_method(loader, from_function, from_file, "from_file")
            end = self.resolve_method(loader, to_function, to_file, "to_file")
            paths = []
            for path in loader.get_call_path_between_two_methods_in_p3(start, end):
                steps = []
                for call in path:
                    file, line = self.call_line(loader, call.call_stmt_id)
                    steps.append({
                        "caller": loader.convert_method_id_to_method_name(call.caller_id),
                        "callee": loader.convert_method_id_to_method_name(call.callee_id),
                        "file": self.short(file),
                        "line": line,
                    })
                paths.append(steps)
            result = {"from": self.where(loader, start), "to": self.where(loader, end),
                      "total_paths": len(paths), "paths": paths[:20]}
            if not paths:
                result["note"] = self._no_entry_note(loader) or "lian found no chain of calls between these two functions."
            elif len(paths) > 20:
                result["note"] = f"showing the first 20 of {len(paths)} paths."
        return result

    def _trace_setup(self, path: str, language: str | None = None):
        path = os.path.abspath(os.path.expanduser(path))
        data = self.ws.load_runs()
        runs = data.get("runs", {})
        run = None
        if (
            self._run is not None
            and os.path.abspath(self._run.get("path", "")) == path
            and (not language or self._run.get("language") == language)
        ):
            run = self._run
        elif language:
            run = runs.get(run_key(path, language))
        else:
            matches = [
                (key, r) for key, r in runs.items()
                if os.path.abspath(r.get("path", "")) == path
            ]
            if matches:
                current_key = data.get("current")
                matches_dict = dict(matches)
                if current_key in matches_dict:
                    run = matches_dict[current_key]
                else:
                    matches.sort(key=lambda item: item[1].get("finished", ""), reverse=True)
                    run = matches[0][1]
        if not run or os.path.abspath(run.get("path", "")) != path or not run.get("snapshot"):
            raise LianError(f"No verified analysis for {path}" + (f" ({language})" if language else "") + ". Run analyze on that path first.",
                            code=EXIT_STATE,
                            fix=f"Run `lian analyze {path}` first.")
        self.ws.ensure_fresh(run)
        loader = self.ws.get_loader(run)
        root = Path(path).resolve()
        if root.is_file():
            root = root.parent
        with _quiet():
            files = {
                Path(loader.convert_module_id_to_module_info(unit).original_path).resolve()
                for unit in loader.get_all_unit_ids()
            }

        def endpoint(file, line, symbol):
            valid_sym = symbol.isidentifier() or (symbol.startswith("$") and len(symbol) > 1 and symbol[1:].isidentifier())
            if line < 1 or not valid_sym:
                raise LianError("Use a positive line number and a valid variable name for each endpoint.")
            full = (root / Path(file).expanduser()).resolve()
            if full not in files:
                raise LianError(f"{file} is not part of this analysis. Pass an analyzed file from {path}.")
            return {"file": os.path.relpath(full, root).replace(os.sep, "/"), "line": line, "symbol": symbol}

        return path, run, loader, root, endpoint

    def trace_value(self, path: str, source_file: str, source_line: int, source_symbol: str,
                    use_file: str, use_line: int, use_symbol: str, language: str | None = None) -> dict:
        path, run, loader, root, endpoint = self._trace_setup(path, language=language)
        source = endpoint(source_file, source_line, source_symbol)
        use = endpoint(use_file, use_line, use_symbol)
        with _quiet():
            result = trace_graphs(loader, root, source, use)
        self.ws.ensure_fresh(run)
        return {"analyzed": path, "analysis_finished": run["finished"], **result}

    def flows_from(self, path: str, source_file: str, source_line: int, source_symbol: str,
                   language: str | None = None) -> dict:
        path, run, loader, root, endpoint = self._trace_setup(path, language=language)
        source = endpoint(source_file, source_line, source_symbol)
        with _quiet():
            result = flows_from_graphs(loader, root, source)
        self.ws.ensure_fresh(run)
        return {"analyzed": path, "analysis_finished": run["finished"], **result}

    def flows_to(self, path: str, use_file: str, use_line: int, use_symbol: str,
                 language: str | None = None) -> dict:
        path, run, loader, root, endpoint = self._trace_setup(path, language=language)
        use = endpoint(use_file, use_line, use_symbol)
        with _quiet():
            result = flows_to_graphs(loader, root, use)
        self.ws.ensure_fresh(run)
        return {"analyzed": path, "analysis_finished": run["finished"], **result}

    def list_taint_flows(self, file: str = "") -> dict:
        run = self.active_run()
        loader = self.loader()
        flows = self.read_flows(run)
        result = []
        with _quiet():
            for n in self.pick_flows(loader, flows, 0, file):
                flow = flows[n - 1]
                source_file = self.real_path(loader, flow["source_stmt_id"])
                sink_file = self.real_path(loader, flow["sink_stmt_id"])
                result.append({
                    "flow": n,
                    "source": f"{self.short(source_file)}:{flow['source_line']}",
                    "source_code": code_at(source_file, flow["source_line"]),
                    "sink": f"{self.short(sink_file)}:{flow['sink_line']}",
                    "sink_code": code_at(sink_file, flow["sink_line"]),
                    "vuln_type": flow.get("vuln_type") or "",
                    "steps": [f"{self.short(self.real_path(loader, s['stmt_id']))}:{s['start_line']}"
                              for s in (flow.get("data_flow") or []) if s["stmt_id"] != flow["sink_stmt_id"]],
                })
        return {"total_flows": len(flows), "shown": len(result), "folder": self.ws.root, "flows": result}

    def annotate_flows(self, flow: int = 0, file: str = "", context: int = 1) -> str:
        run = self.active_run()
        loader = self.loader()
        flows = self.read_flows(run)
        if not flows:
            raise LianError("the current run has no taint flows. call current_run to see which run is loaded.")
        if flow and not 1 <= flow <= len(flows):
            raise LianError(f"there is no flow {flow}. lian found {len(flows)} flows, numbered 1 to {len(flows)}.")
        notes = defaultdict(list)
        with _quiet():
            picked = self.pick_flows(loader, flows, flow, file)
            if not picked:
                raise LianError(f"no flow passes through {file}." if not flow
                                else f"flow {flow} does not pass through {file}.")
            self.add_taint_notes(notes, loader, flows, set(picked))
        return "\n".join(render_notes(notes, context))

    def annotate_calls(self, method_name: str, file: str = "", context: int = 1) -> str:
        loader = self.loader()
        notes = defaultdict(list)
        summary = []
        with _quiet():
            method_ids = [i for i in loader.convert_method_name_to_method_ids(method_name)
                          if self.file_matches(self.method_info(loader, i)["file"], file)]
            if not method_ids:
                raise LianError(f"there is no function named {method_name}" + (f" in {file}" if file else "")
                                + ". use list_methods or find_method to check the name.")
            for method_id in method_ids:
                info = self.method_info(loader, method_id)
                add_note(notes, info["file"], info["line"], f"{method_name} is defined here")
                callers = []
                for caller_id, stmt_id, callee_id in loader.get_call_sites_by_callee_in_p3(method_id):
                    call_file, line = self.call_line(loader, stmt_id)
                    add_note(notes, call_file, line,
                             f"calls {method_name} (from {loader.convert_method_id_to_method_name(caller_id)})")
                    callers.append(f"{loader.convert_method_id_to_method_name(caller_id)} (line {line})")
                callees = []
                for caller_id, stmt_id, callee_id in loader.get_call_sites_by_caller_in_p3(method_id):
                    call_file, line = self.call_line(loader, stmt_id)
                    callee = loader.convert_method_id_to_method_name(callee_id)
                    add_note(notes, call_file, line,
                             f"{method_name} calls {callee} (defined at {self.where(loader, callee_id)})")
                    callees.append(f"{callee} (line {line})")
                summary.append(f"{method_name} at {self.where(loader, method_id)}")
                summary.append(f"    called by: {', '.join(sorted(callers)) or 'nothing (lian found no calls to it)'}")
                summary.append(f"    calls:     {', '.join(sorted(callees)) or 'nothing'}")
        return "\n".join(summary + [""] + render_notes(notes, context))

    def annotate_all(self, file: str = "") -> str:
        run = self.active_run()
        loader = self.loader()
        notes = defaultdict(list)
        with _quiet():
            sites = self.all_call_sites(loader)
            for info in self.all_methods(loader):
                callers = sorted({loader.convert_method_id_to_method_name(c)
                                  for c, s, callee in sites if callee == info["method_id"]})
                who = f"called by {', '.join(callers)}" if callers else "not called anywhere"
                add_note(notes, info["file"], info["line"], f"def {info['name']} ({who})")
            for caller_id, stmt_id, callee_id in sites:
                call_file, line = self.call_line(loader, stmt_id)
                add_note(notes, call_file, line, f"calls {loader.convert_method_id_to_method_name(callee_id)}")
            self.add_taint_notes(notes, loader, self.read_flows(run))
        files = sorted({f for f, line in notes})
        if not file:
            if len(files) == 1:
                file = files[0]
            else:
                counts = defaultdict(int)
                for f, line in notes:
                    counts[f] += 1
                listing = "\n".join(f"  {self.short(f):<45} {counts[f]} marked lines" for f in files)
                return (f"lian's results cover {len(files)} files in {self.ws.root}. "
                        f"call annotate_all again with file= one of these:\n" + listing)
        matches = [f for f in files if self.file_matches(f, file)]
        if not matches:
            raise LianError(f"no analyzed file matches '{file}'. call annotate_all with no file to see the list.")
        if len(matches) > 1:
            raise LianError(f"'{file}' matches several files; use more of the path: "
                            + ", ".join(self.short(m) for m in matches))
        chosen = {key: labels for key, labels in notes.items() if key[0] == matches[0]}
        return "\n".join(render_notes(chosen, whole=True))
