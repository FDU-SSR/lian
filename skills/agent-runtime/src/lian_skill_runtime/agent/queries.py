"""Semantic queries over a saved Lian analysis, shared by the CLI and the MCP server."""
from __future__ import annotations

import contextlib
import json
import math
import os
import sys
import threading
from collections import defaultdict
from pathlib import Path

from lian_skill_runtime.agent.errors import EXIT_QUERY, EXIT_STATE, EXIT_USAGE, LianError
from lian_skill_runtime.agent.value_trace import flows_from_graphs, flows_to_graphs, trace_both_graphs, trace_graphs
from lian_skill_runtime.agent.workspace import Workspace, run_key

_QUIET_LOCK = threading.RLock()


@contextlib.contextmanager
def _quiet():
    with _QUIET_LOCK:
        with contextlib.redirect_stdout(sys.stderr):
            yield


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
        if not file:
            return ""
        root = self.ws.root
        return os.path.relpath(file, root) if root else file

    def file_matches(self, path, query):
        query = (query or "").strip().replace("\\", "/")
        if not query:
            return True
        norm_q = query[2:] if query.startswith("./") else query
        return (path == os.path.abspath(os.path.expanduser(norm_q))
                or os.path.basename(path) == norm_q
                or path.endswith(os.sep + norm_q.lstrip(os.sep)))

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
        mod = loader.convert_module_id_to_module_info(unit_id)
        return mod.original_path if mod is not None else ""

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
                if mod is not None and getattr(mod, "is_extern", False):
                    continue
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
            current_key = data.get("current")
            cur_run = runs.get(current_key) if current_key else None
            if (
                cur_run is not None
                and os.path.abspath(cur_run.get("path", "")) == path
                and cur_run.get("language") == language
            ):
                run = cur_run
            else:
                run = runs.get(run_key(path, language))
            if run is None:
                matches = [
                    (key, r) for key, r in runs.items()
                    if os.path.abspath(r.get("path", "")) == path and r.get("language") == language
                ]
                if matches:
                    current_key = data.get("current")
                    matches_dict = dict(matches)
                    if current_key in matches_dict:
                        run = matches_dict[current_key]
                    else:
                        matches.sort(key=lambda item: item[1].get("finished", ""), reverse=True)
                        run = matches[0][1]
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
        endpoint = self._build_trace_endpoint(loader, root, path)
        return path, run, loader, root, endpoint

    def _build_trace_endpoint(self, loader, root: Path, analyzed_path: str):
        with _quiet():
            files = {
                Path(mod.original_path).resolve()
                for unit in loader.get_all_unit_ids()
                if (mod := loader.convert_module_id_to_module_info(unit)) is not None and getattr(mod, "original_path", None)
            }

        def endpoint(file, line, symbol):
            valid_sym = symbol.isidentifier() or (symbol.startswith("$") and len(symbol) > 1 and symbol[1:].isidentifier())
            if line < 1 or not valid_sym:
                raise LianError("Use a positive line number and a valid variable name for each endpoint.")
            full = (root / Path(file).expanduser()).resolve()
            if full not in files:
                raise LianError(f"{file} is not part of this analysis. Pass an analyzed file from {analyzed_path}.")
            return {"file": os.path.relpath(full, root).replace(os.sep, "/"), "line": line, "symbol": symbol}

        return endpoint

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

    def trace_dataflow(
        self,
        path: str | None,
        file: str,
        line: int,
        symbol: str,
        *,
        direction: str = "both",
        language: str | None = None,
        max_items: int = 12,
    ) -> dict:
        """Unified forward/backward value-flow query over Lian's state flow graphs."""
        dir_norm = str(direction or "both").strip().lower()
        if dir_norm not in ("forward", "backward", "both"):
            raise LianError(f"invalid direction: {direction!r} (expected forward|backward|both)", code=EXIT_USAGE)
        cap = max(1, int(max_items or 12))
        path_cap = min(cap, 8)
        if path and (self._run is None or os.path.abspath(path) != os.path.abspath(self._run.get("path", ""))):
            analyzed_path, run, loader, root, endpoint = self._trace_setup(path, language=language)
        else:
            run = self.active_run()
            self.ws.ensure_fresh(run)
            loader = self.ws.get_loader(run)
            analyzed_path = os.path.abspath(run.get("path", ""))
            root = Path(analyzed_path).resolve()
            if root.is_file():
                root = root.parent
            endpoint = self._build_trace_endpoint(loader, root, analyzed_path)
        anchor = endpoint(file, line, symbol)
        out: dict = {"analyzed": analyzed_path, "file": file, "line": int(line), "symbol": symbol, "direction": dir_norm}

        def _cap_side(side: dict, item_key: str, omit_key: str) -> dict:
            d = dict(side)
            items = d.get(item_key)
            if isinstance(items, list):
                total = len(items) + int(d.get(omit_key) or 0)
                d[item_key] = items[:cap]
                d[omit_key] = max(0, total - len(d[item_key]))
            paths = d.get("paths")
            if isinstance(paths, list):
                total_p = len(paths) + int(d.get("paths_omitted") or 0)
                d["paths"] = paths[:path_cap]
                d["paths_omitted"] = max(0, total_p - len(d["paths"]))
            return d

        with _quiet():
            if dir_norm == "both":
                fwd_raw, bwd_raw = trace_both_graphs(loader, root, anchor)
                out["forward"] = _cap_side(fwd_raw, "uses", "uses_omitted")
                out["backward"] = _cap_side(bwd_raw, "sources", "sources_omitted")
            elif dir_norm == "forward":
                out["forward"] = _cap_side(flows_from_graphs(loader, root, anchor), "uses", "uses_omitted")
            else:
                out["backward"] = _cap_side(flows_to_graphs(loader, root, anchor), "sources", "sources_omitted")
        self.ws.ensure_fresh(run)
        return out

    def list_taint_flows(self, file: str = "") -> dict:
        run = self.active_run()
        loader = self.loader()
        flows = self.read_flows(run)
        result = []
        with _quiet():
            for n in self.pick_flows(loader, flows, 0, file):
                flow = flows[n - 1]
                if "guards_on_path" not in flow:
                    from lian.taint.guard_analysis import enrich_flow_with_guards
                    flow = enrich_flow_with_guards(loader, flow)
                source_file = self.real_path(loader, flow["source_stmt_id"])
                sink_file = self.real_path(loader, flow["sink_stmt_id"])
                guards = [
                    {
                        "file": self.short(str(g.get("file_path") or "")),
                        "line": g.get("line"),
                        "kind": g.get("kind"),
                        "branch": g.get("branch"),
                        "is_security_guard": bool(g.get("is_security_guard", False)),
                        "code": g.get("code") or g.get("condition") or "",
                    }
                    for g in (flow.get("guards_on_path") or ())
                ]
                result.append({
                    "flow": n,
                    "source": f"{self.short(source_file)}:{flow['source_line']}",
                    "source_code": code_at(source_file, flow["source_line"]),
                    "sink": f"{self.short(sink_file)}:{flow['sink_line']}",
                    "sink_code": code_at(sink_file, flow["sink_line"]),
                    "vuln_type": flow.get("vuln_type") or "",
                    "steps": [f"{self.short(self.real_path(loader, s['stmt_id']))}:{s['start_line']}"
                              for s in (flow.get("data_flow") or []) if s["stmt_id"] != flow["sink_stmt_id"]],
                    "guards_on_path": guards,
                    "unguarded": bool(flow.get("unguarded", not any(g["is_security_guard"] for g in guards))),
                    "confidence": str(flow.get("confidence") or "medium"),
                    "source_kind": str(flow.get("source_kind") or ""),
                })
        return {"total_flows": len(flows), "shown": len(result), "folder": self.ws.root, "flows": result}

    def sibling_parity(self, target_files: list[str] | None = None, *, min_siblings: int = 2) -> dict:
        run = self.active_run()
        loader = self.loader()
        raw_root = Path(run.get("path") or self.ws.root).resolve()
        root = str(raw_root.parent if raw_root.is_file() else raw_root)
        with _quiet():
            from lian_skill_runtime.agent.sibling_parity import extract_gir_sibling_parity
            diffs = extract_gir_sibling_parity(
                loader,
                target_files=target_files,
                root_dir=root,
                min_siblings=max(1, int(min_siblings)),
            )
        return {"total": len(diffs), "diffs": diffs}

    def _gir_reverse_callers(
        self,
        loader,
        root: str,
        target_name: str,
        target_cls: str,
        cand_set: set[int],
        sh_by_uid: dict[int, list],
        cls_of_mid: dict[int, str],
        attrs_by_mid: dict[int, list[str]],
        *,
        limit: int = 8,
    ) -> list[dict]:
        """2-hop GIR reverse-caller fallback when P3 call paths do not reach target."""
        from lian.config.constants import LIAN_SYMBOL_KIND
        from lian.taint.guard_analysis import loader_get, rel_path

        rev_edges: dict[str, list[tuple[int, int, str, str]]] = {}
        for _uid, sh in sh_by_uid.items():
            for r in sh:
                if getattr(r, "scope_kind", None) != LIAN_SYMBOL_KIND.METHOD_KIND:
                    continue
                cmid = int(r.stmt_id)
                sids = list(loader_get(loader, "convert_method_id_to_stmt_ids", cmid, default=()))
                var_types: dict[str, str] = {}
                for sid in sids:
                    st = loader.get_stmt_gir(int(sid))
                    if st is None:
                        continue
                    sop = str(getattr(st, "operation", "") or "")
                    if sop in ("new_object", "new_instance"):
                        tgt = str(getattr(st, "target", "") or "").strip()
                        dt = str(getattr(st, "data_type", "") or "").strip()
                        if tgt and dt:
                            var_types[tgt] = dt.rsplit(".", 1)[-1]
                    elif sop == "call_stmt":
                        tgt = str(getattr(st, "target", "") or "").strip()
                        cname_new = str(getattr(st, "name", "") or "").strip().rsplit(".", 1)[-1]
                        if tgt and cname_new and cname_new[:1].isupper():
                            var_types[tgt] = cname_new
                    elif sop == "assign_stmt":
                        tgt = str(getattr(st, "target", "") or "").strip()
                        src = str(getattr(st, "operand", "") or "").strip()
                        if tgt and src in var_types:
                            var_types[tgt] = var_types[src]
                for sid in sids:
                    st = loader.get_stmt_gir(int(sid))
                    if st is None:
                        continue
                    sop = str(getattr(st, "operation", "") or "")
                    if sop in ("call_stmt", "object_call_stmt"):
                        cname = str(getattr(st, "name", "") or "").rsplit(".", 1)[-1]
                        if cname:
                            recv = str(getattr(st, "receiver", "") or "").strip()
                            recv_type = var_types.get(recv, "") if recv else ""
                            rev_edges.setdefault(cname, []).append((cmid, int(sid), recv, recv_type))
        out: list[dict] = []
        frontier = [(target_name, target_cls, [])]
        seen_ep: set[int] = set()
        seen_names: set[tuple[str, str]] = {(target_cls, target_name)}
        for _hop in range(2):
            next_frontier: list[tuple[str, str, list[dict]]] = []
            for cur_callee, cur_cls, trail in frontier:
                for cmid, csid, recv, recv_type in rev_edges.get(cur_callee, ()):
                    if cmid in cand_set or cmid in seen_ep:
                        continue
                    if cur_cls:
                        if recv in ("self", "cls", "this", "%this") and cls_of_mid.get(cmid, "") != cur_cls:
                            continue
                        if recv_type and recv_type != cur_cls:
                            continue
                    seen_ep.add(cmid)
                    ep_info = self.method_info(loader, cmid)
                    ep_cls = cls_of_mid.get(cmid, "")
                    step = {
                        "caller": ep_info["name"],
                        "callee": cur_callee,
                        "file": rel_path(ep_info["file"], root),
                        "line": self.call_line(loader, csid)[1],
                    }
                    chain = [step, *trail]
                    out.append({
                        "name": ep_info["name"],
                        "file": rel_path(ep_info["file"], root),
                        "line": ep_info["line"],
                        "decorators": attrs_by_mid.get(cmid, []),
                        "call_chain": chain,
                    })
                    if len(out) >= limit:
                        return out
                    name_key = (ep_cls, ep_info["name"])
                    if name_key not in seen_names:
                        seen_names.add(name_key)
                        next_frontier.append((ep_info["name"], ep_cls, chain))
            if not next_frontier:
                break
            frontier = next_frontier
        return out

    def reach_boundary(self, symbol: str, file: str = "") -> dict:
        """One-shot boundary summary for a function/method: signature, entrypoints, sinks, and guards."""
        from lian.config.constants import LIAN_SYMBOL_KIND
        from lian.taint.guard_analysis import (
            _split_method_attrs,
            class_base_names,
            enrich_flow_with_guards,
            format_guards_rel,
            loader_get,
            rel_path,
            resolve_file_path,
            safe_line,
        )
        from lian.taint.sink_scanner import extract_unguarded_sinks

        run = self.active_run()
        loader = self.loader()
        opts = run.get("options") or {}
        raw_root = Path(run.get("path") or self.ws.root).resolve()
        root = str(raw_root.parent if raw_root.is_file() else raw_root)
        raw_sym = str(symbol or "").strip()
        parts = [p for p in raw_sym.split(".") if p]
        sym = parts[-1] if parts else raw_sym
        cls_hint = parts[-2] if len(parts) >= 2 else ""

        with _quiet():
            cand_ids = [
                int(mid) for mid in (loader.convert_method_name_to_method_ids(sym) or ())
                if self.file_matches(self.method_info(loader, mid)["file"], file)
            ]
            # Build quick scope lookup for decorators and class-name fallback
            sh_by_uid: dict[int, list] = {}
            cls_of_mid: dict[int, str] = {}
            cls_id_of_mid: dict[int, int] = {}
            cls_attrs_of_mid: dict[int, list[str]] = {}
            attrs_by_mid: dict[int, list[str]] = {}
            class_methods_by_name: dict[str, list[int]] = {}
            tg_cache: dict[int, set[str]] = {}
            for uid in loader.get_all_unit_ids():
                mod = loader.convert_module_id_to_module_info(uid)
                if mod is not None and getattr(mod, "is_extern", False):
                    continue
                fp = resolve_file_path(loader, uid)
                in_target_file = (not file) or self.file_matches(fp, file)
                sh = list(loader_get(loader, "get_unit_scope_hierarchy", uid, default=()))
                sh_by_uid[uid] = sh
                cls_names = {}
                cls_attrs_by_cid = {}
                for r in sh:
                    if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND:
                        cid_i = int(r.stmt_id)
                        cls_names[cid_i] = str(getattr(r, "name", "") or "")
                        cls_attrs_by_cid[cid_i] = _split_method_attrs(getattr(r, "attrs", ""))
                for r in sh:
                    if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.METHOD_KIND:
                        mid_i = int(r.stmt_id)
                        sc_id = int(getattr(r, "scope_id", -1))
                        cname = cls_names.get(sc_id, "")
                        if cname:
                            cls_of_mid[mid_i] = cname
                            cls_id_of_mid[mid_i] = sc_id
                            cls_attrs_of_mid[mid_i] = list(cls_attrs_by_cid.get(sc_id, []))
                            if in_target_file:
                                mname = str(getattr(r, "name", "") or "")
                                if mname and not mname.startswith("%") and not (mname.startswith("__") and mname.endswith("__")):
                                    class_methods_by_name.setdefault(cname, []).append(mid_i)
                        m_attrs = _split_method_attrs(getattr(r, "attrs", ""))
                        c_attrs = cls_attrs_by_cid.get(sc_id, [])
                        attrs_by_mid[mid_i] = list(dict.fromkeys([*m_attrs, *c_attrs]))

            if cls_hint and cand_ids:
                narrowed = [m for m in cand_ids if cls_of_mid.get(m) == cls_hint]
                if narrowed:
                    cand_ids = narrowed
            if not cand_ids and sym in class_methods_by_name:
                cand_ids = class_methods_by_name[sym][:5]
            if not cand_ids:
                return {
                    "symbol": symbol,
                    "file": file,
                    "found": False,
                    "note": "symbol not found in analyzed scope",
                }

            primary_id = cand_ids[0]
            p_info = self.method_info(loader, primary_id)
            target_rel = rel_path(p_info["file"], root)
            target_name = str(p_info["name"] or sym)
            params: list[str] = []
            for sid in loader_get(loader, "convert_method_id_to_stmt_ids", primary_id, default=()):
                st = loader.get_stmt_gir(int(sid))
                if st is not None and str(getattr(st, "operation", "") or "") == "parameter_decl":
                    pn = str(getattr(st, "name", "") or "").strip()
                    if pn and not pn.startswith("%"):
                        params.append(pn)
            primary_cid = cls_id_of_mid.get(primary_id, -1)
            line_cache: dict[str, list[str]] = {}
            base_classes = sorted(class_base_names(loader, primary_cid, type_graph_cache=tg_cache, fp=p_info["file"], line_cache=line_cache)) if primary_cid > 0 else []
            entry_ids = {int(e) for e in (loader_get(loader, "get_entry_points", default=()) or ())}
            target_summary = {
                "name": target_name,
                "class": cls_of_mid.get(primary_id, ""),
                "base_classes": base_classes,
                "class_decorators": cls_attrs_of_mid.get(primary_id, []),
                "file": target_rel,
                "line": p_info["line"],
                "is_entrypoint": primary_id in entry_ids,
                "decorators": attrs_by_mid.get(primary_id, []),
                "parameters": params[:16],
                "signature": code_at(p_info["file"], p_info["line"]) if p_info["line"] else "",
            }

            # Reachable public entrypoints & shortest call chains from P3 call paths
            cand_set = set(cand_ids)
            entry_best: dict[int, list[dict]] = {}
            paths = loader_get(loader, "get_call_paths_p3", default=())
            for path in paths:
                if not path:
                    continue
                for idx, cs in enumerate(path):
                    if int(cs.callee_id) in cand_set:
                        ep_id = int(path[0].caller_id)
                        chain_slice = path[:idx + 1]
                        if ep_id not in entry_best or len(chain_slice) < len(entry_best[ep_id]):
                            entry_best[ep_id] = [
                                {
                                    "caller": str(loader.convert_method_id_to_method_name(int(s.caller_id)) or ""),
                                    "callee": str(loader.convert_method_id_to_method_name(int(s.callee_id)) or ""),
                                    "file": rel_path(self.call_line(loader, int(s.call_stmt_id))[0], root),
                                    "line": self.call_line(loader, int(s.call_stmt_id))[1],
                                }
                                for s in chain_slice
                            ]
                        break
            reachable_eps: list[dict] = []
            for ep_id, chain in sorted(entry_best.items(), key=lambda kv: (len(kv[1]), kv[0]))[:8]:
                ep_info = self.method_info(loader, ep_id)
                reachable_eps.append({
                    "name": ep_info["name"],
                    "file": rel_path(ep_info["file"], root),
                    "line": ep_info["line"],
                    "decorators": attrs_by_mid.get(ep_id, []),
                    "call_chain": chain,
                })
            if not reachable_eps:
                reachable_eps = self._gir_reverse_callers(
                    loader, root, target_name, cls_of_mid.get(primary_id, ""),
                    cand_set, sh_by_uid, cls_of_mid, attrs_by_mid,
                )
            if not reachable_eps:
                raw_callers = sorted(loader_get(loader, "get_callers", target_name, phase="p3", match_by="name", default=()))
                for cname in raw_callers[:8]:
                    reachable_eps.append({"name": cname, "call_chain": []})

            # Sinks & guards on target file (preferring target method first)
            all_sinks = extract_unguarded_sinks(
                loader,
                target_files=[target_rel] if target_rel else None,
                root_dir=root,
                max_sinks=30,
                default_settings=str(opts.get("default_settings") or ""),
                additional_settings=str(opts.get("additional_settings") or ""),
            )
            method_sinks = [h for h in all_sinks if h.get("method") == target_name]
            sinks_out = (method_sinks or all_sinks)[:8]

            # Taint flows touching target file (prefer target method, unguarded, high confidence)
            from lian.taint.guard_analysis import _CONF_RANK
            flows = self.read_flows(run)
            flows_ranked: list[tuple[tuple, dict]] = []
            for raw_flow in flows:
                if not isinstance(raw_flow, dict):
                    continue
                flow = raw_flow if "guards_on_path" in raw_flow else enrich_flow_with_guards(loader, raw_flow)
                sfp = self.real_path(loader, flow["source_stmt_id"]) if flow.get("source_stmt_id") else str(flow.get("source_file_path") or "")
                tfp = self.real_path(loader, flow["sink_stmt_id"]) if flow.get("sink_stmt_id") else str(flow.get("sink_file_path") or "")
                if target_rel and not (
                    self.file_matches(sfp, target_rel) or self.file_matches(tfp, target_rel)
                ):
                    continue
                src_mid = loader_get(loader, "convert_stmt_id_to_method_id", int(flow["source_stmt_id"])) if flow.get("source_stmt_id") else None
                snk_mid = loader_get(loader, "convert_stmt_id_to_method_id", int(flow["sink_stmt_id"])) if flow.get("sink_stmt_id") else None
                in_target_m = (src_mid in cand_set) or (snk_mid in cand_set)
                guards = format_guards_rel(loader, flow.get("guards_on_path") or (), root)
                unguarded = bool(flow.get("unguarded", not any(g["is_security_guard"] for g in guards)))
                conf = str(flow.get("confidence") or "medium")
                flows_ranked.append((
                    (0 if in_target_m else 1, 0 if unguarded else 1, _CONF_RANK.get(conf, 1)),
                    {
                        "vuln_type": flow.get("vuln_type") or "",
                        "source": f"{rel_path(sfp, root)}:{flow.get('source_line')}",
                        "sink": f"{rel_path(tfp, root)}:{flow.get('sink_line')}",
                        "unguarded": unguarded,
                        "confidence": conf,
                        "source_kind": str(flow.get("source_kind") or ""),
                        "guards_on_path": guards,
                    },
                ))
            flows_ranked.sort(key=lambda pair: pair[0])
            flows_out = [item for _, item in flows_ranked[:6]]

            # Direct P3 callees with GIR internal-callee fallback
            callees_out: list[dict] = []
            sites = loader_get(loader, "get_call_sites_by_caller_in_p3", primary_id, default=())
            for _cid, stmt_id, callee_id in sites:
                cf, cln = self.call_line(loader, int(stmt_id))
                callees_out.append({
                    "callee": str(loader.convert_method_id_to_method_name(int(callee_id)) or ""),
                    "file": rel_path(cf, root),
                    "line": cln,
                })
                if len(callees_out) >= 10:
                    break
            if not callees_out:
                seen_c: set[str] = set()
                for item in loader_get(loader, "get_method_internal_callees", primary_id, default=()):
                    sid = getattr(item, "stmt_id", None)
                    st = loader.get_stmt_gir(int(sid)) if sid is not None else None
                    cname = str(getattr(st, "name", "") or "").strip() if st is not None else ""
                    if not cname or cname in seen_c:
                        continue
                    seen_c.add(cname)
                    callees_out.append({"callee": cname, "file": target_rel, "line": to_line(getattr(st, "start_row", None))})
                    if len(callees_out) >= 10:
                        break

            # Compact sibling parity diffs for target_rel (security traits first)
            from lian_skill_runtime.agent.sibling_parity import extract_gir_sibling_parity
            raw_sibs = extract_gir_sibling_parity(
                loader, target_files=[target_rel] if target_rel else None, root_dir=root, max_diffs=6,
            )
            raw_sibs.sort(key=lambda d: (0 if d.get("has_security_trait") else 1, d.get("target_class", "")))
            sibs_out = raw_sibs[:3]

        return {
            "symbol": symbol,
            "file": target_rel,
            "found": True,
            "matched_methods": len(cand_ids),
            "target": target_summary,
            "reachable_entrypoints": reachable_eps,
            "sinks_and_guards": sinks_out,
            "taint_flows": flows_out,
            "callees": callees_out,
            "sibling_parity": sibs_out,
        }

    def security_slice(
        self,
        target_files: list[str] | None = None,
        *,
        max_call_chains: int = 30,
        max_taint_flows: int = 100,
        max_sibling_diffs: int = 40,
    ) -> dict:
        run = self.active_run()
        loader = self.loader()
        flows = self.read_flows(run)
        raw_root = Path(run.get("path") or self.ws.root).resolve()
        root = str(raw_root.parent if raw_root.is_file() else raw_root)
        opts = run.get("options") or {}
        with _quiet():
            from lian_skill_runtime.agent.security_slice import build_security_slice
            return build_security_slice(
                loader,
                root_dir=root,
                target_files=target_files,
                taint_flows=flows,
                max_call_chains=max_call_chains,
                max_taint_flows=max_taint_flows,
                max_sibling_diffs=max_sibling_diffs,
                default_settings=str(opts.get("default_settings") or ""),
                additional_settings=str(opts.get("additional_settings") or ""),
                run_meta=run,
            )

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
