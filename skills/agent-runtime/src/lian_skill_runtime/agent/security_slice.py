"""Unified read-only security slice assembler and call-graph recursion query."""

from __future__ import annotations

import re
from typing import Any

from lian.config.constants import LIAN_SYMBOL_KIND
from lian.taint.guard_analysis import (
    _CONF_RANK,
    cached_source_line,
    cached_stmt_source,
    enrich_flow_with_guards,
    format_guards_rel,
    loader_get,
    matches_target_file,
    rel_path,
    resolve_file_path,
    safe_line,
    source_line,
)
from lian.taint.sink_scanner import extract_unguarded_sinks
from lian_skill_runtime.agent.sibling_parity import extract_gir_sibling_parity

_NON_RECURSIVE_METHOD_NAMES = frozenset({
    "", "__init__", "__repr__", "__str__", "__eq__", "__ne__", "__hash__",
    "get", "set", "pop", "append", "extend", "update", "read", "write", "open",
    "close", "save", "load", "copy", "clear", "delete", "create", "encode",
    "decode", "strip", "split", "join", "format", "items", "keys", "values",
    "next", "send", "exists", "reset", "flush", "add", "remove",
})
_RECURSIVE_LINK_ATTR_RE = re.compile(
    r"\b(?:self|cls)\.(?:left|right|child|children|parent|next|prev|node|nodes|elem|item|sub\w*|inner)\b",
)


def _is_self_recursive_obj_call(
    stmt: Any,
    mname: str,
    code: str,
    param_names: set[str],
    non_rec_vars: set[str],
    cross_class_dup: bool,
) -> bool:
    short = str(getattr(stmt, "name", "") or "").strip().rsplit(".", 1)[-1]
    if short != mname:
        return False
    if code and re.search(
        rf"\b(?:self|cls)\.(?:left|right|child|children|parent|next|prev|node|nodes|elem|item|sub\w*|inner)\b.*\.{re.escape(short)}\s*\(",
        code,
    ):
        return True
    if cross_class_dup:
        return False
    m_self_attr = re.search(rf"\b(?:self|cls)\.(\w+)\.{re.escape(short)}\s*\(", code) if code else None
    if m_self_attr and not _RECURSIVE_LINK_ATTR_RE.match(f"self.{m_self_attr.group(1)}"):
        return False
    recv = str(getattr(stmt, "receiver", "") or "").strip()
    recv_id = recv if (recv and not recv.startswith("%")) else ""
    if not recv_id and code:
        m_recv = re.search(rf"\b([A-Za-z_]\w*)\.{re.escape(short)}\s*\(", code)
        recv_id = m_recv.group(1) if m_recv else ""
    return not (
        (recv and recv in non_rec_vars)
        or (recv_id and (recv_id in param_names or recv_id in non_rec_vars))
    )


def extract_recursion_cycles(
    loader: Any,
    target_files: list[str] | None = None,
    *,
    root_dir: str = "",
    max_cycles: int = 10,
) -> list[dict[str, Any]]:
    """Detect self-recursion and short mutual-recursion cycles touching target_files."""
    targets_norm = {str(p).replace("\\", "/").lstrip("./") for p in (target_files or ()) if str(p).strip()}
    adj: dict[int, set[int]] = {}
    meta: dict[int, tuple[str, str, int | None, int]] = {}
    cls_of: dict[int, int | None] = {}
    by_unit_name: dict[tuple[int, str], list[int]] = {}
    classes_defining_name: dict[str, set[int | None]] = {}
    line_cache: dict[str, list[str]] = {}

    for uid in loader.get_all_unit_ids():
        fp = resolve_file_path(loader, uid)
        sh = loader_get(loader, "get_unit_scope_hierarchy", uid, default=())
        if sh:
            cids = {int(r.stmt_id) for r in sh if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND}
            for r in sh:
                if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.METHOD_KIND:
                    sc = int(getattr(r, "scope_id", -1))
                    cls_of[int(r.stmt_id)] = sc if sc in cids else None
        for mid in loader_get(loader, "convert_unit_id_to_method_ids", uid, default=()):
            mid = int(mid)
            mname = str(loader.convert_method_id_to_method_name(mid) or "").strip()
            if not mname or mname.startswith("%") or (mname.startswith("__") and mname.endswith("__")):
                continue
            meta[mid] = (mname, fp, safe_line(loader.get_stmt_gir(mid)), int(uid))
            by_unit_name.setdefault((int(uid), mname), []).append(mid)
            classes_defining_name.setdefault(mname, set()).add(cls_of.get(mid))

    for path in loader_get(loader, "get_call_paths_p3", default=()):
        for cs in path:
            u, v = int(cs.caller_id), int(cs.callee_id)
            if u not in meta or v not in meta:
                continue
            c_stmt = loader.get_stmt_gir(int(getattr(cs, "call_stmt_id", -1)))
            if c_stmt is not None and re.search(r"\bsuper\s*\(", cached_source_line(meta[u][1], safe_line(c_stmt), line_cache)):
                continue
            adj.setdefault(u, set()).add(v)

    target_mids = [mid for mid, (_mn, fp, _ln, _uid) in meta.items() if matches_target_file(fp, targets_norm, root_dir)]
    for mid in target_mids:
        mname, fp, _ln, uid = meta[mid]
        src_cls = cls_of.get(mid)
        param_names: set[str] = set()
        non_rec_vars: set[str] = set()
        for msid in loader_get(loader, "convert_method_id_to_stmt_ids", mid, default=()):
            mst = loader.get_stmt_gir(int(msid))
            if mst is None:
                continue
            mop = str(getattr(mst, "operation", "") or "")
            if mop == "parameter_decl":
                pn = str(getattr(mst, "name", "") or "").strip()
                if pn and pn not in ("self", "cls", "this", "%this") and not pn.startswith("%"):
                    param_names.add(pn)
            elif mop == "field_read":
                frecv = str(getattr(mst, "receiver_object", None) or getattr(mst, "receiver", None) or "").strip()
                fname = str(getattr(mst, "field", "") or "").strip()
                ftgt = str(getattr(mst, "target", "") or "").strip()
                if frecv in ("self", "cls", "this", "%this") and fname and ftgt and not _RECURSIVE_LINK_ATTR_RE.match(f"self.{fname}"):
                    non_rec_vars.add(ftgt)
        for item in loader_get(loader, "get_method_internal_callees", mid, default=()):
            sid = getattr(item, "stmt_id", None)
            stmt = loader.get_stmt_gir(int(sid)) if sid is not None else None
            if stmt is None:
                continue
            short = str(getattr(stmt, "name", "") or "").strip().rsplit(".", 1)[-1]
            if not short or short in _NON_RECURSIVE_METHOD_NAMES or (short.startswith("__") and short.endswith("__")):
                continue
            code = cached_source_line(fp, safe_line(stmt), line_cache)
            if code and re.search(r"\bsuper\s*\(", code):
                continue
            op = str(getattr(stmt, "operation", "") or "")
            if op == "object_call_stmt":
                recv = str(getattr(stmt, "receiver", "") or "").strip()
                if recv in ("self", "cls", "this", "%this"):
                    for dst in by_unit_name.get((uid, short), ()):
                        if cls_of.get(dst) == src_cls:
                            adj.setdefault(mid, set()).add(dst)
                elif _is_self_recursive_obj_call(
                    stmt, mname, code, param_names, non_rec_vars, len(classes_defining_name.get(short, set())) > 1
                ):
                    adj.setdefault(mid, set()).add(mid)
            elif op == "call_stmt":
                for dst in by_unit_name.get((uid, short), ()):
                    if cls_of.get(dst) is None or cls_of.get(dst) == src_cls:
                        adj.setdefault(mid, set()).add(dst)

    cycles: list[dict[str, Any]] = []
    seen: set[tuple[int, ...]] = set()

    target_mid_set = set(target_mids)

    def _emit(nodes: list[int], kind: str) -> None:
        if len(nodes) > 1:
            if len({meta[n][0] for n in nodes}) == 1:
                return
            i0 = min(range(len(nodes)), key=lambda i: (0 if nodes[i] in target_mid_set else 1, nodes[i]))
            nodes = nodes[i0:] + nodes[:i0]
        key = tuple(nodes)
        if key in seen:
            return
        seen.add(key)
        mname, fp, ln, _uid = meta[nodes[0]]
        cycles.append({
            "file": rel_path(fp, root_dir), "method": mname, "line": ln, "kind": kind,
            "cycle": [meta[n][0] for n in nodes] + [mname], "code": cached_source_line(fp, ln, line_cache),
        })

    for mid in sorted(target_mids):
        if mid in adj.get(mid, ()):
            _emit([mid], "self_recursion")
            if len(cycles) >= max_cycles:
                return cycles

    max_depth = 5
    for start in sorted(target_mids):
        stack: list[tuple[int, list[int]]] = [(start, [start])]
        while stack:
            cur, path = stack.pop()
            for nxt in sorted(adj.get(cur, ())):
                if nxt == start and len(path) >= 2:
                    _emit(list(path), "mutual_recursion")
                    if len(cycles) >= max_cycles:
                        return cycles
                elif nxt not in path and len(path) < max_depth:
                    if nxt not in target_mids or nxt > start:
                        stack.append((nxt, [*path, nxt]))
    return cycles


def build_security_slice(
    loader: Any,
    *,
    root_dir: str = "",
    target_files: list[str] | None = None,
    taint_flows: list[dict[str, Any]] | None = None,
    max_call_chains: int = 30,
    max_taint_flows: int = 100,
    max_sibling_diffs: int = 40,
    max_sinks: int = 100,
    max_cycles: int = 25,
    default_settings: str = "",
    additional_settings: str = "",
    run_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble one unified security slice combining deps, cross-file calls, guarded flows, and parity."""
    targets_norm = {str(p).replace("\\", "/").lstrip("./") for p in (target_files or ()) if str(p).strip()}

    analyzed_files: list[str] = []
    extern_uids: set[int] = set()
    for uid in loader.get_all_unit_ids():
        mod = loader.convert_module_id_to_module_info(uid)
        if mod is not None and getattr(mod, "is_extern", False):
            extern_uids.add(int(uid))
            continue
        if mod is not None:
            fp = resolve_file_path(loader, uid)
            if fp:
                analyzed_files.append(rel_path(fp, root_dir))
    analyzed_files = sorted(set(analyzed_files))

    entry_points: list[dict[str, Any]] = []
    raw_entries = sorted(loader_get(loader, "get_entry_points", default=()))
    filtered_entries: list[tuple[int, int, str]] = []
    for mid in raw_entries:
        imid = int(mid)
        uid = int(loader.convert_method_id_to_unit_id(imid))
        if uid in extern_uids:
            continue
        fp = resolve_file_path(loader, uid)
        prio = 0 if (not targets_norm or (fp and matches_target_file(fp, targets_norm, root_dir))) else 1
        filtered_entries.append((prio, imid, fp))
    filtered_entries.sort(key=lambda item: (item[0], item[1]))
    total_entry_points = len(filtered_entries)
    for _prio, imid, fp in filtered_entries[:80]:
        entry_points.append({
            "method_id": imid,
            "name": str(loader.convert_method_id_to_method_name(imid) or ""),
            "file": rel_path(fp, root_dir),
            "line": safe_line(loader.get_stmt_gir(imid)),
        })

    module_deps: list[dict[str, Any]] = []
    imp_deps = loader_get(loader, "get_import_deps")
    if imp_deps is not None:
        dep_map: dict[str, set[str]] = {}
        for u, v in imp_deps.edges():
            src_fp, dst_fp = resolve_file_path(loader, int(u)), resolve_file_path(loader, int(v))
            if src_fp and dst_fp and src_fp != dst_fp and (not targets_norm or matches_target_file(src_fp, targets_norm, root_dir)):
                dep_map.setdefault(rel_path(src_fp, root_dir), set()).add(rel_path(dst_fp, root_dir))
        for src_rel in sorted(dep_map)[:20]:
            module_deps.append({"file": src_rel, "imports": sorted(dep_map[src_rel])[:12]})

    cross_file_calls: list[dict[str, Any]] = []
    seen_cross: set[tuple[int, int, int]] = set()
    paths = loader_get(loader, "get_call_paths_p3", default=())
    for path in paths:
        for cs in path:
            key = (int(cs.caller_id), int(cs.call_stmt_id), int(cs.callee_id))
            if key in seen_cross:
                continue
            c_fp = resolve_file_path(loader, loader.convert_method_id_to_unit_id(key[0]))
            t_fp = resolve_file_path(loader, loader.convert_method_id_to_unit_id(key[2]))
            if not c_fp or not t_fp or c_fp == t_fp:
                continue
            if targets_norm and not (matches_target_file(c_fp, targets_norm, root_dir) or matches_target_file(t_fp, targets_norm, root_dir)):
                continue
            seen_cross.add(key)
            if len(cross_file_calls) < max_call_chains:
                cross_file_calls.append({
                    "caller": str(loader.convert_method_id_to_method_name(key[0]) or ""),
                    "caller_file": rel_path(c_fp, root_dir),
                    "call_line": safe_line(loader.get_stmt_gir(key[1])),
                    "callee": str(loader.convert_method_id_to_method_name(key[2]) or ""),
                    "callee_file": rel_path(t_fp, root_dir),
                    "callee_line": safe_line(loader.get_stmt_gir(key[2])),
                })

    total_cross_file_calls = len(seen_cross)

    formatted_flows: list[dict[str, Any]] = []
    flow_line_cache: dict[str, list[str]] = {}
    flow_dom_cache: dict[int, Any] = {}
    flow_callee_cache: dict[int, Any] = {}
    flow_web_cache: dict[int, bool] = {}
    flow_sh_cache: dict[int, tuple[Any, ...]] = {}
    for raw_flow in taint_flows or ():
        if not isinstance(raw_flow, dict):
            continue
        flow = (
            raw_flow
            if "guards_on_path" in raw_flow
            else enrich_flow_with_guards(
                loader,
                raw_flow,
                dom_cache=flow_dom_cache,
                line_cache=flow_line_cache,
                callee_guard_cache=flow_callee_cache,
                web_cache=flow_web_cache,
                sh_cache=flow_sh_cache,
            )
        )
        src_fp = resolve_file_path(loader, loader.convert_stmt_id_to_unit_id(int(flow["source_stmt_id"]))) if flow.get("source_stmt_id") else str(flow.get("source_file_path") or "")
        sink_fp = resolve_file_path(loader, loader.convert_stmt_id_to_unit_id(int(flow["sink_stmt_id"]))) if flow.get("sink_stmt_id") else str(flow.get("sink_file_path") or "")
        step_fps = [
            resolve_file_path(loader, loader.convert_stmt_id_to_unit_id(int(s["stmt_id"])))
            for s in (flow.get("data_flow") or ())
            if isinstance(s, dict) and s.get("stmt_id")
        ]
        if targets_norm and not (
            matches_target_file(src_fp, targets_norm, root_dir)
            or matches_target_file(sink_fp, targets_norm, root_dir)
            or any(matches_target_file(sfp, targets_norm, root_dir) for sfp in step_fps if sfp)
        ):
            continue
        src_ln, sink_ln = flow.get("source_line"), flow.get("sink_line")
        src_rel, sink_rel = rel_path(src_fp, root_dir), rel_path(sink_fp, root_dir)
        src_sid = int(flow.get("source_stmt_id") or 0)
        sink_sid = int(flow.get("sink_stmt_id") or 0)
        src_mid = loader_get(loader, "convert_stmt_id_to_method_id", src_sid) if src_sid > 0 else None
        sink_mid = loader_get(loader, "convert_stmt_id_to_method_id", sink_sid) if sink_sid > 0 else None
        sink_stmt = loader_get(loader, "get_stmt_gir", sink_sid) if sink_sid > 0 else None
        guards_out = format_guards_rel(loader, flow.get("guards_on_path") or (), root_dir)
        formatted_flows.append({
            "vuln_type": str(flow.get("vuln_type") or ""),
            "source": f"{src_rel}:{src_ln}" if src_ln else src_rel,
            "source_method": str(loader_get(loader, "convert_method_id_to_method_name", int(src_mid), default="") or "") if src_mid else "",
            "source_code": cached_source_line(src_fp, src_ln if isinstance(src_ln, int) else None, flow_line_cache),
            "sink": f"{sink_rel}:{sink_ln}" if sink_ln else sink_rel,
            "sink_method": str(loader_get(loader, "convert_method_id_to_method_name", int(sink_mid), default="") or "") if sink_mid else "",
            "sink_code": (
                cached_stmt_source(sink_fp, sink_stmt, flow_line_cache)
                if sink_stmt is not None
                else cached_source_line(sink_fp, sink_ln if isinstance(sink_ln, int) else None, flow_line_cache)
            ),
            "cross_file": bool(src_rel and sink_rel and src_rel != sink_rel),
            "steps": [
                f"{rel_path(resolve_file_path(loader, loader.convert_stmt_id_to_unit_id(int(s['stmt_id']))), root_dir)}:{s.get('start_line')}"
                for s in (flow.get("data_flow") or ())
                if isinstance(s, dict) and s.get("stmt_id") and int(s["stmt_id"]) != int(flow.get("sink_stmt_id") or -1)
            ],
            "guards_on_path": guards_out,
            "unguarded": bool(flow.get("unguarded", not any(g["is_security_guard"] for g in guards_out))),
            "confidence": str(flow.get("confidence") or "medium"),
            "source_kind": str(flow.get("source_kind") or ""),
        })
    formatted_flows.sort(key=lambda f: (not f["unguarded"], _CONF_RANK.get(f["confidence"], 1), not f["cross_file"], f["vuln_type"]))
    total_taint_flows = len(formatted_flows)
    total_unguarded_flows = sum(1 for f in formatted_flows if f["unguarded"])
    total_hi_flows = sum(1 for f in formatted_flows if f["unguarded"] and f["confidence"] == "high")
    formatted_flows = formatted_flows[:max_taint_flows]

    all_sibs = extract_gir_sibling_parity(loader, target_files=target_files, root_dir=root_dir, max_diffs=max(max_sibling_diffs + 1, 100))
    total_sibling_diffs = len(all_sibs)
    sibs = all_sibs[:max_sibling_diffs]
    all_sinks = extract_unguarded_sinks(
        loader,
        target_files=target_files,
        root_dir=root_dir,
        max_sinks=0,
        default_settings=default_settings,
        additional_settings=additional_settings,
    )
    sinks_truncated = len(all_sinks) > max_sinks
    total_unguarded_sinks = sum(1 for s in all_sinks if s["unguarded"])
    sinks = all_sinks[:max_sinks]
    all_cycles = extract_recursion_cycles(loader, target_files=target_files, root_dir=root_dir, max_cycles=max(max_cycles + 1, 100))
    total_cycles = len(all_cycles)
    cycles = all_cycles[:max_cycles]
    rm = run_meta or {}
    r_opts = rm.get("options") or {}
    max_auto = int(r_opts.get("max_auto_entries", 60) or 0)
    coverage = {
        "entry_cap_hit": bool(max_auto > 0 and total_entry_points >= max_auto),
        "extern_mocks_active": bool(rm.get("extern_mocks_active", r_opts.get("enable_extern_mocks", False))),
        "global_budget_exhausted": bool(rm.get("global_budget_exhausted", False)),
        "taint_budget_exhausted": bool(rm.get("taint_budget_exhausted", False)),
        "scope_truncated": bool(rm.get("scope_truncated", False)),
    }

    return {
        "analyzed_files": analyzed_files,
        "entry_points": entry_points,
        "module_deps": module_deps,
        "cross_file_calls": cross_file_calls,
        "taint_flows": formatted_flows,
        "unguarded_sinks": sinks,
        "recursion_cycles": cycles,
        "sibling_parity": sibs,
        "summary": {
            "analyzed_files": len(analyzed_files),
            "entry_points": len(entry_points),
            "total_entry_points": total_entry_points,
            "module_deps": len(module_deps),
            "cross_file_calls": len(cross_file_calls),
            "total_cross_file_calls": total_cross_file_calls,
            "taint_flows": len(formatted_flows),
            "total_taint_flows": total_taint_flows,
            "unguarded_flows": total_unguarded_flows,
            "high_confidence_flows": total_hi_flows,
            "unguarded_sinks": sum(1 for s in sinks if s["unguarded"]),
            "high_confidence_sinks": sum(1 for s in sinks if s["unguarded"] and s.get("confidence") == "high"),
            "total_unguarded_sinks": total_unguarded_sinks,
            "total_sinks": len(all_sinks),
            "recursion_cycles": len(cycles),
            "total_cycles": total_cycles,
            "sibling_diffs": len(sibs),
            "total_sibling_diffs": total_sibling_diffs,
            "coverage": coverage,
            "truncated": {
                "entry_points": total_entry_points > len(entry_points),
                "cross_file_calls": total_cross_file_calls > len(cross_file_calls),
                "taint_flows": total_taint_flows > len(formatted_flows),
                "sinks": sinks_truncated,
                "cycles": total_cycles > len(cycles),
                "sibling_diffs": total_sibling_diffs > len(sibs),
            },
        },
    }
