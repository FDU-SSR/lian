"""Pure-GIR sibling class and persistence security-parity analysis for agent queries."""

from __future__ import annotations

import math
import os
import re
from typing import Any

from lian.config.constants import LIAN_SYMBOL_KIND
from lian.taint.guard_analysis import (
    _WEB_HANDLER_BASE_RE,
    _WEB_HTTP_METHOD_NAMES,
    _split_method_attrs,
    class_base_names,
    is_test_file_path,
    loader_get,
    matches_target_file,
    rel_path,
    repo_parent_dir,
    resolve_file_path,
)

_GENERIC_BASES = frozenset({
    "", "virtual_parent", "object", "type", "ABC", "ABCMeta", "Exception", "BaseException",
    "Protocol", "Generic", "NamedTuple", "TypedDict", "Enum",
})
_BOILERPLATE_ATTRS = frozenset({
    "", "class", "public", "private", "protected", "static", "export", "abstract",
    "final", "readonly", "default", "async",
    "property", "staticmethod", "classmethod", "cached_property", "abstractmethod",
    "override", "dataclass", "deprecated", "experimental", "lru_cache",
    "contextmanager", "functools.lru_cache", "functools.wraps",
    "clean", "clean_fields", "to_python", "dispatch",
})
_GENERIC_CALL_NOISE = frozenset({
    "", "__init__", "len", "str", "int", "float", "bool", "list", "dict", "set", "tuple",
    "get", "set", "pop", "append", "extend", "update", "items", "keys", "values",
    "format", "join", "split", "strip", "replace", "lower", "upper", "print",
    "super", "type", "repr", "range", "enumerate", "zip", "sorted", "max", "min",
    "sum", "any", "all", "next", "iter", "id", "hash", "hasattr", "getattr",
    "setattr", "isinstance", "issubclass", "callable",
    "getLogger", "now", "encode", "decode", "force_text", "force_str", "_",
    "gettext", "ugettext", "Media", "filter", "chain", "copy", "close", "clear",
    "flush", "debug", "info", "warning", "warn", "error", "exception", "read", "write",
})
_SECURITY_PARITY_RE = re.compile(
    r"(auth|login|perm|admin|staff|csrf|role|policy|verify|"
    r"sanitiz|escap|quote|safe|guard|forbid|deny|throttle|rate_?limit|"
    r"acl|chown|chmod|umask|(?:csrf|auth|access|session|api|secret|refresh|reset|bearer|jwt|oauth)_?token|"
    r"secret|secur|protect|priv(?:ilege|ate)|access_?control|restrict|"
    r"secure_?header|xframe|csp|cors|same_?origin|allowed_?origin|samesite|httponly|content_?disposition|"
    r"check_(?:auth|perm|access|origin|path|csrf|token|role|admin|owner|user|signature)|"
    r"validate_(?:auth|perm|access|origin|path|url|host|token|csrf|signature|redirect))",
    re.IGNORECASE,
)
_DECORATOR_SEC_RE = re.compile(
    r"(\.tools\.|required|permission|auth|login|csrf|secure|header|rate_?limit|throttle)",
    re.IGNORECASE,
)
_WRAPPER_FUNC_NAMES = frozenset({"wrapper", "decorated", "inner", "decorator", "_wrapper", "_decorated"})


def _norm_dec_key(attr: str) -> str:
    return str(attr or "").split(":", 1)[0].split("(", 1)[0].strip()
_PERSIST_CREATE_CALLS = frozenset({
    "_setObject", "setObject", "makedirs", "mkdir", "mkstemp", "mkdtemp",
    "write_bytes", "write_text",
})
_PERSIST_HARDEN_CALLS = frozenset({
    "manage_permission", "chmod", "chown", "umask", "set_acl", "authorize", "check_permission",
})
_RESPONSE_SERVE_CALLS = frozenset({
    "send_file", "send_from_directory", "FileResponse", "StreamingHttpResponse",
    "stream_data", "sendFile", "send_data",
})
_RESPONSE_HARDEN_CALLS = frozenset({
    "set_headers", "setHeader", "set_header", "add_header",
    "content_disposition", "escape", "sanitize",
})
_PARITY_CALL_PAIRS = (
    ("<persistence>", _PERSIST_CREATE_CALLS, _PERSIST_HARDEN_CALLS),
    ("<response_serve>", _RESPONSE_SERVE_CALLS, _RESPONSE_HARDEN_CALLS),
)


def _is_sec_trait(name: str) -> bool:
    low = str(name or "").strip().lower()
    if low in ("clean", "clean_fields", "to_python", "dispatch") or low.startswith("_check_db_"):
        return False
    return bool(_SECURITY_PARITY_RE.search(name) or _DECORATOR_SEC_RE.search(name))


def _split_attrs(raw_attrs: Any) -> set[str]:
    return {it for it in _split_method_attrs(raw_attrs) if it.lower() not in _BOILERPLATE_ATTRS}


def _collect_class_calls(loader: Any, method_ids: list[int]) -> set[str]:
    calls: set[str] = set()
    for mid in method_ids:
        for item in loader_get(loader, "get_method_internal_callees", mid, default=()):
            sid = getattr(item, "stmt_id", None)
            stmt = loader.get_stmt_gir(int(sid)) if sid is not None else None
            short = str(getattr(stmt, "name", "") or "").strip().rsplit(".", 1)[-1] if stmt is not None else ""
            if short and short not in _GENERIC_CALL_NOISE and not short.startswith("%") and not (short.startswith("__") and short.endswith("__")):
                calls.add(short)
        for _caller_id, _stmt_id, callee_id in loader_get(loader, "get_call_sites_by_caller_in_p3", mid, default=()):
            short = str(loader.convert_method_id_to_method_name(callee_id) or "").strip().rsplit(".", 1)[-1]
            if short and short not in _GENERIC_CALL_NOISE and not short.startswith("%") and not (short.startswith("__") and short.endswith("__")):
                calls.add(short)
    return calls


_FALSY_LITERAL_VALS = frozenset({"false", "0", "none", "null", "nil", '""', "''"})


def _collect_class_security_fields(loader: Any, class_id: int, method_list: list[tuple[str, int]]) -> set[str]:
    sec_fields: set[str] = set()
    for fid in loader_get(loader, "convert_class_id_to_field_ids", class_id, default=()):
        stmt = loader.get_stmt_gir(int(fid))
        fname = str(getattr(stmt, "name", "") or "").strip() if stmt is not None else ""
        if fname and _SECURITY_PARITY_RE.search(fname):
            sec_fields.add(fname)
    for mname, mid in method_list:
        if mname != "%class_sinit":
            continue
        for sid in loader_get(loader, "convert_method_id_to_stmt_ids", mid, default=()):
            stmt = loader.get_stmt_gir(int(sid))
            if stmt is None:
                continue
            op = str(getattr(stmt, "operation", "") or "")
            if op in ("field_write", "assign_stmt"):
                rhs_val = str(getattr(stmt, "source", None) or getattr(stmt, "operand", None) or "").strip().lower()
                if rhs_val in _FALSY_LITERAL_VALS:
                    continue
                fname = str(getattr(stmt, "field", None) or getattr(stmt, "target", None) or "").strip()
                if fname and _SECURITY_PARITY_RE.search(fname):
                    sec_fields.add(fname)
            elif op == "record_write":
                key = str(getattr(stmt, "key", None) or "").strip().strip("'\"")
                val = str(getattr(stmt, "value", None) or "").strip().lower()
                if key and val not in _FALSY_LITERAL_VALS and _is_sec_trait(key):
                    sec_fields.add(key)
    return sec_fields


def _extract_persistence_security_parity(
    loader: Any, targets_norm: set[str], root_dir: str, *, min_siblings: int = 2, max_diffs: int = 4
) -> list[dict[str, Any]]:
    if not targets_norm:
        return []
    target_dirs: set[str] = set()
    target_pdirs: set[str] = set()
    all_units: list[tuple[int, str, str, str]] = []
    for unit_id in loader.get_all_unit_ids():
        fp = resolve_file_path(loader, unit_id)
        if not fp or is_test_file_path(fp, root_dir):
            continue
        dpath = os.path.dirname(fp.replace("\\", "/"))
        pdir = repo_parent_dir(dpath, root_dir)
        all_units.append((unit_id, fp, dpath, pdir))
        if matches_target_file(fp, targets_norm, root_dir):
            target_dirs.add(dpath)
            if pdir:
                target_pdirs.add(pdir)
    if not target_dirs and not target_pdirs:
        return []
    all_create_calls = frozenset().union(*(c for _, c, _ in _PARITY_CALL_PAIRS))
    all_harden_calls = frozenset().union(*(h for _, _, h in _PARITY_CALL_PAIRS))
    unit_info: list[tuple[str, str, str, str, set[str], set[str]]] = []
    for unit_id, fp, dpath, pdir in all_units:
        if dpath not in target_dirs and (not pdir or pdir not in target_pdirs):
            continue
        create_calls: set[str] = set()
        harden_calls: set[str] = set()
        for mid in loader_get(loader, "convert_unit_id_to_method_ids", unit_id, default=()):
            for sid in loader_get(loader, "convert_method_id_to_stmt_ids", int(mid), default=()):
                stmt = loader.get_stmt_gir(int(sid))
                if stmt is None or str(getattr(stmt, "operation", "") or "") not in ("call_stmt", "object_call_stmt"):
                    continue
                short = str(getattr(stmt, "name", "") or "").strip().rsplit(".", 1)[-1]
                if short in all_create_calls:
                    create_calls.add(short)
                elif short in all_harden_calls:
                    harden_calls.add(short)
        if create_calls or harden_calls:
            unit_info.append((fp, rel_path(fp, root_dir), dpath, pdir, create_calls, harden_calls))

    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    req_sibs = max(1, int(min_siblings))
    for pair_label, pair_create, pair_harden in _PARITY_CALL_PAIRS:
        for fp, rel, dpath, pdir, t_create, t_harden in unit_info:
            tc = t_create & pair_create
            th = t_harden & pair_harden
            if not tc or not matches_target_file(fp, targets_norm, root_dir):
                continue
            by_shared_missing: dict[tuple[str, str], list[str]] = {}
            for _ofp, orel, odpath, opdir, o_create, o_harden in unit_info:
                oh = o_harden & pair_harden
                if orel == rel or not oh:
                    continue
                if odpath != dpath and (not pdir or opdir != pdir):
                    continue
                shared = sorted(tc & o_create)
                missing = sorted(oh - th)
                if not shared or not missing:
                    continue
                for sh_call in shared[:2]:
                    for ms_call in missing[:4]:
                        by_shared_missing.setdefault((sh_call, ms_call), []).append(orel)
            for (sh_call, ms_call), peers in sorted(by_shared_missing.items()):
                uniq_peers = sorted(set(peers))
                if len(uniq_peers) < req_sibs:
                    continue
                key = (pair_label, rel, sh_call, ms_call)
                if key in seen:
                    continue
                seen.add(key)
                out.append({
                    "file": rel, "target_class": pair_label, "base_class": f"<shared_call:{sh_call}>",
                    "sibling_count": len(uniq_peers), "sample_siblings": uniq_peers[:4],
                    "missing_common_attrs": [], "missing_common_methods": [],
                    "missing_common_calls": [ms_call], "has_security_trait": True,
                })
                if len(out) >= max_diffs:
                    return out
    return out


_ROUTE_DECORATOR_RE = re.compile(
    r"(?:^|\.)(?:route|get|post|put|patch|delete|api_view|endpoint|handler|view|expose|action)$",
    re.IGNORECASE,
)
_ROUTE_PARAM_NAMES = frozenset({"request", "req", "ctx", "res", "http_request"})
_PUBLIC_ROUTE_NAMES = frozenset({
    "login", "signin", "sign_in", "logout", "signout", "register", "signup", "sign_up",
    "health", "healthz", "ping", "ready", "readyz", "status", "metrics", "static", "favicon",
})


def _extract_function_route_parity(
    loader: Any,
    targets_norm: set[str],
    root_dir: str,
    *,
    min_siblings: int = 2,
    min_ratio: float = 0.6,
    max_diffs: int = 6,
) -> list[dict[str, Any]]:
    """Detect missing security decorators or checks across sibling route functions and class-based handler methods."""
    funcs: list[dict[str, Any]] = []
    tg_cache: dict[int, set[str]] = {}
    line_cache: dict[str, list[str]] = {}
    for unit_id in loader.get_all_unit_ids():
        fp = resolve_file_path(loader, unit_id)
        if not fp or is_test_file_path(fp, root_dir):
            continue
        sh = loader_get(loader, "get_unit_scope_hierarchy", unit_id, default=())
        if not sh:
            continue
        class_names: dict[int, str] = {}
        class_sec_attrs: dict[int, set[str]] = {}
        class_is_web: dict[int, bool] = {}
        class_bases: dict[int, set[str]] = {}
        methods_by_scope: dict[int, list[tuple[str, int]]] = {}
        for r in sh:
            if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.METHOD_KIND:
                methods_by_scope.setdefault(int(getattr(r, "scope_id", -1)), []).append(
                    (str(getattr(r, "name", "") or "").strip(), int(r.stmt_id))
                )
        for r in sh:
            if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND:
                cid = int(r.stmt_id)
                class_names[cid] = str(getattr(r, "name", "") or "").strip()
                sec_set = {a for a in _split_attrs(getattr(r, "attrs", "")) if _is_sec_trait(a)}
                sec_set.update(_collect_class_security_fields(loader, cid, methods_by_scope.get(cid, [])))
                class_sec_attrs[cid] = sec_set
                bases = class_base_names(loader, cid, type_graph_cache=tg_cache, fp=fp, line_cache=line_cache)
                short_bases = {re.split(r"[.:\\]", b)[-1] for b in bases if b and b not in _GENERIC_BASES}
                class_bases[cid] = {sb for sb in short_bases if sb and sb not in _GENERIC_BASES}
                class_is_web[cid] = any(_WEB_HANDLER_BASE_RE.search(b) for b in class_bases[cid])
        rel = rel_path(fp, root_dir)
        dpath = os.path.dirname(fp.replace("\\", "/"))
        for row in sh:
            if getattr(row, "scope_kind", None) != LIAN_SYMBOL_KIND.METHOD_KIND:
                continue
            sc_id = int(getattr(row, "scope_id", -1))
            in_class = sc_id in class_names
            mid = int(row.stmt_id)
            fname = str(getattr(row, "name", "") or "").strip()
            if not fname or fname.startswith("%") or fname.startswith("_") or fname.lower() in _WRAPPER_FUNC_NAMES:
                continue
            attrs = _split_attrs(getattr(row, "attrs", ""))
            has_route_dec = any(_ROUTE_DECORATOR_RE.search(_norm_dec_key(a)) for a in attrs)
            has_req_param = False
            if not in_class and not has_route_dec:
                sids = list(loader_get(loader, "convert_method_id_to_stmt_ids", mid, default=()))
                for sid in sids[:12]:
                    st = loader.get_stmt_gir(int(sid))
                    if st is None or str(getattr(st, "operation", "") or "") != "parameter_decl":
                        continue
                    pname = str(getattr(st, "name", "") or "").strip().lower()
                    if pname in _ROUTE_PARAM_NAMES:
                        has_req_param = True
                        break
            if in_class:
                is_cls_route = has_route_dec or (class_is_web.get(sc_id, False) and fname.lower() in _WEB_HTTP_METHOD_NAMES)
                if not is_cls_route:
                    continue
                sec_attrs = {_norm_dec_key(a) for a in attrs if _is_sec_trait(a)} | {_norm_dec_key(a) for a in class_sec_attrs.get(sc_id, set())}
                display_name = f"{class_names[sc_id]}.{fname}" if class_names[sc_id] else fname
                label_kind = "route"
            else:
                if not (has_route_dec or has_req_param):
                    continue
                sec_attrs = {_norm_dec_key(a) for a in attrs if _is_sec_trait(a)}
                display_name = fname
                label_kind = "func"
            funcs.append({
                "mid": mid,
                "name": fname,
                "display": display_name,
                "kind": label_kind,
                "cls_key": (fp, sc_id) if in_class else None,
                "bases": class_bases.get(sc_id, set()) if in_class else set(),
                "file": fp,
                "rel": rel,
                "dir": dpath,
                "attrs": sec_attrs,
                "has_route_dec": has_route_dec,
            })

    if len(funcs) < min_siblings + 1:
        return []

    by_class: dict[tuple[str, int], list[dict[str, Any]]] = {}
    by_file: dict[str, list[dict[str, Any]]] = {}
    by_base: dict[str, list[dict[str, Any]]] = {}
    by_dir: dict[str, list[dict[str, Any]]] = {}
    for f in funcs:
        if f["cls_key"] is not None:
            by_class.setdefault(f["cls_key"], []).append(f)
            for bname in f["bases"]:
                by_base.setdefault(bname, []).append(f)
        else:
            by_file.setdefault(f["file"], []).append(f)
        by_dir.setdefault(f["dir"], []).append(f)

    call_cache: dict[int, set[str]] = {}

    def _sec_calls(mid: int) -> set[str]:
        if mid not in call_cache:
            call_cache[mid] = {c for c in _collect_class_calls(loader, [mid]) if _is_sec_trait(c)}
        return call_cache[mid]

    out: list[dict[str, Any]] = []
    seen_targets: set[int] = set()
    for grp_kind, grp_map in (("class", by_class), ("file", by_file), ("base", by_base), ("dir", by_dir)):
        for gkey, members in sorted(grp_map.items()):
            if len(members) < min_siblings + 1:
                continue
            for tf in members:
                if tf["mid"] in seen_targets or not matches_target_file(tf["file"], targets_norm, root_dir):
                    continue
                if tf["name"].lower() in _PUBLIC_ROUTE_NAMES:
                    continue
                peers = [
                    p for p in members
                    if p["mid"] != tf["mid"]
                    and p["name"].lower() not in _PUBLIC_ROUTE_NAMES
                    and (grp_kind != "base" or p["cls_key"] != tf["cls_key"])
                ]
                if len(peers) < min_siblings:
                    continue
                thr = max(min_siblings, math.ceil(len(peers) * min_ratio))
                t_calls = _sec_calls(tf["mid"])
                attr_counts: dict[str, int] = {}
                call_counts: dict[str, int] = {}
                for p in peers:
                    for a in p["attrs"]:
                        if a not in tf["attrs"]:
                            attr_counts[a] = attr_counts.get(a, 0) + 1
                    for c in _sec_calls(p["mid"]):
                        if c not in t_calls:
                            call_counts[c] = call_counts.get(c, 0) + 1
                m_attrs = sorted((k for k, cnt in attr_counts.items() if cnt >= thr), key=lambda x: (-attr_counts[x], x))[:4]
                m_calls = sorted((k for k, cnt in call_counts.items() if cnt >= thr), key=lambda x: (-call_counts[x], x))[:4]
                if not (m_attrs or m_calls):
                    continue
                seen_targets.add(tf["mid"])
                label = tf["rel"] if grp_kind in ("file", "class") else (gkey if grp_kind == "base" else rel_path(gkey, root_dir))
                out.append({
                    "file": tf["rel"],
                    "target_class": f"<{tf['kind']}:{tf['display']}>",
                    "base_class": f"<peer_routes:{label}>",
                    "sibling_count": len(peers),
                    "sample_siblings": sorted(f"{p['rel']}:{p['display']}" for p in peers)[:4],
                    "missing_common_attrs": m_attrs,
                    "missing_common_methods": [],
                    "missing_common_calls": m_calls,
                    "has_security_trait": True,
                })
                if len(out) >= max_diffs:
                    return out
    return out


def extract_gir_sibling_parity(
    loader: Any,
    target_files: list[str] | None = None,
    *,
    root_dir: str = "",
    min_siblings: int = 2,
    min_ratio: float = 0.6,
    max_diffs: int = 10,
) -> list[dict[str, Any]]:
    """Detect missing common security attrs/decorators, methods, or calls across sibling classes."""
    targets_norm = {str(p).replace("\\", "/").lstrip("./") for p in (target_files or ()) if str(p).strip()}
    class_meta: dict[int, dict[str, Any]] = {}
    class_methods: dict[int, list[tuple[str, int]]] = {}
    method_attrs: dict[int, set[str]] = {}

    for unit_id in loader.get_all_unit_ids():
        fp = resolve_file_path(loader, unit_id)
        if is_test_file_path(fp, root_dir):
            continue
        sh = loader_get(loader, "get_unit_scope_hierarchy", unit_id, default=())
        if not sh:
            continue
        by_scope: dict[int, list[tuple[str, int]]] = {}
        for row in sh:
            sk = getattr(row, "scope_kind", None)
            if sk == LIAN_SYMBOL_KIND.METHOD_KIND:
                mid = int(row.stmt_id)
                by_scope.setdefault(int(row.scope_id), []).append((str(getattr(row, "name", "") or ""), mid))
                method_attrs[mid] = _split_attrs(getattr(row, "attrs", ""))
            elif sk == LIAN_SYMBOL_KIND.CLASS_KIND:
                cid = int(row.stmt_id)
                dpath = os.path.dirname(fp.replace("\\", "/"))
                class_meta[cid] = {
                    "name": str(getattr(row, "name", "") or ""),
                    "file": fp, "dir": dpath, "parent_dir": repo_parent_dir(dpath, root_dir),
                    "attrs": _split_attrs(getattr(row, "attrs", "")), "bases": set(),
                }
        for cid, mlist in by_scope.items():
            if cid in class_meta:
                class_methods[cid] = mlist

    persist_diffs = _extract_persistence_security_parity(loader, targets_norm, root_dir, min_siblings=min_siblings)
    route_diffs = _extract_function_route_parity(
        loader, targets_norm, root_dir, min_siblings=min_siblings, min_ratio=min_ratio, max_diffs=max_diffs,
    )
    if not class_meta:
        return (persist_diffs + route_diffs)[:max_diffs]

    groups: dict[str, tuple[str, list[int]]] = {}
    direct_parent_ids: dict[int, set[int]] = {}
    direct_child_ids: dict[int, set[int]] = {}
    tg_cache: dict[int, set[str]] = {}
    line_cache: dict[str, list[str]] = {}
    if hasattr(loader, "get_type_graph"):
        graph = getattr(loader_get(loader, "get_type_graph"), "graph", None)
        if graph is not None and graph.number_of_edges() > 0:
            for child_id, parent_id, data in graph.edges(data=True):
                cid = int(child_id)
                if cid not in class_meta:
                    continue
                if isinstance(parent_id, int) and parent_id in class_meta and parent_id != cid:
                    direct_parent_ids.setdefault(cid, set()).add(int(parent_id))
                    direct_child_ids.setdefault(int(parent_id), set()).add(cid)
                edge = data.get("weight") if isinstance(data, dict) else data
                pname = str(getattr(edge, "parent_name", "") or "").strip()
                if not pname or pname.startswith("%") or pname in _GENERIC_BASES:
                    continue
                class_meta[cid]["bases"].add(pname)
                if _SECURITY_PARITY_RE.search(pname):
                    class_meta[cid]["attrs"].add(pname)
                key = f"id:{parent_id}" if (isinstance(parent_id, int) and parent_id > 0) else f"name:{pname}"
                groups.setdefault(key, (pname, []))
                if cid not in groups[key][1]:
                    groups[key][1].append(cid)
    # Recover real base class names for classes whose type_graph edges were unresolved %vv* temps.
    for cid, meta in class_meta.items():
        if meta["bases"]:
            continue
        recovered = class_base_names(loader, cid, type_graph_cache=tg_cache, fp=meta["file"], line_cache=line_cache, transitive=False)
        for bname in recovered:
            if bname in _GENERIC_BASES:
                continue
            meta["bases"].add(bname)
            if _SECURITY_PARITY_RE.search(bname):
                meta["attrs"].add(bname)
            short_b = re.split(r"[.:\\]", bname)[-1]
            key = f"name:{short_b}"
            groups.setdefault(key, (short_b, []))
            if cid not in groups[key][1]:
                groups[key][1].append(cid)

    ancestors_ids: dict[int, set[int]] = {}
    ancestors_names: dict[int, set[str]] = {}
    descendants_ids: dict[int, set[int]] = {}

    def _collect_rel(start: int, adj_map: dict[int, set[int]]) -> set[int]:
        seen_r: set[int] = set()
        stack = list(adj_map.get(start, ()))
        while stack:
            cur = stack.pop()
            if cur == start or cur in seen_r:
                continue
            seen_r.add(cur)
            stack.extend(adj_map.get(cur, ()))
        return seen_r

    for cid in class_meta:
        aids = _collect_rel(cid, direct_parent_ids)
        ancestors_ids[cid] = aids
        anames = set(class_meta[cid]["bases"])
        for aid in aids:
            anames.add(class_meta[aid]["name"])
            anames.update(class_meta[aid]["bases"])
        ancestors_names[cid] = anames
        descendants_ids[cid] = _collect_rel(cid, direct_child_ids)

    by_dir: dict[str, list[int]] = {}
    by_pdir: dict[str, list[int]] = {}
    for cid, meta in class_meta.items():
        if meta["dir"]:
            by_dir.setdefault(meta["dir"], []).append(cid)
        if meta["parent_dir"]:
            by_pdir.setdefault(meta["parent_dir"], []).append(cid)
    for dpath, cids in by_dir.items():
        if len(cids) >= min_siblings + 1:
            groups[f"dir:{dpath}"] = (f"<dir:{rel_path(dpath, root_dir)}>", sorted(cids))
    for pdir, cids in by_pdir.items():
        if len(cids) >= min_siblings + 1:
            groups[f"pdir:{pdir}"] = (f"<parent_dir:{pdir}>", sorted(cids))

    sig_cache: dict[int, dict[str, set[str]]] = {}

    def _sig(cid: int) -> dict[str, set[str]]:
        if cid not in sig_cache:
            chain_ids = [cid, *sorted(ancestors_ids.get(cid, ()))]
            mnames: set[str] = set()
            attrs: set[str] = set()
            all_mids: list[int] = []
            for cur_id in chain_ids:
                own = class_methods.get(cur_id, [])
                mnames.update(
                    mn for mn, _ in own
                    if mn and not mn.startswith("%") and not (mn.startswith("__") and mn.endswith("__"))
                )
                attrs.update(class_meta[cur_id]["attrs"])
                for _mn, mid in own:
                    attrs.update(method_attrs.get(mid, ()))
                attrs.update(_collect_class_security_fields(loader, cur_id, own))
                all_mids.extend(m for _, m in own)
            sig_cache[cid] = {"attrs": attrs, "methods": mnames, "calls": _collect_class_calls(loader, all_mids)}
        return sig_cache[cid]

    def _missing(tset: set[str], ssets: list[set[str]], thr: int, *, sec_only: bool = False) -> list[str]:
        counts: dict[str, int] = {}
        for s in ssets:
            for item in s:
                if item not in tset and (not sec_only or _is_sec_trait(item)):
                    counts[item] = counts.get(item, 0) + 1
        return sorted((k for k, c in counts.items() if c >= thr), key=lambda x: (0 if _is_sec_trait(x) else 1, -counts[x], x))[:6]

    diffs: list[tuple[Any, dict[str, Any]]] = []
    seen_targets: set[tuple[int, str]] = set()
    matched_narrow_cids: set[int] = set()
    seen_payloads: set[tuple[int, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = set()
    ordered_keys = sorted(
        groups,
        key=lambda k: (2 if k.startswith("pdir:") else (1 if k.startswith("dir:") else 0), k),
    )
    for base_key in ordered_keys:
        base_name, members = groups[base_key]
        is_pdir = base_key.startswith("pdir:")
        is_dir = base_key.startswith(("dir:", "pdir:"))
        if len(members) < min_siblings + 1:
            continue
        for cid in sorted(members):
            meta = class_meta[cid]
            if not matches_target_file(meta["file"], targets_norm, root_dir) or (cid, base_name) in seen_targets:
                continue
            if is_pdir and cid in matched_narrow_cids:
                continue
            seen_targets.add((cid, base_name))
            anc_ids = ancestors_ids.get(cid, set())
            desc_ids = descendants_ids.get(cid, set())
            anc_names = ancestors_names.get(cid, set())
            sibs = [
                s for s in members
                if s != cid
                and s not in anc_ids
                and s not in desc_ids
                and class_meta[s]["name"] not in anc_names
                and meta["name"] not in ancestors_names.get(s, set())
            ]
            req_sibs = max(min_siblings, 3) if is_pdir else min_siblings
            if len(sibs) < req_sibs:
                continue
            thr = max(req_sibs, math.ceil(len(sibs) * min_ratio))
            tsig, ssigs = _sig(cid), [_sig(s) for s in sibs]
            m_attrs = _missing(tsig["attrs"], [s["attrs"] for s in ssigs], thr, sec_only=is_dir)
            m_meths = _missing(tsig["methods"], [s["methods"] for s in ssigs], thr, sec_only=is_dir)
            m_calls = _missing(tsig["calls"], [s["calls"] for s in ssigs], thr, sec_only=is_dir)
            if not (m_attrs or m_meths or m_calls):
                continue
            has_sec = any(_is_sec_trait(x) for x in (*m_attrs, *m_meths, *m_calls))
            if not has_sec:
                if len(sibs) < 3:
                    continue
                strong = max(3, math.ceil(len(sibs) * 0.8))
                m_attrs = _missing(tsig["attrs"], [s["attrs"] for s in ssigs], strong)
                m_meths = _missing(tsig["methods"], [s["methods"] for s in ssigs], strong)
                m_calls = _missing(tsig["calls"], [s["calls"] for s in ssigs], strong)
                if not (m_attrs or m_meths or m_calls):
                    continue
            if not is_pdir:
                matched_narrow_cids.add(cid)
            pkey = (cid, tuple(m_attrs), tuple(m_meths), tuple(m_calls))
            if pkey in seen_payloads:
                continue
            seen_payloads.add(pkey)
            diffs.append((
                (0 if has_sec else 1, 0 if not is_dir else 1, -len(m_attrs)),
                {
                    "file": rel_path(meta["file"], root_dir), "target_class": meta["name"],
                    "base_class": base_name, "sibling_count": len(sibs),
                    "sample_siblings": sorted(f"{rel_path(class_meta[s]['file'], root_dir)}:{class_meta[s]['name']}" for s in sibs)[:4],
                    "missing_common_attrs": m_attrs, "missing_common_methods": m_meths,
                    "missing_common_calls": m_calls, "has_security_trait": has_sec,
                },
            ))

    if targets_norm:
        with_classes = {m["file"] for m in class_meta.values()}
        seen_stubs: set[str] = set()
        for uid in loader.get_all_unit_ids():
            tfp = resolve_file_path(loader, uid)
            if not tfp or is_test_file_path(tfp, root_dir) or tfp in with_classes or tfp in seen_stubs or not matches_target_file(tfp, targets_norm, root_dir):
                continue
            seen_stubs.add(tfp)
            tdir = os.path.dirname(tfp.replace("\\", "/"))
            peers = by_dir.get(tdir, [])
            if len(peers) < min_siblings:
                continue
            thr = max(min_siblings, math.ceil(len(peers) * min_ratio))
            psigs = [_sig(s) for s in peers]
            m_attrs = _missing(set(), [s["attrs"] for s in psigs], thr, sec_only=True)
            m_meths = _missing(set(), [s["methods"] for s in psigs], thr, sec_only=True)
            m_calls = _missing(set(), [s["calls"] for s in psigs], thr, sec_only=True)
            if m_attrs or m_meths or m_calls:
                has_sec = any(_is_sec_trait(x) for x in (*m_attrs, *m_meths, *m_calls))
                diffs.append((
                    (0 if has_sec else 1, 1, -len(m_attrs)),
                    {
                        "file": rel_path(tfp, root_dir), "target_class": "<new_file>",
                        "base_class": f"<dir:{rel_path(tdir, root_dir)}>", "sibling_count": len(peers),
                        "sample_siblings": sorted(f"{rel_path(class_meta[s]['file'], root_dir)}:{class_meta[s]['name']}" for s in peers)[:4],
                        "missing_common_attrs": m_attrs, "missing_common_methods": m_meths,
                        "missing_common_calls": m_calls, "has_security_trait": has_sec,
                    },
                ))

    for pdiff in persist_diffs:
        diffs.append(((0, 0, -len(pdiff["missing_common_calls"])), pdiff))
    for rdiff in route_diffs:
        diffs.append(((0, 0, -(len(rdiff["missing_common_attrs"]) + len(rdiff["missing_common_calls"]))), rdiff))
    diffs.sort(key=lambda pair: (pair[0], pair[1]["file"], pair[1]["target_class"]))
    return [d for _s, d in diffs[:max_diffs]]
