"""Pure-GIR sibling class and persistence security-parity analysis for agent queries."""

from __future__ import annotations

import math
import os
import re
from typing import Any

from lian.config.constants import LIAN_SYMBOL_KIND
from lian.taint.guard_analysis import (
    is_test_file_path,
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
    r"(auth|login|perm|admin|staff|csrf|role|policy|valid|check|verify|"
    r"sanitiz|escap|quote|safe|guard|allow|forbid|deny|throttle|limit|rate|"
    r"acl|chown|chmod|umask|owner|token|secret|secur|protect|priv|access|restrict|expose|"
    r"max_length|min_length|validator|header|xframe|frame|csp|cors|origin|cookie|samesite|httponly)",
    re.IGNORECASE,
)
_DECORATOR_SEC_RE = re.compile(
    r"(\.tools\.|required|controller|permission|auth|login|csrf|secure|header|limit|throttle)",
    re.IGNORECASE,
)
_PERSIST_CREATE_CALLS = frozenset({
    "_setObject", "setObject", "makedirs", "mkdir", "mkstemp", "mkdtemp",
    "write_bytes", "write_text",
})
_PERSIST_HARDEN_CALLS = frozenset({
    "manage_permission", "chmod", "chown", "umask", "set_acl", "authorize", "check_permission",
})


def _is_sec_trait(name: str) -> bool:
    low = str(name or "").strip().lower()
    if low in ("clean", "clean_fields", "to_python", "dispatch") or low.startswith("_check_db_"):
        return False
    return bool(_SECURITY_PARITY_RE.search(name) or _DECORATOR_SEC_RE.search(name))


def _split_attrs(raw_attrs: Any) -> set[str]:
    if not raw_attrs:
        return set()
    if isinstance(raw_attrs, (list, tuple, set, frozenset)):
        items = [str(x).strip() for x in raw_attrs]
    else:
        text = str(raw_attrs).strip().strip("[]()")
        items = []
        buf: list[str] = []
        depth = 0
        for ch in text:
            if ch in "([":
                depth += 1
            elif ch in ")]" and depth > 0:
                depth -= 1
            if ch == ";" or (ch == "," and depth == 0):
                items.append("".join(buf).strip().strip("'\""))
                buf = []
            else:
                buf.append(ch)
        items.append("".join(buf).strip().strip("'\""))
    return {it for it in items if it and it.lower() not in _BOILERPLATE_ATTRS}


def _collect_class_calls(loader: Any, method_ids: list[int]) -> set[str]:
    calls: set[str] = set()
    for mid in method_ids:
        try:
            internal = loader.get_method_internal_callees(mid) or ()
        except Exception:
            internal = ()
        for item in internal:
            sid = getattr(item, "stmt_id", None)
            stmt = loader.get_stmt_gir(int(sid)) if sid is not None else None
            short = str(getattr(stmt, "name", "") or "").strip().rsplit(".", 1)[-1] if stmt is not None else ""
            if short and short not in _GENERIC_CALL_NOISE and not short.startswith("%") and not (short.startswith("__") and short.endswith("__")):
                calls.add(short)
        try:
            sites = loader.get_call_sites_by_caller_in_p3(mid) or ()
        except Exception:
            sites = ()
        for _caller_id, _stmt_id, callee_id in sites:
            short = str(loader.convert_method_id_to_method_name(callee_id) or "").strip().rsplit(".", 1)[-1]
            if short and short not in _GENERIC_CALL_NOISE and not short.startswith("%") and not (short.startswith("__") and short.endswith("__")):
                calls.add(short)
    return calls


def _collect_class_security_fields(loader: Any, class_id: int, method_list: list[tuple[str, int]]) -> set[str]:
    sec_fields: set[str] = set()
    try:
        field_ids = loader.convert_class_id_to_field_ids(class_id) or ()
    except Exception:
        field_ids = ()
    for fid in field_ids:
        stmt = loader.get_stmt_gir(int(fid))
        fname = str(getattr(stmt, "name", "") or "").strip() if stmt is not None else ""
        if fname and _SECURITY_PARITY_RE.search(fname):
            sec_fields.add(fname)
    for mname, mid in method_list:
        if mname != "%class_sinit":
            continue
        try:
            sids = loader.convert_method_id_to_stmt_ids(mid) or ()
        except Exception:
            sids = ()
        for sid in sids:
            stmt = loader.get_stmt_gir(int(sid))
            if stmt is None:
                continue
            op = str(getattr(stmt, "operation", "") or "")
            if op not in ("field_write", "assign_stmt"):
                continue
            fname = str(getattr(stmt, "field", None) or getattr(stmt, "target", None) or "").strip()
            if fname and _SECURITY_PARITY_RE.search(fname):
                sec_fields.add(fname)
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
    unit_info: list[tuple[str, str, str, str, set[str], set[str]]] = []
    for unit_id, fp, dpath, pdir in all_units:
        if dpath not in target_dirs and (not pdir or pdir not in target_pdirs):
            continue
        create_calls: set[str] = set()
        harden_calls: set[str] = set()
        try:
            mids = list(loader.convert_unit_id_to_method_ids(unit_id) or ())
        except Exception:
            mids = []
        for mid in mids:
            try:
                sids = list(loader.convert_method_id_to_stmt_ids(int(mid)) or ())
            except Exception:
                sids = []
            for sid in sids:
                stmt = loader.get_stmt_gir(int(sid))
                if stmt is None or str(getattr(stmt, "operation", "") or "") not in ("call_stmt", "object_call_stmt"):
                    continue
                short = str(getattr(stmt, "name", "") or "").strip().rsplit(".", 1)[-1]
                if short in _PERSIST_CREATE_CALLS:
                    create_calls.add(short)
                elif short in _PERSIST_HARDEN_CALLS:
                    harden_calls.add(short)
        if create_calls or harden_calls:
            dpath = os.path.dirname(fp.replace("\\", "/"))
            unit_info.append((fp, rel_path(fp, root_dir), dpath, repo_parent_dir(dpath, root_dir), create_calls, harden_calls))

    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for fp, rel, dpath, pdir, t_create, t_harden in unit_info:
        if not t_create or not matches_target_file(fp, targets_norm, root_dir):
            continue
        req_sibs = max(1, int(min_siblings))
        by_shared_missing: dict[tuple[str, str], list[str]] = {}
        for _ofp, orel, odpath, opdir, o_create, o_harden in unit_info:
            if orel == rel or not o_harden:
                continue
            if odpath != dpath and (not pdir or opdir != pdir):
                continue
            shared = sorted(t_create & o_create)
            missing = sorted(o_harden - t_harden)
            if not shared or not missing:
                continue
            for sh_call in shared[:2]:
                for ms_call in missing[:4]:
                    by_shared_missing.setdefault((sh_call, ms_call), []).append(orel)
        for (sh_call, ms_call), peers in sorted(by_shared_missing.items()):
            uniq_peers = sorted(set(peers))
            if len(uniq_peers) < req_sibs:
                continue
            key = (rel, sh_call, ms_call)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "file": rel, "target_class": "<persistence>", "base_class": f"<shared_call:{sh_call}>",
                "sibling_count": len(uniq_peers), "sample_siblings": uniq_peers[:4],
                "missing_common_attrs": [], "missing_common_methods": [],
                "missing_common_calls": [ms_call], "has_security_trait": True,
            })
            if len(out) >= max_diffs:
                return out
    return out


_ROUTE_DECORATOR_RE = re.compile(
    r"(?:^|\.)(?:route|get|post|put|patch|delete|api_view|endpoint|handler|view)$",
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
    """Detect missing security decorators or checks across sibling module-level route handlers."""
    funcs: list[dict[str, Any]] = []
    for unit_id in loader.get_all_unit_ids():
        fp = resolve_file_path(loader, unit_id)
        if not fp or is_test_file_path(fp, root_dir):
            continue
        try:
            sh = loader.get_unit_scope_hierarchy(unit_id)
        except Exception:
            sh = None
        if not sh:
            continue
        unit_classes = {int(r.stmt_id) for r in sh if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND}
        rel = rel_path(fp, root_dir)
        dpath = os.path.dirname(fp.replace("\\", "/"))
        for row in sh:
            if getattr(row, "scope_kind", None) != LIAN_SYMBOL_KIND.METHOD_KIND:
                continue
            sc_id = int(getattr(row, "scope_id", -1))
            if sc_id in unit_classes:
                continue
            mid = int(row.stmt_id)
            fname = str(getattr(row, "name", "") or "").strip()
            if not fname or fname.startswith("%") or fname.startswith("_"):
                continue
            attrs = _split_attrs(getattr(row, "attrs", ""))
            has_route_dec = any(_ROUTE_DECORATOR_RE.search(a.split("(", 1)[0].split(":", 1)[0].strip()) for a in attrs)
            has_req_param = False
            try:
                sids = list(loader.convert_method_id_to_stmt_ids(mid) or ())
            except Exception:
                sids = []
            for sid in sids[:12]:
                st = loader.get_stmt_gir(int(sid))
                if st is None or str(getattr(st, "operation", "") or "") != "parameter_decl":
                    continue
                pname = str(getattr(st, "name", "") or "").strip().lower()
                if pname in _ROUTE_PARAM_NAMES:
                    has_req_param = True
                    break
            if not (has_route_dec or has_req_param):
                continue
            funcs.append({
                "mid": mid,
                "name": fname,
                "file": fp,
                "rel": rel,
                "dir": dpath,
                "attrs": {a for a in attrs if _is_sec_trait(a)},
                "has_route_dec": has_route_dec,
            })

    if len(funcs) < min_siblings + 1:
        return []

    by_file: dict[str, list[dict[str, Any]]] = {}
    by_dir: dict[str, list[dict[str, Any]]] = {}
    for f in funcs:
        by_file.setdefault(f["file"], []).append(f)
        by_dir.setdefault(f["dir"], []).append(f)

    call_cache: dict[int, set[str]] = {}

    def _sec_calls(mid: int) -> set[str]:
        if mid not in call_cache:
            call_cache[mid] = {c for c in _collect_class_calls(loader, [mid]) if _is_sec_trait(c)}
        return call_cache[mid]

    out: list[dict[str, Any]] = []
    seen_targets: set[int] = set()
    for grp_kind, grp_map in (("file", by_file), ("dir", by_dir)):
        for gkey, members in sorted(grp_map.items()):
            if len(members) < min_siblings + 1:
                continue
            for tf in members:
                if tf["mid"] in seen_targets or not matches_target_file(tf["file"], targets_norm, root_dir):
                    continue
                if tf["name"].lower() in _PUBLIC_ROUTE_NAMES:
                    continue
                peers = [p for p in members if p["mid"] != tf["mid"] and p["name"].lower() not in _PUBLIC_ROUTE_NAMES]
                if len(peers) < min_siblings:
                    continue
                seen_targets.add(tf["mid"])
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
                label = tf["rel"] if grp_kind == "file" else rel_path(gkey, root_dir)
                out.append({
                    "file": tf["rel"],
                    "target_class": f"<func:{tf['name']}>",
                    "base_class": f"<peer_routes:{label}>",
                    "sibling_count": len(peers),
                    "sample_siblings": sorted(f"{p['rel']}:{p['name']}" for p in peers)[:4],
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
        try:
            sh = loader.get_unit_scope_hierarchy(unit_id)
        except Exception:
            sh = None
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
    route_diffs = _extract_function_route_parity(loader, targets_norm, root_dir)
    if not class_meta:
        return (persist_diffs + route_diffs)[:max_diffs]

    groups: dict[str, tuple[str, list[int]]] = {}
    direct_parent_ids: dict[int, set[int]] = {}
    direct_child_ids: dict[int, set[int]] = {}
    if hasattr(loader, "get_type_graph"):
        try:
            graph = getattr(loader.get_type_graph(), "graph", None)
        except Exception:
            graph = None
        if graph is not None and graph.number_of_edges() > 0:
            for child_id, parent_id, data in graph.edges(data=True):
                cid = int(child_id)
                if cid not in class_meta:
                    continue
                edge = data.get("weight") if isinstance(data, dict) else data
                pname = str(getattr(edge, "parent_name", "") or "").strip()
                if pname in _GENERIC_BASES:
                    continue
                class_meta[cid]["bases"].add(pname)
                if isinstance(parent_id, int) and parent_id in class_meta and parent_id != cid:
                    direct_parent_ids.setdefault(cid, set()).add(int(parent_id))
                    direct_child_ids.setdefault(int(parent_id), set()).add(cid)
                if _SECURITY_PARITY_RE.search(pname):
                    class_meta[cid]["attrs"].add(pname)
                key = f"id:{parent_id}" if (isinstance(parent_id, int) and parent_id > 0) else f"name:{pname}"
                groups.setdefault(key, (pname, []))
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
            if not is_pdir:
                matched_narrow_cids.add(cid)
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
                m_meths = _missing(tsig["methods"], [s["methods"] for s in ssigs], strong)
                m_calls = _missing(tsig["calls"], [s["calls"] for s in ssigs], strong)
                if not (m_attrs or m_meths or m_calls):
                    continue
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
