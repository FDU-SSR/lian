"""YAML-backed multi-language sink table loader and unguarded sink scanner."""

from __future__ import annotations

from collections import deque
import functools
import os
import re
from typing import Any

import networkx as nx

from lian.config import config
from lian.taint.guard_analysis import (
    _AMBIGUOUS_RANK_SINKS,
    _AMBIGUOUS_SQL_METHODS,
    _CONF_RANK,
    _DESTRUCTIVE_FILE_SINKS,
    _DYN_STR_RE,
    _EXT_TO_LANG,
    _FIRST_ARG_LITERAL_SKIP_CALLS,
    _LOG_LINE_RE,
    _MODULE_LOADER_SINKS,
    _NON_SQL_LINE_RE,
    _RE2_SAFE_LANGS,
    _REGEX_SINK_LABELS,
    _SAFE_YAML_RE,
    _SKIP_LITERAL_CALLS,
    _SQL_FRAGMENT_RE,
    _TRUSTED_INFRA_PATH_RE,
    _VULN_RANK,
    _assess_confidence,
    _cached_scope_hierarchy,
    cached_stmt_source,
    extract_cfg_guards_for_stmt,
    format_guards_rel,
    is_ambiguous_sql_sink_valid,
    is_test_file_path,
    is_web_handler_method,
    loader_get,
    matches_target_file,
    rel_path,
    repo_parent_dir,
    resolve_file_path,
    safe_line,
    unit_has_db_context,
)
from lian.taint.redos_analysis import (
    _extract_arg_literal,
    _extract_first_arg_literal,
    _has_catastrophic_backtracking,
    _split_call_args,
    extract_unit_str_constants,
)
from lian.taint.rule_manager import RuleManager

def _yaml_fingerprint(default_settings: str, additional_settings: str) -> tuple[tuple[str, int, int], ...]:
    items: list[tuple[str, int, int]] = []
    for base in (default_settings or config.DEFAULT_SETTINGS, additional_settings):
        if not base:
            continue
        for fname in ("sink.yaml", "propagation.yaml"):
            fpath = os.path.join(base, fname)
            try:
                st = os.stat(fpath)
                items.append((os.path.abspath(fpath), st.st_mtime_ns, st.st_size))
            except OSError:
                items.append((os.path.abspath(fpath), -1, -1))
    return tuple(items)


@functools.lru_cache(maxsize=8)
def _load_sink_tables_cached(
    default_settings: str,
    additional_settings: str,
    _fp_key: tuple[tuple[str, int, int], ...],
) -> tuple[
    dict[str, dict[str, str]],
    dict[str, dict[str, str]],
    dict[str, dict[str, str]],
    dict[tuple[str, str], dict[str, list[str]]],
]:
    """Load sink rules once from Lian's multi-language YAML rules."""
    rm = RuleManager(
        default_settings=default_settings or config.DEFAULT_SETTINGS,
        additional_settings=additional_settings or None,
    )
    call_rules: dict[str, dict[str, str]] = {}
    obj_full_rules: dict[str, dict[str, str]] = {}
    obj_method_rules: dict[str, dict[str, str]] = {}
    rule_meta: dict[tuple[str, str], dict[str, list[str]]] = {}
    for rule in rm.all_sinks:
        name = str(getattr(rule, "name", "") or "").strip()
        vtype = str(getattr(rule, "vuln_type", "") or "").strip()
        lang = str(getattr(rule, "lang", "") or "").strip().lower()
        op = str(getattr(rule, "operation", "") or "").strip()
        if not name or not vtype or name == "sink" or vtype == "generic_sink":
            continue
        meta_entry = {
            "safe_if_const_args": list(getattr(rule, "safe_if_const_args", None) or ()),
            "safe_flags": list(getattr(rule, "safe_flags", None) or ()),
            "exclude_receivers": [str(x).lower() for x in (getattr(rule, "exclude_receivers", None) or ())],
        }
        if op in ("call_stmt", "new_object"):
            call_rules.setdefault(lang, {})[name] = vtype
            rule_meta[(lang, name)] = meta_entry
        elif op == "object_call_stmt":
            if name.startswith("%anyname."):
                short = name.split(".", 1)[1]
                obj_method_rules.setdefault(lang, {})[short] = vtype
                rule_meta[(lang, f"%anyname.{short}")] = meta_entry
            else:
                obj_full_rules.setdefault(lang, {})[name] = vtype
                rule_meta[(lang, name)] = meta_entry
    return call_rules, obj_full_rules, obj_method_rules, rule_meta


def _load_sink_tables(
    default_settings: str = "",
    additional_settings: str = "",
) -> tuple[
    dict[str, dict[str, str]],
    dict[str, dict[str, str]],
    dict[str, dict[str, str]],
    dict[tuple[str, str], dict[str, list[str]]],
]:
    return _load_sink_tables_cached(
        default_settings,
        additional_settings,
        _yaml_fingerprint(default_settings, additional_settings),
    )


def _unit_lang(loader: Any, unit_id: int, file_path: str) -> str:
    mod = loader_get(loader, "convert_module_id_to_module_info", unit_id)
    lang = str(getattr(mod, "lang", "") or "").strip().lower() if mod is not None else ""
    return lang or _EXT_TO_LANG.get(os.path.splitext(file_path)[1].lower(), "")


_ORM_SAFE_QUERY_RE = re.compile(
    r"^\s*(?:select|delete|update|insert)\s*\(|^[A-Za-z_][\w.]*\.(?:select|delete|update|insert)\s*\(",
    re.IGNORECASE,
)
_RAW_SQL_CALL_RE = re.compile(r"\b(?:RawSQL|text|literal_column|sqlalchemy\.text)\s*\(")
_SAFE_INTERNAL_REDIRECT_RE = re.compile(
    r"\b(?:url_for|cherrypy\.url|reverse|reverse_lazy)\s*\(\s*[rubRUB]{0,2}['\"][^'\"]+['\"]",
)
_EXT_TRUE_RE = re.compile(r"\b_external\s*=\s*True\b")


def is_safe_internal_redirect(code_text: str) -> bool:
    """Return True if a redirect target is built from an internal route helper with a constant route name."""
    if not code_text or _EXT_TRUE_RE.search(code_text):
        return False
    return bool(_SAFE_INTERNAL_REDIRECT_RE.search(code_text))


def _is_const_sql_call(
    code_line: str,
    short_name: str = "",
    arg_index: int = 0,
    const_map: dict[str, str] | None = None,
) -> bool:
    """Return True if a SQL execution call passes a pure constant SQL string (parameterized) or typed ORM builder."""
    if not code_line:
        return False
    fn_name = short_name
    args = _split_call_args(code_line, fn_name) if fn_name else []
    if not args:
        m_fn = re.search(r"\b([A-Za-z_]\w*)\s*\(", code_line)
        if m_fn:
            fn_name = m_fn.group(1)
            args = _split_call_args(code_line, fn_name)
    if not args or arg_index >= len(args):
        return False
    sql_arg = args[arg_index].strip()
    if not sql_arg:
        return False
    if _ORM_SAFE_QUERY_RE.match(sql_arg) and not _RAW_SQL_CALL_RE.search(sql_arg):
        return True
    is_lit, sql_body = _extract_arg_literal(code_line, fn_name, arg_index, const_map=const_map)
    if not is_lit:
        return False
    if re.search(r"""(?<!\\)\$[A-Za-z_]""", sql_body) or "#{" in sql_body:
        return False
    return bool(
        _SQL_FRAGMENT_RE.search(sql_body)
        or re.match(
            r"^\s*(?:SELECT\s+\d|SELECT\s+\w+\(|CREATE|DROP|ALTER|PRAGMA|BEGIN|COMMIT|ROLLBACK|WITH|REPLACE|UPSERT|MERGE|VACUUM|ATTACH|DETACH|SAVEPOINT|RELEASE|TRUNCATE|SET|SHOW|USE|VALUES)\b",
            sql_body,
            re.IGNORECASE,
        )
    )


_SHELL_TRUE_RE = re.compile(r"""\bshell\s*[:=]\s*[Tt]rue\b""")
_SHELL_INTERP_EXEC_RE = re.compile(
    r"""(?:^|[/\\'"\s])(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell|pwsh|python3?|perl|ruby|node)['"]?\s*,[^)\]]*['"](?:-[a-z]*[ce][a-z]*|/c)['"]""",
    re.IGNORECASE,
)


def has_shell_exec_risk(code_line: str) -> bool:
    """Return True if a call line enables shell=True or invokes an interpreter with -c/-e//c."""
    return bool(code_line and (_SHELL_TRUE_RE.search(code_line) or _SHELL_INTERP_EXEC_RE.search(code_line)))


def sink_short_names_for_lang(
    lang: str,
    default_settings: str = "",
    additional_settings: str = "",
) -> frozenset[str]:
    """Return unambiguous sink short names for a language derived from sink.yaml."""
    call_rules, obj_full_rules, obj_method_rules, _meta = _load_sink_tables(default_settings, additional_settings)
    lk = (lang or "").lower()
    names: set[str] = set()
    for name in (call_rules.get(lk) or ()):
        names.add(name.rsplit(".", 1)[-1])
    for name in (obj_full_rules.get(lk) or ()):
        names.add(name.rsplit(".", 1)[-1])
    for name in (obj_method_rules.get(lk) or ()):
        names.add(name.rsplit(".", 1)[-1])
    names.difference_update(_AMBIGUOUS_RANK_SINKS)
    return frozenset(n for n in names if n)



def _has_bounded_second_positional_arg(code_line: str, short_name: str) -> bool:
    """Return True if call passes a non-zero, non-None 2nd positional arg (e.g. decompress(data, limit))."""
    args = _split_call_args(code_line, short_name)
    if len(args) < 2:
        return False
    second = args[1].strip()
    if not second or "=" in second:
        return False
    if second in ("None", "0", "-1", "null", "nil", "false", "False"):
        return False
    return True


def match_safe_flag(code_line: str, safe_flags: list[str], *, allow_nofollow: bool = True) -> str:
    if not code_line or not safe_flags:
        return ""
    for flag in safe_flags:
        if flag == "shell=False":
            if has_shell_exec_risk(code_line):
                continue
            if re.search(r"""\bshell\s*=\s*False\b|\(\s*\[['"][^'"]+['"][^\]]*\]\s*(?:,[^)]*)?\)""", code_line):
                return flag
        elif flag == "O_NOFOLLOW" and not allow_nofollow:
            continue
        elif flag == "max_length":
            if re.search(r"\bmax_length\s*=", code_line) or _has_bounded_second_positional_arg(code_line, "decompress"):
                return flag
        else:
            s = str(flag)
            if not s:
                continue
            pre = r"\b" if (s[0].isalnum() or s[0] == "_") else ""
            post = r"\b" if (s[-1].isalnum() or s[-1] == "_") else ""
            if "=" in s:
                body = r"\s*=\s*".join(re.escape(part.strip()) for part in s.split("="))
            else:
                body = re.escape(s)
            if re.search(rf"{pre}{body}{post}", code_line):
                return flag
    return ""


def _stmt_call_span(
    code_line: str,
    stmt: Any,
    *,
    fp: str = "",
    line_cache: dict[str, list[str]] | None = None,
) -> str:
    """Slice a single-line statement to its exact GIR column span using the RAW unstripped line."""
    if not code_line or stmt is None:
        return code_line
    sr, er = getattr(stmt, "start_row", None), getattr(stmt, "end_row", None)
    sc, ec = getattr(stmt, "start_col", None), getattr(stmt, "end_col", None)
    if (
        isinstance(sr, (int, float))
        and isinstance(er, (int, float))
        and isinstance(sc, (int, float))
        and isinstance(ec, (int, float))
        and int(sr) == int(er)
        and "\n" not in code_line
    ):
        raw_line = code_line
        if fp and line_cache is not None and fp in line_cache:
            lines = line_cache[fp]
            idx = int(sr)
            if 0 <= idx < len(lines):
                raw_line = lines[idx]
        if 0 <= int(sc) < int(ec) <= len(raw_line):
            return raw_line[int(sc):int(ec)]
    return code_line


def _classify_sink_stmt(
    stmt: Any,
    code_line: str,
    *,
    lang: str = "python",
    has_db_context: bool = False,
    sink_tables: tuple[Any, ...] | None = None,
    const_map: dict[str, str] | None = None,
    fp: str = "",
    line_cache: dict[str, list[str]] | None = None,
) -> tuple[str, str, dict[str, list[str]]] | None:
    tables = sink_tables if sink_tables is not None else _load_sink_tables()
    call_map, obj_full_map, obj_method_map, rule_meta = tables[0], tables[1], tables[2], tables[3]
    lang_key = lang.lower()
    calls = call_map.get(lang_key) or {}
    obj_full = obj_full_map.get(lang_key) or {}
    obj_methods = obj_method_map.get(lang_key) or {}

    op = str(getattr(stmt, "operation", "") or "")
    if op in ("call_stmt", "object_call_stmt", "new_object"):
        raw_name = str(getattr(stmt, "name", "") or getattr(stmt, "data_type", "") or "").strip()
        recv = str(getattr(stmt, "receiver", "") or "").strip()
        if not raw_name:
            return None
        meta_key = (lang_key, raw_name)
        if op in ("call_stmt", "new_object"):
            vtype = calls.get(raw_name) or obj_full.get(raw_name)
            label = raw_name
        else:
            full = f"{recv}.{raw_name}" if recv else raw_name
            vtype = obj_full.get(full) or obj_methods.get(raw_name)
            meta_key = (lang_key, full) if full in obj_full else (lang_key, f"%anyname.{raw_name}")
            label = full
            if not vtype and recv.startswith("%") and code_line:
                for cand_name, cand_vtype in obj_full.items():
                    if cand_name.endswith("." + raw_name):
                        ns = cand_name.rsplit(".", 1)[0]
                        if re.search(rf"\b(?:{re.escape(cand_name)}|{re.escape(ns)}::{re.escape(raw_name)})\s*\(", code_line):
                            vtype, label = cand_vtype, cand_name
                            meta_key = (lang_key, cand_name)
                            break
            if label == full:
                if recv == "%this":
                    label = f"self.{raw_name}"
                elif recv.startswith("%"):
                    m = re.search(rf"([A-Za-z_][\w.]*)\.{re.escape(raw_name)}\s*\(", code_line) if code_line else None
                    label = f"{m.group(1)}.{raw_name}" if m else f".{raw_name}"
            meta = rule_meta.get(meta_key) or {}
            excluded = meta.get("exclude_receivers") or ()
            if excluded:
                recv_root = label.split(".")[0].lower()
                if recv_root in excluded or recv.lower() in excluded:
                    return None
                if code_line and any(re.search(rf"\b{re.escape(ex)}\.{re.escape(raw_name)}\s*\(", code_line, re.IGNORECASE) for ex in excluded):
                    return None
            if vtype == "sql_injection" and raw_name in _AMBIGUOUS_SQL_METHODS and full not in obj_full:
                if not is_ambiguous_sql_sink_valid(raw_name, recv, code_line, has_db_context):
                    return None
        if not vtype:
            return None
        meta = rule_meta.get(meta_key) or {}
        if label == "yaml.load" and _SAFE_YAML_RE.search(code_line):
            return None
        call_span = _stmt_call_span(code_line, stmt, fp=fp, line_cache=line_cache)
        short_fn = label.rsplit(".", 1)[-1]
        if vtype == "sql_injection" and meta.get("safe_if_const_args"):
            carg_idx = 0
            for carg in meta.get("safe_if_const_args") or ():
                m_idx = re.fullmatch(r"%arg(\d+)", str(carg).strip())
                if m_idx:
                    carg_idx = int(m_idx.group(1))
                    break
            if _is_const_sql_call(call_span, short_name=short_fn, arg_index=carg_idx, const_map=const_map):
                return None
        if vtype == "open_redirect" and meta.get("safe_if_const_args"):
            if is_safe_internal_redirect(call_span):
                return None
            for carg in meta.get("safe_if_const_args") or ():
                m_idx = re.fullmatch(r"%arg(\d+)", str(carg).strip())
                if m_idx:
                    is_lit, _ = _extract_arg_literal(call_span, short_fn, int(m_idx.group(1)), const_map=const_map)
                    if is_lit:
                        return None
        if vtype == "command_injection" and meta.get("safe_if_const_args") and not has_shell_exec_risk(call_span):
            all_const = True
            for carg in meta.get("safe_if_const_args") or ():
                m_idx = re.fullmatch(r"%arg(\d+)", str(carg).strip())
                if m_idx:
                    is_lit, _ = _extract_arg_literal(call_span, short_fn, int(m_idx.group(1)), const_map=const_map)
                    if not is_lit:
                        all_const = False
                        break
                else:
                    all_const = False
            if all_const:
                return None
        if vtype == "untrusted_cwd" and code_line and _LOG_LINE_RE.search(code_line):
            return None
        if vtype == "command_injection" and raw_name == "exec" and code_line and re.search(r"/[^/\s]+/[gimsuy]*\.exec\s*\(", code_line):
            return None
        if vtype == "resource_exhaustion" and (label in _REGEX_SINK_LABELS or raw_name in _REGEX_SINK_LABELS):
            is_lit, lit_pat = _extract_first_arg_literal(call_span, short_fn, const_map=const_map)
            if is_lit:
                if lang_key in _RE2_SAFE_LANGS:
                    return None
                if _has_catastrophic_backtracking(lit_pat):
                    meta = {**meta, "redos_literal": True}
                    return vtype, label, meta
                return None
        if label in _FIRST_ARG_LITERAL_SKIP_CALLS:
            is_lit, _ = _extract_first_arg_literal(code_line, label.rsplit(".", 1)[-1], const_map=const_map)
            if is_lit:
                return None
        elif label in _SKIP_LITERAL_CALLS and re.search(
            rf"\b{re.escape(label.rsplit('.', 1)[-1])}\(\s*['\"][^'\"]*['\"]\s*\)", code_line
        ):
            return None
        return vtype, label, meta
    if op in ("assign_stmt", "return_stmt") and code_line and has_db_context:
        if _SQL_FRAGMENT_RE.search(code_line) and _DYN_STR_RE.search(code_line):
            stripped = code_line.lstrip()
            if (
                not stripped.startswith(("#", "//", "/*", "*", '"', "'"))
                and not _LOG_LINE_RE.search(code_line)
                and not _NON_SQL_LINE_RE.search(code_line)
                and not _is_const_sql_call(code_line, const_map=const_map)
            ):
                return "sql_injection", "dynamic_sql_fragment", {}
    return None


def extract_unguarded_sinks(
    loader: Any,
    target_files: list[str] | None = None,
    *,
    root_dir: str = "",
    max_sinks: int = 15,
    default_settings: str = "",
    additional_settings: str = "",
) -> list[dict[str, Any]]:
    """List sensitive operations & dynamic SQL fragments in target_files using sink.yaml."""
    targets_norm = {str(p).replace("\\", "/").lstrip("./") for p in (target_files or ()) if str(p).strip()}
    sink_tables = _load_sink_tables(default_settings, additional_settings)
    raw_hits: list[dict[str, Any]] = []
    seen_pos: set[tuple[str, int | None, str]] = set()
    line_cache: dict[str, list[str]] = {}
    dom_cache: dict[int, tuple[nx.DiGraph, dict[int, int]] | None] = {}
    callee_guard_cache: dict[int, str] = {}
    web_cache: dict[int, bool] = {}
    sh_cache: dict[int, tuple[Any, ...]] = {}
    tg_cache: dict[int, set[str]] = {}
    unit_db: dict[str, bool] = {}
    unit_consts_cache: dict[str, dict[str, str]] = {}
    imp_map: dict[int, list[int]] = {}
    imp_deps = loader_get(loader, "get_import_deps")
    if imp_deps is not None:
        for u, v in imp_deps.edges():
            imp_map.setdefault(int(u), []).append(int(v))

    def _get_unit_consts(path: str) -> dict[str, str]:
        if path not in unit_consts_cache:
            unit_consts_cache[path] = extract_unit_str_constants(path, line_cache)
        return unit_consts_cache[path]

    def _imported_consts_for_unit(uid: int) -> dict[str, str]:
        if uid not in imp_map:
            return {}
        seen_uids = {uid}
        q: deque[tuple[int, int]] = deque((dep, 1) for dep in imp_map[uid])
        ordered_deps: list[int] = []
        while q and len(ordered_deps) < 25:
            cur, depth = q.popleft()
            if cur in seen_uids:
                continue
            seen_uids.add(cur)
            ordered_deps.append(cur)
            if depth < 2:
                for nxt in imp_map.get(cur, ()):
                    if nxt not in seen_uids:
                        q.append((nxt, depth + 1))
        merged: dict[str, str] = {}
        for dep_uid in reversed(ordered_deps):
            dep_fp = resolve_file_path(loader, dep_uid)
            if dep_fp:
                merged.update(_get_unit_consts(dep_fp))
        return merged

    for unit_id in loader.get_all_unit_ids():
        fp = resolve_file_path(loader, unit_id)
        if not fp or not matches_target_file(fp, targets_norm, root_dir):
            continue
        rel = rel_path(fp, root_dir)
        lang = _unit_lang(loader, unit_id, fp)
        mids = list(loader_get(loader, "convert_unit_id_to_method_ids", unit_id, default=()))
        has_db_ctx = unit_has_db_context(loader, unit_id, fp, unit_db, line_cache=line_cache)
        imported_consts = _imported_consts_for_unit(int(unit_id))
        const_map = (
            extract_unit_str_constants(fp, line_cache, base_consts=imported_consts)
            if imported_consts
            else _get_unit_consts(fp)
        )
        for mid in mids:
            mname = str(loader_get(loader, "convert_method_id_to_method_name", int(mid), default=""))
            if mname.startswith("%") and not mname.startswith("%mm") and mname not in ("%unit_init", "%class_sinit"):
                continue
            display_mname = "<module>" if mname == "%unit_init" else ("<class>" if mname == "%class_sinit" else ("<lambda>" if mname.startswith("%mm") else mname))
            is_web = is_web_handler_method(
                loader, int(mid), cache=web_cache, sh_cache=sh_cache, line_cache=line_cache, type_graph_cache=tg_cache,
            )
            sids = list(loader_get(loader, "convert_method_id_to_stmt_ids", int(mid), default=()))
            for sid in sids:
                stmt = loader.get_stmt_gir(int(sid))
                if stmt is None:
                    continue
                ln = safe_line(stmt)
                code = cached_stmt_source(fp, stmt, line_cache)
                classified = _classify_sink_stmt(
                    stmt, code, lang=lang, has_db_context=has_db_ctx, sink_tables=sink_tables,
                    const_map=const_map, fp=fp, line_cache=line_cache,
                )
                if classified is None:
                    continue
                vtype, label, meta = classified
                pos = (rel, ln, label)
                if pos in seen_pos:
                    continue
                seen_pos.add(pos)
                guards_out = format_guards_rel(
                    loader,
                    extract_cfg_guards_for_stmt(
                        loader,
                        int(sid),
                        dom_cache=dom_cache,
                        line_cache=line_cache,
                        callee_guard_cache=callee_guard_cache,
                        sh_cache=sh_cache,
                        vuln_type=vtype,
                    ),
                    root_dir,
                )
                inline_flag = match_safe_flag(code, meta.get("safe_flags") or [], allow_nofollow=True)
                if inline_flag:
                    guards_out.append({
                        "file": rel,
                        "line": ln,
                        "kind": "inline_safe_flag",
                        "branch": "call",
                        "is_security_guard": True,
                        "code": inline_flag,
                    })
                is_redos_lit = bool(meta.get("redos_literal"))
                confidence = _assess_confidence(
                    vuln_type=vtype,
                    sink_label=label,
                    code_text=code,
                    is_web_handler=is_web,
                    redos_literal=is_redos_lit,
                )
                hit: dict[str, Any] = {
                    "vuln_type": vtype, "file": rel, "line": ln, "method": display_mname,
                    "call": label, "code": code[:160], "guards_on_path": guards_out,
                    "unguarded": not any(g["is_security_guard"] for g in guards_out),
                    "confidence": confidence,
                }
                if is_redos_lit:
                    hit["reason"] = "redos_literal"
                raw_hits.append(hit)
    raw_hits.sort(
        key=lambda h: (
            not h["unguarded"],
            _CONF_RANK.get(h.get("confidence", "medium"), 1),
            5 if h["call"] == "os.path.join" else _VULN_RANK.get(h["vuln_type"], 9),
            h["file"],
            h["line"] or 0,
        )
    )
    return raw_hits if max_sinks <= 0 else raw_hits[:max_sinks]
