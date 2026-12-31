"""Core CFG dominator guard analysis and unguarded sensitive-operation scanning."""

from __future__ import annotations

import functools
import keyword
import math
import os
import re
from collections import deque
from typing import Any

import networkx as nx

from lian.config import config
from lian.config.constants import CONTROL_FLOW_KIND, LIAN_SYMBOL_KIND
from lian.taint.rule_manager import RuleManager
from lian.util.readable_gir import get_gir_str

_VIRTUAL_ENTRY = -999999
TEST_DIR_NAMES = frozenset({"test", "tests", "testing", "testsuite", "test_suite"})
_TEST_BASENAMES = frozenset({"conftest.py", "test.py", "tests.py"})
_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".php": "php",
    ".rb": "ruby",
    ".rs": "rust",
    ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
}
_SKIP_LITERAL_CALLS = frozenset({
    "open", "io.open", "codecs.open", "os.path.join", "Environment", "urllib.parse.urljoin",
})
_FIRST_ARG_LITERAL_SKIP_CALLS = frozenset({"open", "io.open", "codecs.open", "Environment"})
_REGEX_SINK_LABELS = frozenset({
    "re.compile", "re.match", "re.search", "re.fullmatch", "re.sub", "re.findall",
    "RegExp", "regexp.Compile", "regexp.MustCompile",
    "preg_match", "preg_match_all", "preg_replace", "Regexp.new", "Regex.new",
})
_RE2_SAFE_LANGS = frozenset({"go", "rust"})
_CONF_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
_HIGH_IMPACT_FLOW_VTYPES = frozenset({
    "code_injection", "command_injection", "sql_injection", "insecure_deserialization",
    "xxe", "ssrf", "xss", "open_redirect",
})
_HIGH_IMPACT_SINK_VTYPES = frozenset({
    "code_injection", "command_injection", "sql_injection", "insecure_deserialization", "xxe",
})
_DESTRUCTIVE_FILE_SINKS = frozenset({
    "rmtree", "unlink", "remove", "rename", "replace", "rmdir", "extract", "extractall",
    "unpack_archive", "rm", "rmSync", "unlinkSync", "Remove", "RemoveAll", "remove_file",
    "remove_dir_all", "rm_rf", "rm_r", "delete",
})
_READ_OPEN_SINKS = frozenset({
    "open", "io.open", "codecs.open", "File.open", "os.Open",
    "fs.readFile", "fs.readFileSync", "fopen", "File.read",
})
_WEB_ROUTE_DEC_RE = re.compile(
    r"(?:^|\.)(?:route|expose|get|post|put|patch|delete|api_view|endpoint|handler|view|action|controller|middleware|app_route)\b",
    re.IGNORECASE,
)
_WEB_PARAM_NAMES = frozenset({"request", "req", "http_request", "environ", "ctx"})
_TRUSTED_INFRA_PATH_RE = re.compile(
    r"\b(?:cert_?file|cert_?filename|tmp_cert_?file|key_?file|key_?filename|tmp_key_?file|"
    r"ca_?file|ca_?certs?|cacert|pem_?file|crt_?file|"
    r"config_?file|config_?filename|cfg_?file|ini_?file|settings_?file|schema_?file|"
    r"log_?file|pid_?file|lock_?file|truststore|keystore)\b",
    re.IGNORECASE,
)
_MODULE_LOADER_SINKS = frozenset({"import_module", "importlib.import_module", "__import__"})
_NON_WEB_PARAM_DEFAULT_RE_CACHE: dict[str, re.Pattern[str]] = {}
_INLINE_WEB_SOURCE_RE = re.compile(
    r"\b(?:request|req|REQUEST)\.(?:args|form|GET|POST|json|data|body|query|params|"
    r"headers|cookies|files|path|url|META|match_info|rel_url|values)\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"
)
_AMBIGUOUS_RANK_SINKS = frozenset({
    "sink", "execute", "executemany", "raw", "extra", "where", "order",
    "match", "search", "sub", "fullmatch", "findall", "compile",
    "open", "read", "write", "copy", "replace", "remove", "delete", "rename",
    "get", "post", "put", "patch", "head", "request", "new",
    "prepare", "query", "all", "each", "send", "call", "run",
})
_STR_PREFIX_RE = re.compile(r"^(?:rb|br|RB|BR|[rubRUB])(?=['\"])")
_PHP_DELIM_RE = re.compile(r"^([/#~@!%])(.*)\1[imsxADSUXJu]*$", re.DOTALL)
_JS_REGEX_LIT_RE = re.compile(r"^/(.*)/[dgimsuvy]*$", re.DOTALL)
_SQL_FRAGMENT_RE = re.compile(
    r"\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|EXPLAIN\s*\()",
    re.IGNORECASE,
)
_AMBIGUOUS_SQL_METHODS = frozenset({"execute", "executemany", "raw", "extra"})
_DB_CONTEXT_RE = re.compile(
    r"\b(sqlite3?|psycopg\d*|pymysql|mysql|sqlalchemy|django\.db|pyodbc|cx_Oracle|asyncpg|"
    r"cursor|db_backend|RawSQL|SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b",
    re.IGNORECASE,
)
_DB_RECEIVER_RE = re.compile(
    r"(cursor|^cur$|_cur$|conn|connection|^db$|_db$|sql|engine|session|queryset|objects|tx|transaction)",
    re.IGNORECASE,
)
_DYN_STR_RE = re.compile(r"""(f["']|\.format\(|%\s*[\(\w"']|\+\s*[\w(]|" ".join\(|' '.join\()""")
_NON_SQL_LINE_RE = re.compile(r"(\braise\s+\w+|\b\w*(?:Error|Exception)\s*\()")
_SAFE_YAML_RE = re.compile(r"SafeLoader|CSafeLoader")
_LOG_LINE_RE = re.compile(r"\b(logger|logging|log|print|debug|info|warning|warn|error)\s*[.(]", re.IGNORECASE)
_VULN_RANK: dict[str, int] = {
    "code_injection": 0, "command_injection": 0, "sql_injection": 1,
    "insecure_deserialization": 1, "xxe": 1, "path_traversal": 2,
    "ssrf": 2, "xss": 2, "open_redirect": 3, "resource_exhaustion": 3,
    "untrusted_cwd": 3, "insecure_temp": 3, "insecure_cookie": 4, "weak_crypto": 4,
}
_GUARD_CALL_PREFIXES = (
    "validate", "check_perm", "check_auth", "check_access", "check_origin",
    "check_path", "check_within", "check_boundary", "verify",
    "sanitize", "authorize", "require_", "ensure_", "assert_",
    "is_safe", "is_valid", "is_allowed",
)
_GUARD_CALL_EXACT = frozenset({"commonpath", "fullmatch", "is_relative_to", "relative_to"})
_AMBIGUOUS_SANITIZER_SHORT_NAMES = frozenset({"realpath", "resolve", "clean", "canonicalize"})
_ACCESS_CONTROL_VULN_TYPES = frozenset({
    "access_control", "broken_access_control", "auth_bypass", "missing_auth",
    "csrf", "privilege_escalation", "idor", "authorization",
})
_AUTH_GUARD_RE = re.compile(
    r"\b(auth\w*|login\w*|is_authenticated|is_staff|is_superuser|is_admin|"
    r"has_perm\w*|permission\w*|role\w*|forbid\w*|denied|csrf\w*|origin|token|require_\w+)\b",
    re.IGNORECASE,
)
_SECURITY_GUARD_RE = re.compile(
    r"\b_*(validate\w*|verify\w*|check_perm\w*|check_auth\w*|check_access\w*|check_origin\w*|"
    r"check_path\w*|check_within\w*|check_boundary\w*|"
    r"auth\w*|login\w*|is_authenticated|is_staff|is_superuser|is_admin|has_perm\w*|"
    r"permission\w*|forbid\w*|denied|csrf\w*|origin|sanitize\w*|escape\w*|quote\w*|"
    r"commonpath|is_relative_to|relative_to|allowlist|whitelist|blocklist|reject|is_safe\w*|is_valid\w*|"
    r"is_allowed\w*|fullmatch)\b",
    re.IGNORECASE,
)
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_KW_SET = frozenset(keyword.kwlist) | frozenset({
    "self", "cls", "this", "None", "True", "False",
    "var", "let", "const", "func", "fn", "nil", "null", "true", "false", "undefined",
})


def _extract_idents(text: str) -> set[str]:
    if not text:
        return set()
    return {tok for tok in _IDENT_RE.findall(text) if tok not in _KW_SET}


def _split_method_attrs(raw_attrs: Any) -> list[str]:
    if not raw_attrs:
        return []
    if isinstance(raw_attrs, (list, tuple, set, frozenset)):
        return [str(x).strip() for x in raw_attrs if str(x).strip()]
    text = str(raw_attrs).strip().strip("[]()")
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]" and depth > 0:
            depth -= 1
        if ch == ";" or (ch == "," and depth == 0):
            tok = "".join(buf).strip().strip("'\"")
            if tok:
                parts.append(tok)
            buf = []
        else:
            buf.append(ch)
    tok = "".join(buf).strip().strip("'\"")
    if tok:
        parts.append(tok)
    return parts


def safe_line(stmt: Any) -> int | None:
    row = getattr(stmt, "start_row", None)
    if row is None or not isinstance(row, (int, float)) or not math.isfinite(row) or row < 0:
        return None
    return int(row) + 1


_NON_AUTH_SEC_RE = re.compile(
    r"\b(?:startswith|commonpath|is_relative_to|relative_to|normpath|allowlist|whitelist|"
    r"match|fullmatch|isinstance|escape|sanitize|quote|validate|verify|check_path|safe_join)\b",
    re.IGNORECASE,
)


def loader_get(loader: Any, attr: str, *args: Any, default: Any = None, **kwargs: Any) -> Any:
    """Call an optional Loader method cleanly without swallowing internal errors."""
    fn = getattr(loader, attr, None)
    if fn is None:
        return default
    res = fn(*args, **kwargs)
    return default if res is None else res


def is_ambiguous_sql_sink_valid(method_name: str, recv: str, code_line: str, has_db_context: bool) -> bool:
    """Single source-of-truth filter for ambiguous DB methods (execute/executemany/raw/extra)."""
    is_db_recv = bool(
        recv and recv not in ("self", "cls", "this", "%this")
        and not recv.startswith("%") and _DB_RECEIVER_RE.search(recv)
    )
    if is_db_recv:
        return True
    self_call = bool(code_line and re.search(rf"\bself\.{re.escape(method_name)}\s*\(", code_line))
    return bool(
        has_db_context and not self_call and (
            not recv or recv.startswith("%") or _DB_RECEIVER_RE.search(recv)
            or _SQL_FRAGMENT_RE.search(code_line)
        )
    )


def unit_has_db_context(
    loader: Any,
    unit_id: int | None,
    file_path: str,
    cache: dict[str, bool],
    *,
    line_cache: dict[str, list[str]] | None = None,
) -> bool:
    """GIR-first DB import check with cached source-text fallback for inline SQL strings."""
    if not file_path:
        return False
    if file_path in cache:
        return cache[file_path]
    found = False
    if unit_id is not None and int(unit_id) > 0:
        gir = loader_get(loader, "get_unit_gir", int(unit_id))
        if gir is not None:
            for stmt in gir:
                op = str(getattr(stmt, "operation", "") or "")
                if op in ("import_stmt", "from_import_stmt"):
                    imp_text = f"{getattr(stmt, 'source', '') or ''} {getattr(stmt, 'name', '') or ''}"
                    if _DB_CONTEXT_RE.search(imp_text):
                        found = True
                        break
    if not found and os.path.isfile(file_path):
        if line_cache is not None and file_path in line_cache:
            found = any(_DB_CONTEXT_RE.search(ln) for ln in line_cache[file_path])
        else:
            try:
                with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
                if line_cache is not None:
                    line_cache[file_path] = txt.splitlines()
                found = bool(_DB_CONTEXT_RE.search(txt))
            except OSError:
                if line_cache is not None:
                    line_cache[file_path] = []
                found = False
    cache[file_path] = found
    return found


def resolve_file_path(loader: Any, unit_id: int) -> str:
    mod = loader_get(loader, "convert_module_id_to_module_info", unit_id)
    if mod is None:
        return ""
    orig = getattr(mod, "original_path", None)
    return orig if isinstance(orig, str) and orig else str(getattr(mod, "unit_path", "") or "")


def rel_path(path: str, root_dir: str) -> str:
    if not path:
        return ""
    norm = path.replace("\\", "/")
    if not root_dir:
        return norm
    try:
        root_abs = os.path.abspath(root_dir)
        path_abs = os.path.abspath(path)
        if os.path.commonpath([root_abs, path_abs]) == root_abs:
            return os.path.relpath(path_abs, root_abs).replace(os.sep, "/")
    except ValueError:
        pass
    return norm


def source_line(file_path: str, line_1based: int | None) -> str:
    if not file_path or line_1based is None or line_1based < 1 or not os.path.isfile(file_path):
        return ""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            for idx, text in enumerate(fh, 1):
                if idx == line_1based:
                    return text.strip()
    except OSError:
        return ""
    return ""


def matches_target_file(path: str, targets_norm: set[str], root_dir: str) -> bool:
    if not targets_norm:
        return True
    rel = rel_path(path, root_dir)
    norm_abs = path.replace("\\", "/")
    return any(rel == t or norm_abs == t or norm_abs.endswith("/" + t) for t in targets_norm)


def is_test_basename(name: str) -> bool:
    low = os.path.basename(str(name or "").replace("\\", "/")).lower()
    return (
        low in _TEST_BASENAMES
        or low.startswith("test_")
        or low.endswith(("_test.py", "_tests.py"))
        or ".test." in low
        or ".spec." in low
    )


def is_test_file_path(path: str, root_dir: str = "") -> bool:
    rel = rel_path(path, root_dir) if root_dir else str(path or "")
    norm = rel.replace("\\", "/").lower()
    if not norm:
        return False
    if is_test_basename(norm):
        return True
    parts = [p for p in norm.split("/") if p]
    return any(p in TEST_DIR_NAMES for p in parts[:-1])


def repo_parent_dir(dpath: str, root_dir: str) -> str:
    """Return parent directory relative to root_dir only when strictly inside root_dir."""
    rel_dir = rel_path(dpath, root_dir).replace("\\", "/").strip("/")
    if not rel_dir or rel_dir.startswith(("/", "..")) or "/" not in rel_dir:
        return ""
    parent = os.path.dirname(rel_dir)
    return "" if (not parent or parent == "." or parent.startswith(("/", ".."))) else parent


def _edge_weight_int(data: Any) -> int:
    if not isinstance(data, dict):
        return 0
    w = data.get("weight", 0)
    if isinstance(w, (int, float)) and not isinstance(w, bool):
        return int(w)
    if isinstance(w, dict):
        inner = w.get("weight", 0)
        return int(inner) if isinstance(inner, (int, float)) else 0
    return int(getattr(w, "value", 0) or 0)


def _can_reach(cfg: nx.DiGraph, starts: list[int], target: int, blocked: int) -> bool:
    queue = deque(s for s in starts if s != blocked and s >= 0)
    visited = set(queue)
    if target in visited:
        return True
    while queue:
        cur = queue.popleft()
        for succ in cfg.successors(cur):
            if succ == blocked or succ < 0 or succ in visited:
                continue
            if succ == target:
                return True
            visited.add(succ)
            queue.append(succ)
    return False


def _guard_applies_to_vuln(guard: dict[str, Any], vuln_type: str = "") -> bool:
    if not guard.get("is_security_guard", False):
        return False
    scope = str(guard.get("guard_scope") or "").strip().lower()
    if guard.get("kind") == "decorator_guard" or scope == "access_control":
        vtype = str(vuln_type or "").strip().lower()
        return (not vtype) or (vtype in _ACCESS_CONTROL_VULN_TYPES)
    return True


def _guard_call_scope(stmt: Any, code_line: str = "") -> str:
    """Return 'access_control' for auth/permission-only guard calls, else ''."""
    text = f"{getattr(stmt, 'receiver', '') or ''}.{getattr(stmt, 'name', '') or ''} {code_line or ''}"
    if _AUTH_GUARD_RE.search(text):
        return "access_control"
    return ""


def _is_guard_call_stmt(stmt: Any, code_line: str = "") -> bool:
    if str(getattr(stmt, "operation", "") or "") not in ("call_stmt", "object_call_stmt"):
        return False
    raw_name = str(getattr(stmt, "name", "") or "").strip().lower()
    recv = str(getattr(stmt, "receiver", "") or "").strip().lower()
    full = f"{recv}.{raw_name}" if recv and not raw_name.startswith(recv + ".") else raw_name
    short = raw_name.rsplit(".", 1)[-1]
    short_norm = short.lstrip("_")
    if not short_norm:
        return False
    if short_norm in _AMBIGUOUS_SANITIZER_SHORT_NAMES:
        return full == "bleach.clean" or (short_norm == "clean" and bool(code_line) and "bleach.clean(" in code_line.lower())
    return (
        short in _GUARD_CALL_EXACT
        or short_norm in _GUARD_CALL_EXACT
        or short_norm.startswith(_GUARD_CALL_PREFIXES)
    )


def cached_source_line(fp: str, ln: int | None, line_cache: dict[str, list[str]] | None) -> str:
    if line_cache is None:
        return source_line(fp, ln)
    if not fp or ln is None or ln < 1:
        return ""
    if fp not in line_cache:
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                line_cache[fp] = fh.read().splitlines()
        except OSError:
            line_cache[fp] = []
    arr = line_cache[fp]
    return arr[ln - 1].strip() if ln <= len(arr) else ""


def cached_stmt_source(
    fp: str,
    stmt: Any,
    line_cache: dict[str, list[str]] | None,
    max_lines: int = 12,
) -> str:
    """Return single- or multi-line source text spanned by a GIR statement."""
    if stmt is None or not fp:
        return ""
    ln = safe_line(stmt)
    if ln is None:
        return ""
    end_row = getattr(stmt, "end_row", None)
    start_row = getattr(stmt, "start_row", None)
    if (
        isinstance(start_row, (int, float))
        and isinstance(end_row, (int, float))
        and math.isfinite(start_row)
        and math.isfinite(end_row)
        and int(end_row) > int(start_row)
    ):
        s_idx = int(start_row)
        e_idx = min(int(end_row) + 1, s_idx + max(1, max_lines))
        # Populate line_cache cleanly when available
        lines: list[str]
        if line_cache is not None:
            if fp not in line_cache:
                cached_source_line(fp, ln, line_cache)
            lines = line_cache.get(fp) or []
        else:
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            except OSError:
                lines = []
        if lines and s_idx < len(lines):
            joined = " ".join(part.strip() for part in lines[s_idx:e_idx] if part.strip())
            if joined:
                return joined
    return cached_source_line(fp, ln, line_cache)


def _cached_scope_hierarchy(loader: Any, uid: int, sh_cache: dict[int, tuple[Any, ...]] | None = None) -> tuple[Any, ...]:
    if sh_cache is not None and uid in sh_cache:
        return sh_cache[uid]
    sh = tuple(loader_get(loader, "get_unit_scope_hierarchy", uid, default=()))
    if sh_cache is not None:
        sh_cache[uid] = sh
    return sh


def is_web_param_decl(
    stmt: Any,
    fp: str,
    line_cache: dict[str, list[str]] | None,
    p_idx: int,
) -> bool:
    """Return True if a parameter_decl represents an HTTP request arg (not e.g. request=False)."""
    if p_idx > 1 or stmt is None or str(getattr(stmt, "operation", "") or "") != "parameter_decl":
        return False
    pname = str(getattr(stmt, "name", "") or "").strip().lower()
    if pname not in _WEB_PARAM_NAMES:
        return False
    dtype = str(getattr(stmt, "data_type", "") or "").strip().lower()
    if dtype in ("bool", "int", "float"):
        return False
    default_val = str(getattr(stmt, "default_value", "") or "").strip().lower()
    if default_val in ("true", "false", "none", "0", "''", '""'):
        return False
    if fp:
        src_line = cached_source_line(fp, safe_line(stmt), line_cache)
        if src_line:
            pat = _NON_WEB_PARAM_DEFAULT_RE_CACHE.get(pname)
            if pat is None:
                pat = re.compile(rf"(?<![\w]){re.escape(pname)}\s*(?::\s*(?:bool|int|float)\b|=\s*(?:True|False|None|0)\b)")
                _NON_WEB_PARAM_DEFAULT_RE_CACHE[pname] = pat
            if pat.search(src_line):
                return False
    return True


def _method_decorator_guards(
    loader: Any,
    mid: int,
    line_cache: dict[str, list[str]] | None,
    sh_cache: dict[int, tuple[Any, ...]] | None = None,
) -> list[dict[str, Any]]:
    raw_uid = loader_get(loader, "convert_stmt_id_to_unit_id", mid)
    if raw_uid is None:
        return []
    uid = int(raw_uid)
    sh = _cached_scope_hierarchy(loader, uid, sh_cache)
    if not sh:
        return []
    fp = resolve_file_path(loader, uid)
    out: list[dict[str, Any]] = []
    for row in sh:
        if int(getattr(row, "stmt_id", -1)) != mid:
            continue
        attrs = _split_method_attrs(getattr(row, "attrs", ""))
        ln = safe_line(loader.get_stmt_gir(mid))
        for dec in attrs:
            if _AUTH_GUARD_RE.search(dec):
                out.append({
                    "file_path": fp,
                    "line": ln,
                    "stmt_id": mid,
                    "kind": "decorator_guard",
                    "branch": "entry",
                    "is_security_guard": True,
                    "guard_scope": "access_control",
                    "condition": dec,
                    "code": f"@{dec}",
                })
        break
    return out


def _resolve_fallback_callee_mids(
    loader: Any,
    stmt_id: int,
    caller_mid: int,
    sh_cache: dict[int, tuple[Any, ...]] | None = None,
) -> list[int]:
    """Resolve same-unit/same-class self/cls/direct helper calls when P3 call edges are absent."""
    stmt = loader_get(loader, "get_stmt_gir", int(stmt_id))
    if stmt is None:
        return []
    op = str(getattr(stmt, "operation", "") or "")
    short = str(getattr(stmt, "name", "") or "").strip().rsplit(".", 1)[-1]
    recv = str(getattr(stmt, "receiver", "") or "").strip()
    if not short or (op == "object_call_stmt" and recv not in ("self", "cls", "this", "%this")) or op not in ("object_call_stmt", "call_stmt"):
        return []
    raw_uid = loader_get(loader, "convert_stmt_id_to_unit_id", int(stmt_id))
    if raw_uid is None:
        return []
    uid = int(raw_uid)
    unit_mids = list(loader_get(loader, "convert_unit_id_to_method_ids", uid, default=()))
    matched = [
        int(m) for m in unit_mids
        if int(m) != caller_mid and str(loader_get(loader, "convert_method_id_to_method_name", int(m), default="")).strip() == short
    ]
    sh = _cached_scope_hierarchy(loader, uid, sh_cache)
    if not matched or not sh:
        return matched
    cls_ids = {int(r.stmt_id) for r in sh if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND}
    cls_of: dict[int, int | None] = {}
    for r in sh:
        if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.METHOD_KIND:
            sc = int(getattr(r, "scope_id", -1))
            cls_of[int(r.stmt_id)] = sc if sc in cls_ids else None
    if op == "object_call_stmt":
        caller_cls = cls_of.get(caller_mid)
        if caller_cls is not None:
            same_cls = [m for m in matched if cls_of.get(m) == caller_cls]
            if same_cls:
                return same_cls
    elif op == "call_stmt":
        top_level = [m for m in matched if cls_of.get(m) is None]
        if top_level:
            return top_level
    return matched


def _callee_contains_security_guard(
    loader: Any,
    stmt_id: int,
    *,
    guard_cache: dict[int, str] | None = None,
    line_cache: dict[str, list[str]] | None = None,
    _depth: int = 0,
    _visiting: set[int] | None = None,
) -> str:
    """Lightweight interprocedural check returning '', 'access_control', or 'general'."""
    raw_caller_mid = loader_get(loader, "convert_stmt_id_to_method_id", stmt_id) if _depth <= 1 else None
    if raw_caller_mid is None:
        return ""
    caller_mid = int(raw_caller_mid)
    sites = loader_get(loader, "get_call_sites_by_caller_in_p3", caller_mid, default=())
    callee_mids = [
        int(callee_id) for _c, csid, callee_id in sites
        if int(csid) == int(stmt_id) and int(callee_id) > 0
    ] or _resolve_fallback_callee_mids(loader, int(stmt_id), caller_mid)
    if not callee_mids:
        return ""

    visiting = set() if _visiting is None else _visiting
    for cmid in callee_mids:
        if cmid in visiting:
            continue
        if guard_cache is not None and cmid in guard_cache:
            if guard_cache[cmid]:
                return guard_cache[cmid]
            continue
        visiting.add(cmid)
        found_scope = ""
        saw_auth = False
        try:
            csids = list(loader_get(loader, "convert_method_id_to_stmt_ids", cmid, default=()))
            raw_cuid = loader_get(loader, "convert_stmt_id_to_unit_id", int(csids[0])) if csids else None
            fp = resolve_file_path(loader, int(raw_cuid)) if raw_cuid is not None else ""
            for csid in csids[:60]:
                st = loader.get_stmt_gir(int(csid))
                if st is None:
                    continue
                op = str(getattr(st, "operation", "") or "")
                code = cached_source_line(fp, safe_line(st), line_cache) if fp else ""
                if op in ("call_stmt", "object_call_stmt"):
                    if _is_guard_call_stmt(st, code):
                        if _guard_call_scope(st, code) == "access_control":
                            saw_auth = True
                        else:
                            found_scope = "general"
                            break
                    elif _depth == 0:
                        nested = _callee_contains_security_guard(
                            loader,
                            int(csid),
                            guard_cache=guard_cache,
                            line_cache=line_cache,
                            _depth=1,
                            _visiting=visiting,
                        )
                        if nested == "general":
                            found_scope = "general"
                            break
                        if nested == "access_control":
                            saw_auth = True
                elif op in ("if_stmt", "switch_stmt"):
                    text = code or get_gir_str(st)
                    if _SECURITY_GUARD_RE.search(text):
                        if _AUTH_GUARD_RE.search(text) and not _NON_AUTH_SEC_RE.search(text):
                            saw_auth = True
                        else:
                            found_scope = "general"
                            break
            if not found_scope and saw_auth:
                found_scope = "access_control"
        finally:
            visiting.discard(cmid)
        if guard_cache is not None:
            guard_cache[cmid] = found_scope
        if found_scope:
            return found_scope
    return ""


def extract_cfg_guards_for_stmt(
    loader: Any,
    stmt_id: int,
    *,
    dom_cache: dict[int, tuple[nx.DiGraph, dict[int, int]] | None] | None = None,
    line_cache: dict[str, list[str]] | None = None,
    callee_guard_cache: dict[int, bool] | None = None,
    sh_cache: dict[int, tuple[Any, ...]] | None = None,
    vuln_type: str = "",
) -> list[dict[str, Any]]:
    """Compute mandatory CFG dominator guards, check calls, and decorator metadata for stmt_id."""
    if stmt_id is None or int(stmt_id) <= 0:
        return []
    if not hasattr(loader, "get_method_cfg") or not hasattr(loader, "convert_stmt_id_to_method_id"):
        return []
    sid = int(stmt_id)
    raw_mid = loader_get(loader, "convert_stmt_id_to_method_id", sid)
    if raw_mid is None:
        return []
    mid = int(raw_mid)

    dec_guards = [
        {**dg, "is_security_guard": _guard_applies_to_vuln(dg, vuln_type)}
        for dg in _method_decorator_guards(loader, mid, line_cache, sh_cache=sh_cache)
    ]
    cached_dom = dom_cache.get(mid) if (dom_cache is not None and mid in dom_cache) else "__MISS__"
    if cached_dom == "__MISS__":
        cfg = loader_get(loader, "get_method_cfg", mid)
        if cfg is None or not isinstance(cfg, nx.DiGraph):
            if dom_cache is not None:
                dom_cache[mid] = None
            return dec_guards
        g = nx.DiGraph()
        for u, v, d in cfg.edges(data=True):
            if isinstance(u, int) and isinstance(v, int) and u > 0 and v > 0:
                g.add_edge(u, v, **d)
        if not g.nodes():
            if dom_cache is not None:
                dom_cache[mid] = None
            return dec_guards
        first_node = min(g.nodes())
        zero_in = [n for n in g.nodes() if g.in_degree(n) == 0]
        if _can_reach(g, [first_node], sid, blocked=-1):
            entries = [first_node]
        else:
            entries = zero_in or [first_node]
        g.add_node(_VIRTUAL_ENTRY)
        for e in entries:
            g.add_edge(_VIRTUAL_ENTRY, e)
        try:
            idom = nx.immediate_dominators(g, _VIRTUAL_ENTRY)
        except nx.NetworkXError:
            if dom_cache is not None:
                dom_cache[mid] = None
            return dec_guards
        cached_dom = (g, idom)
        if dom_cache is not None and entries == [first_node]:
            dom_cache[mid] = cached_dom

    if cached_dom is None:
        return dec_guards
    g, idom = cached_dom
    if sid not in g or sid not in idom:
        return dec_guards

    target_stmt = loader.get_stmt_gir(sid)
    target_fp = resolve_file_path(loader, loader.convert_stmt_id_to_unit_id(sid)) if target_stmt is not None else ""
    target_ln = safe_line(target_stmt) if target_stmt is not None else None
    target_code = cached_source_line(target_fp, target_ln, line_cache)
    target_idents = _extract_idents(target_code)

    dom_chain: list[int] = []
    cur = idom.get(sid)
    seen_dom = {sid}
    while cur is not None and cur != _VIRTUAL_ENTRY and cur not in seen_dom:
        seen_dom.add(cur)
        dom_chain.append(int(cur))
        cur = idom.get(cur)
    dom_chain.reverse()

    if_true, if_false = int(CONTROL_FLOW_KIND.IF_TRUE), int(CONTROL_FLOW_KIND.IF_FALSE)
    guards: list[dict[str, Any]] = list(dec_guards)
    seen_keys: set[tuple[str, int | None, str, str]] = {
        (dg["file_path"], dg["line"], dg["kind"], dg["branch"]) for dg in dec_guards
    }
    for d in dom_chain:
        d_stmt = loader.get_stmt_gir(d)
        if d_stmt is None:
            continue
        op = str(getattr(d_stmt, "operation", "") or "")
        fp = resolve_file_path(loader, loader.convert_stmt_id_to_unit_id(d))
        ln = safe_line(d_stmt)
        if op in ("if_stmt", "switch_stmt"):
            t_succs = [s for s in g.successors(d) if _edge_weight_int(g.get_edge_data(d, s)) == if_true]
            f_succs = [s for s in g.successors(d) if _edge_weight_int(g.get_edge_data(d, s)) == if_false]
            if not (t_succs and f_succs):
                continue
            rt = _can_reach(g, t_succs, sid, blocked=d)
            rf = _can_reach(g, f_succs, sid, blocked=d)
            if rt == rf:
                continue
            branch = "true" if rt else "false"
            key = (fp, ln, "cfg_branch_guard", branch)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            code = cached_source_line(fp, ln, line_cache)
            cond = get_gir_str(d_stmt)
            guard_text = code or cond
            has_sec = bool(_SECURITY_GUARD_RE.search(guard_text))
            is_auth = bool(_AUTH_GUARD_RE.search(guard_text))
            has_non_auth_sec = bool(_NON_AUTH_SEC_RE.search(guard_text))
            relevant = is_auth or not target_idents or bool(_extract_idents(guard_text) & target_idents)
            guard_entry: dict[str, Any] = {
                "file_path": fp, "line": ln, "stmt_id": int(d),
                "kind": "cfg_branch_guard", "branch": branch,
                "is_security_guard": bool(has_sec and relevant),
                "condition": cond, "code": code,
            }
            if is_auth and not has_non_auth_sec:
                guard_entry["guard_scope"] = "access_control"
            guards.append(guard_entry)
        else:
            call_code = cached_source_line(fp, ln, line_cache)
            direct_guard = _is_guard_call_stmt(d_stmt, call_code)
            callee_scope = ""
            if not direct_guard:
                callee_scope = _callee_contains_security_guard(
                    loader, int(d), guard_cache=callee_guard_cache, line_cache=line_cache
                )
            if direct_guard or callee_scope:
                call_scope = _guard_call_scope(d_stmt, call_code) or (
                    "access_control" if callee_scope == "access_control" else ""
                )
                is_auth_call = call_scope == "access_control"
                relevant_call = (
                    is_auth_call
                    or not target_idents
                    or not call_code
                    or bool(_extract_idents(call_code) & target_idents)
                )
                if not relevant_call:
                    continue
                key = (fp, ln, "dominating_check_call", "all")
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                call_entry: dict[str, Any] = {
                    "file_path": fp, "line": ln, "stmt_id": int(d),
                    "kind": "dominating_check_call", "branch": "all",
                    "is_security_guard": True,
                    "condition": get_gir_str(d_stmt), "code": call_code,
                }
                if call_scope:
                    call_entry["guard_scope"] = call_scope
                guards.append(call_entry)
    return guards


def format_guards_rel(loader: Any, guards: list[dict[str, Any]], root_dir: str) -> list[dict[str, Any]]:
    return [
        {
            "file": rel_path(str(g.get("file_path") or ""), root_dir),
            "line": g.get("line"),
            "kind": g.get("kind"),
            "branch": g.get("branch"),
            "is_security_guard": bool(g.get("is_security_guard", False)),
            "code": g.get("code") or g.get("condition") or "",
        }
        for g in guards
    ]


def is_web_handler_method(
    loader: Any,
    mid: int | None,
    *,
    cache: dict[int, bool] | None = None,
    sh_cache: dict[int, tuple[Any, ...]] | None = None,
    line_cache: dict[str, list[str]] | None = None,
) -> bool:
    """Return True if method carries a web route decorator or a positional HTTP request parameter."""
    if mid is None or int(mid) <= 0:
        return False
    imid = int(mid)
    if cache is not None and imid in cache:
        return cache[imid]
    is_web = False
    raw_uid = loader_get(loader, "convert_stmt_id_to_unit_id", imid)
    uid = int(raw_uid) if raw_uid is not None else -1
    if uid >= 0:
        sh = _cached_scope_hierarchy(loader, uid, sh_cache)
        for row in sh:
            if int(getattr(row, "stmt_id", -1)) == imid:
                attrs = _split_method_attrs(getattr(row, "attrs", ""))
                if any(_WEB_ROUTE_DEC_RE.search(a.split("(", 1)[0].split(":", 1)[0].strip()) for a in attrs):
                    is_web = True
                break
    if not is_web:
        fp = resolve_file_path(loader, uid) if uid >= 0 else ""
        sids = list(loader_get(loader, "convert_method_id_to_stmt_ids", imid, default=()))
        p_idx = 0
        for sid in sids[:16]:
            st = loader_get(loader, "get_stmt_gir", int(sid))
            if st is None or str(getattr(st, "operation", "") or "") != "parameter_decl":
                continue
            pname = str(getattr(st, "name", "") or "").strip().lower()
            if pname in ("self", "cls", "this", "%this", ""):
                continue
            if is_web_param_decl(st, fp, line_cache, p_idx):
                is_web = True
                break
            p_idx += 1
            if p_idx > 1:
                break
    if cache is not None:
        cache[imid] = is_web
    return is_web


def _assess_confidence(
    *,
    vuln_type: str,
    sink_label: str,
    code_text: str,
    is_web_handler: bool,
    source_kind: str = "",
    source_text: str = "",
    redos_literal: bool = False,
) -> str:
    """Assign provenance-based confidence tier ('high' | 'medium' | 'low')."""
    if redos_literal:
        return "high"
    short = sink_label.rsplit(".", 1)[-1]
    if source_kind:
        if (
            source_kind == "entry_param"
            and not is_web_handler
            and (sink_label in _READ_OPEN_SINKS or short == "open" or sink_label in _MODULE_LOADER_SINKS or short in _MODULE_LOADER_SINKS)
            and (_TRUSTED_INFRA_PATH_RE.search(source_text) or _TRUSTED_INFRA_PATH_RE.search(code_text))
        ):
            return "low"
        if (
            source_kind == "explicit_source"
            or is_web_handler
            or vuln_type in _HIGH_IMPACT_FLOW_VTYPES
            or short in _DESTRUCTIVE_FILE_SINKS
        ):
            return "high"
        return "medium"
    if (
        vuln_type in _HIGH_IMPACT_SINK_VTYPES
        or is_web_handler
        or _INLINE_WEB_SOURCE_RE.search(code_text)
    ):
        return "high"
    if vuln_type == "untrusted_cwd" or (
        (sink_label in _READ_OPEN_SINKS or short == "open")
        and _TRUSTED_INFRA_PATH_RE.search(code_text)
    ):
        return "low"
    return "medium"


def enrich_flow_with_guards(
    loader: Any,
    flow_dict: dict[str, Any],
    *,
    max_guards: int = 12,
    dom_cache: dict[int, tuple[nx.DiGraph, dict[int, int]] | None] | None = None,
    line_cache: dict[str, list[str]] | None = None,
    callee_guard_cache: dict[int, bool] | None = None,
    web_cache: dict[int, bool] | None = None,
    sh_cache: dict[int, tuple[Any, ...]] | None = None,
) -> dict[str, Any]:
    """Attach mandatory CFG guards_on_path, unguarded flag, source_kind, and confidence."""
    sids: list[int] = []
    seen_sids: set[int] = set()
    for step in flow_dict.get("data_flow") or ():
        if isinstance(step, dict) and step.get("stmt_id"):
            sid = int(step["stmt_id"])
            if sid > 0 and sid not in seen_sids:
                seen_sids.add(sid)
                sids.append(sid)
    sink_sid = flow_dict.get("sink_stmt_id")
    if sink_sid and int(sink_sid) > 0 and int(sink_sid) not in seen_sids:
        sids.append(int(sink_sid))

    vtype = str(flow_dict.get("vuln_type") or "")
    guards: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int | None, str, str]] = set()
    if dom_cache is None:
        dom_cache = {}
    if line_cache is None:
        line_cache = {}
    if callee_guard_cache is None:
        callee_guard_cache = {}
    if web_cache is None:
        web_cache = {}
    if sh_cache is None:
        sh_cache = {}
    for sid in sids:
        for g in extract_cfg_guards_for_stmt(
            loader,
            sid,
            dom_cache=dom_cache,
            line_cache=line_cache,
            callee_guard_cache=callee_guard_cache,
            sh_cache=sh_cache,
            vuln_type=vtype,
        ):
            key = (g["file_path"], g["line"], g["kind"], g["branch"])
            if key in seen_keys:
                continue
            seen_keys.add(key)
            guards.append(g)
            if len(guards) >= max_guards:
                break
        if len(guards) >= max_guards:
            break

    src_sid = flow_dict.get("source_stmt_id")
    src_stmt = loader_get(loader, "get_stmt_gir", int(src_sid)) if src_sid else None
    sink_stmt = loader_get(loader, "get_stmt_gir", int(sink_sid)) if sink_sid else None
    source_kind = (
        "entry_param"
        if src_stmt is not None and str(getattr(src_stmt, "operation", "") or "") == "parameter_decl"
        else "explicit_source"
    )
    src_mid = loader_get(loader, "convert_stmt_id_to_method_id", int(src_sid)) if src_sid else None
    is_web = is_web_handler_method(loader, src_mid, cache=web_cache, sh_cache=sh_cache, line_cache=line_cache)
    sink_recv = str(getattr(sink_stmt, "receiver", "") or "").strip() if sink_stmt is not None else ""
    sink_name = str(getattr(sink_stmt, "name", "") or "").strip() if sink_stmt is not None else ""
    sink_label = f"{sink_recv}.{sink_name}" if sink_recv and not sink_recv.startswith("%") else sink_name
    src_uid = loader_get(loader, "convert_stmt_id_to_unit_id", int(src_sid)) if src_sid else None
    sink_uid = loader_get(loader, "convert_stmt_id_to_unit_id", int(sink_sid)) if sink_sid else None
    src_fp = resolve_file_path(loader, int(src_uid)) if src_uid is not None else str(flow_dict.get("source_file_path") or "")
    sink_fp = resolve_file_path(loader, int(sink_uid)) if sink_uid is not None else str(flow_dict.get("sink_file_path") or "")
    src_ln = safe_line(src_stmt) if src_stmt is not None else flow_dict.get("source_line")
    sink_ln = safe_line(sink_stmt) if sink_stmt is not None else flow_dict.get("sink_line")
    source_text = f"{flow_dict.get('source') or ''} {cached_source_line(src_fp, src_ln if isinstance(src_ln, int) else None, line_cache)}"
    sink_text = f"{flow_dict.get('sink') or ''} {cached_stmt_source(sink_fp, sink_stmt, line_cache) if sink_stmt is not None else ''}"
    confidence = _assess_confidence(
        vuln_type=vtype,
        sink_label=sink_label,
        code_text=sink_text,
        is_web_handler=is_web,
        source_kind=source_kind,
        source_text=source_text,
    )

    out = dict(flow_dict)
    out["guards_on_path"] = guards
    out["unguarded"] = not any(_guard_applies_to_vuln(g, vtype) for g in guards)
    out["source_kind"] = source_kind
    out["confidence"] = confidence
    return out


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


def _is_const_sql_call(code_line: str) -> bool:
    """Return True if a SQL execution line passes a pure constant string literal (parameterized query)."""
    if not code_line:
        return False
    # Reject obvious dynamic interpolation/concatenation/formatting
    if re.search(r"""\b(?:fmt\.Sprintf|Sprintf|format\s*\(|f["']|\$\{)""", code_line):
        return False
    if re.search(r"""["'`][^"'`]*["'`]\s*\+|\+\s*["'`]""", code_line):
        return False
    if re.search(r"""["'][^"']*["']\s*%\s*[^)]""", code_line):
        return False
    # Require a quoted SQL literal directly inside the call arguments
    m_arg = re.search(r"""\(\s*(?:[A-Za-z_][\w.]*\s*,\s*)?(["'`])((?:\\.|(?!\1).)*)\1""", code_line)
    if not m_arg:
        return False
    quote_ch, sql_body = m_arg.group(1), m_arg.group(2)
    after = code_line[m_arg.end():]
    if re.match(r"^\s*(?:%|\+|\.format\s*\()", after):
        return False
    if quote_ch == "`" and "${" in sql_body:
        return False
    if quote_ch == '"' and (re.search(r"""(?<!\\)\$[A-Za-z_]""", sql_body) or "#{" in sql_body):
        return False
    return bool(_SQL_FRAGMENT_RE.search(sql_body) or re.match(r"^\s*(?:CREATE|DROP|ALTER|PRAGMA|BEGIN|COMMIT|ROLLBACK|WITH)\b", sql_body, re.IGNORECASE))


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


def _extract_first_arg_literal(call_text: str, short_name: str) -> tuple[bool, str]:
    """Extract concatenated static string/regex literal if it forms the entire first call arg."""
    if not call_text or not short_name:
        return False, ""
    m = re.search(rf"\b{re.escape(short_name)}\s*\(", call_text)
    if not m:
        return False, ""
    i = m.end()
    n = len(call_text)
    depth_p = depth_b = depth_c = 0
    quote: str | None = None
    while i < n:
        ch = call_text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if call_text.startswith(quote, i):
                i += len(quote)
                quote = None
                continue
            i += 1
            continue
        if call_text.startswith(("'''", '"""'), i):
            quote = call_text[i:i + 3]
            i += 3
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            if depth_p == 0 and depth_b == 0 and depth_c == 0:
                break
            if depth_p > 0:
                depth_p -= 1
        elif ch == "[":
            depth_b += 1
        elif ch == "]" and depth_b > 0:
            depth_b -= 1
        elif ch == "{":
            depth_c += 1
        elif ch == "}" and depth_c > 0:
            depth_c -= 1
        elif ch == "," and depth_p == 0 and depth_b == 0 and depth_c == 0:
            break
        i += 1
    arg = call_text[m.end():i].strip()
    if not arg:
        return False, ""
    if arg.startswith("/"):
        m_rx = _JS_REGEX_LIT_RE.match(arg)
        return (True, m_rx.group(1)) if m_rx else (False, "")
    # Scan 1+ adjacent non-formatted string literals separated only by whitespace.
    pos = 0
    parts: list[str] = []
    while pos < len(arg):
        while pos < len(arg) and arg[pos].isspace():
            pos += 1
        if pos >= len(arg):
            break
        m_pref = _STR_PREFIX_RE.match(arg[pos:])
        if m_pref:
            pos += m_pref.end()
        elif arg[pos] not in ("'", '"'):
            return False, ""
        if arg.startswith(("'''", '"""'), pos):
            delim = arg[pos:pos + 3]
        elif pos < len(arg) and arg[pos] in ("'", '"'):
            delim = arg[pos]
        else:
            return False, ""
        pos += len(delim)
        start_body = pos
        closed = False
        while pos < len(arg):
            if arg[pos] == "\\":
                pos += 2
                continue
            if arg.startswith(delim, pos):
                parts.append(arg[start_body:pos])
                pos += len(delim)
                closed = True
                break
            pos += 1
        if not closed:
            return False, ""
    return (True, "".join(parts)) if parts else (False, "")


def _read_quantifier(pattern: str, idx: int) -> tuple[bool, int]:
    """Return (is_unbounded_backtracking, next_idx) if pattern[idx:] starts with a quantifier."""
    n = len(pattern)
    if idx >= n:
        return False, idx
    ch = pattern[idx]
    if ch in ("*", "+"):
        nxt = idx + 1
        if nxt < n and pattern[nxt] == "+":
            return False, nxt + 1  # possessive quantifier
        if nxt < n and pattern[nxt] == "?":
            nxt += 1  # lazy quantifier
        return True, nxt
    if ch == "?":
        nxt = idx + 1
        if nxt < n and pattern[nxt] in ("?", "+"):
            nxt += 1
        return False, nxt
    if ch == "{":
        m = re.match(r"\{(\d+)(?:,(\d*))?\}", pattern[idx:])
        if not m:
            return False, idx
        lo = int(m.group(1))
        comma_part = m.group(0)
        hi_str = m.group(2)
        nxt = idx + m.end()
        if nxt < n and pattern[nxt] == "+":
            return False, nxt + 1
        if nxt < n and pattern[nxt] == "?":
            nxt += 1
        if "," not in comma_part:
            return False, nxt
        is_unb = (hi_str == "") or (hi_str is not None and int(hi_str) >= 10)
        return is_unb, nxt
    return False, idx


def _atom_class_tag(atom: str) -> str:
    """Coarse character-set tag for overlap checks between atoms or alternation branches."""
    if not atom:
        return ""
    if atom == ".":
        return "ANY"
    if atom.startswith("\\") and len(atom) >= 2:
        c = atom[1]
        if c in ("s", "w", "d", "S", "W", "D"):
            return f"\\{c}"
        return f"LIT:{c}"
    if atom.startswith("[") and atom.endswith("]"):
        body = atom[1:-1]
        if body.startswith("^"):
            return "NEGCLASS"
        if re.search(r"a-z|A-Z|\\w", body):
            return "WORD"
        if re.search(r"0-9|\\d", body):
            return "DIGIT"
        if re.search(r"\\s| ", body):
            return "SPACE"
        return f"CLASS:{body}"
    return f"LIT:{atom[0]}"


def _tags_overlap(t1: str, t2: str) -> bool:
    if not t1 or not t2:
        return False
    if t1 == t2 or "ANY" in (t1, t2) or "NEGCLASS" in (t1, t2):
        return True
    word_set = {"\\w", "WORD", "DIGIT", "\\d"}
    if t1 in word_set and t2 in word_set:
        return t1 == t2 or (t1 in {"\\w", "WORD"} and t2 in {"\\w", "WORD", "\\d", "DIGIT"}) or (
            t2 in {"\\w", "WORD"} and t1 in {"\\w", "WORD", "\\d", "DIGIT"}
        )
    if {t1, t2} == {"\\s", "SPACE"}:
        return True
    if t1.startswith("LIT:") and t2 in ("\\w", "WORD"):
        return t1[4:].isalnum() or t1[4:] == "_"
    if t2.startswith("LIT:") and t1 in ("\\w", "WORD"):
        return t2[4:].isalnum() or t2[4:] == "_"
    if t1.startswith("LIT:") and t2 in ("\\d", "DIGIT"):
        return t1[4:].isdigit()
    if t2.startswith("LIT:") and t1 in ("\\d", "DIGIT"):
        return t2[4:].isdigit()
    if t1.startswith("LIT:") and t2 in ("\\s", "SPACE"):
        return t1[4:].isspace()
    if t2.startswith("LIT:") and t1 in ("\\s", "SPACE"):
        return t2[4:].isspace()
    if t1.startswith("CLASS:") or t2.startswith("CLASS:"):
        return True
    return False


def _first_atom_of_branch(branch: str) -> tuple[str, bool]:
    """Return (first_atom_tag, is_nullable) for a simple regex branch."""
    s = branch.lstrip("^")
    if not s:
        return "", True
    if s.startswith("\\") and len(s) >= 2:
        atom = s[:2]
        rest = s[2:]
    elif s.startswith("["):
        end = s.find("]")
        atom = s[:end + 1] if end > 0 else s
        rest = s[end + 1:] if end > 0 else ""
    else:
        atom = s[0]
        rest = s[1:]
    nullable = bool(rest) and rest[0] in ("?", "*")
    return _atom_class_tag(atom), nullable


def _group_has_disjoint_separator(body: str, quant_tags: list[str]) -> bool:
    """Return True if a single-branch group starts/ends with a fixed literal disjoint from its inner quant."""
    if not body or not quant_tags:
        return False
    # Leading fixed literal atom (not followed by ?/*)
    lead = ""
    if body.startswith("\\") and len(body) >= 2 and body[1] not in ("s", "S", "w", "W", "d", "D", "b", "B", "A", "Z"):
        lead = f"LIT:{body[1]}"
        after = body[2:]
    elif body[0] not in "([.^$?*+{|\\":
        lead = f"LIT:{body[0]}"
        after = body[1:]
    else:
        after = ""
    if lead and (not after or after[0] not in ("?", "*", "+", "{")) and not any(_tags_overlap(lead, qt) for qt in quant_tags):
        return True
    # Trailing fixed literal atom (e.g. [^/]+/)
    trail = ""
    if len(body) >= 2 and body[-2] == "\\" and body[-1] not in ("s", "S", "w", "W", "d", "D"):
        trail = f"LIT:{body[-1]}"
    elif body[-1] not in ")]?$^*+{}|\\":
        trail = f"LIT:{body[-1]}"
    if trail and not any(_tags_overlap(trail, qt) for qt in quant_tags):
        return True
    return False


def _has_catastrophic_backtracking(pattern: str) -> bool:
    """Detect classic ReDoS structures: nested quantifiers, overlapping repeated alternations, adjacent wildcards."""
    if not pattern:
        return False
    # Strip PHP-style outer delimiters like /.../i if present
    m_php = _PHP_DELIM_RE.match(pattern)
    if m_php:
        pattern = m_php.group(2)

    stack: list[dict[str, Any]] = []
    i = 0
    n = len(pattern)
    last_unb_tag = ""
    prev_atom_tag = ""

    def _cur_top() -> dict[str, Any] | None:
        return stack[-1] if stack else None

    while i < n:
        ch = pattern[i]
        atom = ""
        if ch == "\\":
            atom = pattern[i:i + 2]
            i += 2
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n:
                if pattern[j] == "\\":
                    j += 2
                    continue
                if pattern[j] == "]":
                    j += 1
                    break
                j += 1
            atom = pattern[i:j]
            i = j
        elif ch == "(":
            # Skip non-capturing / named / atomic / lookaround header
            is_atomic = False
            start_body = i + 1
            if i + 2 < n and pattern[i + 1] == "?":
                kind = pattern[i + 2]
                if kind == ":":
                    start_body = i + 3
                elif kind == ">":
                    is_atomic = True
                    start_body = i + 3
                elif kind in ("=", "!"):
                    start_body = i + 3
                elif kind == "P" and i + 3 < n and pattern[i + 3] == "<":
                    gt = pattern.find(">", i + 4)
                    start_body = (gt + 1) if gt > 0 else i + 4
                elif kind == "<" and i + 3 < n and pattern[i + 3] in ("=", "!"):
                    start_body = i + 4
            stack.append({
                "start": start_body,
                "branch_start": start_body,
                "branches": [],
                "has_unb": False,
                "quant_tags": [],
                "is_atomic": is_atomic,
            })
            last_unb_tag = ""
            i = start_body
            continue
        elif ch == "|":
            top = _cur_top()
            if top is not None:
                top["branches"].append(pattern[top["branch_start"]:i])
                top["branch_start"] = i + 1
            last_unb_tag = ""
            prev_atom_tag = ""
            i += 1
            continue
        elif ch == ")":
            if not stack:
                i += 1
                continue
            grp = stack.pop()
            grp["branches"].append(pattern[grp["branch_start"]:i])
            full_body = pattern[grp["start"]:i]
            is_unb, nxt = _read_quantifier(pattern, i + 1)
            if is_unb and not grp["is_atomic"]:
                if grp["has_unb"]:
                    if len(grp["branches"]) > 1 or not _group_has_disjoint_separator(full_body, grp["quant_tags"]):
                        return True
                if len(grp["branches"]) >= 2:
                    sigs = [_first_atom_of_branch(b) for b in grp["branches"]]
                    for a_idx in range(len(sigs)):
                        t1, null1 = sigs[a_idx]
                        if null1:
                            return True
                        for b_idx in range(a_idx + 1, len(sigs)):
                            t2, _null2 = sigs[b_idx]
                            if _tags_overlap(t1, t2):
                                return True
                parent = _cur_top()
                if parent is not None:
                    parent["has_unb"] = True
                    parent["quant_tags"].extend(grp["quant_tags"] or [_first_atom_of_branch(grp["branches"][0])[0]])
            elif grp["has_unb"]:
                parent = _cur_top()
                if parent is not None:
                    parent["has_unb"] = True
                    parent["quant_tags"].extend(grp["quant_tags"])
            last_unb_tag = ""
            prev_atom_tag = ""
            i = nxt
            continue
        else:
            atom = ch
            i += 1

        tag = _atom_class_tag(atom)
        is_unb, nxt = _read_quantifier(pattern, i)
        if is_unb:
            if last_unb_tag and _tags_overlap(last_unb_tag, tag):
                return True
            top = _cur_top()
            if top is not None:
                top["has_unb"] = True
                top["quant_tags"].append(tag)
            last_unb_tag = tag
            i = nxt
        else:
            last_unb_tag = ""
            if nxt != i:
                i = nxt
        prev_atom_tag = tag
    _ = prev_atom_tag
    return False


def match_safe_flag(code_line: str, safe_flags: list[str], *, allow_nofollow: bool = True) -> str:
    if not code_line or not safe_flags:
        return ""
    for flag in safe_flags:
        if flag == "shell=False":
            if has_shell_exec_risk(code_line):
                continue
            if re.search(r"""\bshell\s*=\s*False\b|\(\s*\[['"][^'"]+['"][^\]]*\]\s*\)""", code_line):
                return flag
        elif flag == "O_NOFOLLOW" and not allow_nofollow:
            continue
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


def _classify_sink_stmt(
    stmt: Any,
    code_line: str,
    *,
    lang: str = "python",
    has_db_context: bool = False,
    sink_tables: tuple[Any, ...] | None = None,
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
                    if cand_name.endswith("." + raw_name) and re.search(rf"\b{re.escape(cand_name)}\s*\(", code_line):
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
        if vtype == "sql_injection" and meta.get("safe_if_const_args") and _is_const_sql_call(code_line):
            return None
        if vtype == "untrusted_cwd" and code_line and _LOG_LINE_RE.search(code_line):
            return None
        if vtype == "command_injection" and raw_name == "exec" and code_line and re.search(r"/[^/\s]+/[gimsuy]*\.exec\s*\(", code_line):
            return None
        if vtype == "resource_exhaustion" and (label in _REGEX_SINK_LABELS or raw_name in _REGEX_SINK_LABELS):
            is_lit, lit_pat = _extract_first_arg_literal(code_line, label.rsplit(".", 1)[-1])
            if is_lit:
                if lang_key in _RE2_SAFE_LANGS:
                    return None
                if _has_catastrophic_backtracking(lit_pat):
                    meta = {**meta, "redos_literal": True}
                    return vtype, label, meta
                return None
        if label in _FIRST_ARG_LITERAL_SKIP_CALLS:
            is_lit, _ = _extract_first_arg_literal(code_line, label.rsplit(".", 1)[-1])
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
                not stripped.startswith(("#", '"', "'"))
                and not _LOG_LINE_RE.search(code_line)
                and not _NON_SQL_LINE_RE.search(code_line)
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
    callee_guard_cache: dict[int, bool] = {}
    web_cache: dict[int, bool] = {}
    sh_cache: dict[int, tuple[Any, ...]] = {}
    unit_db: dict[str, bool] = {}

    for unit_id in loader.get_all_unit_ids():
        fp = resolve_file_path(loader, unit_id)
        if not fp or not matches_target_file(fp, targets_norm, root_dir):
            continue
        rel = rel_path(fp, root_dir)
        lang = _unit_lang(loader, unit_id, fp)
        mids = list(loader_get(loader, "convert_unit_id_to_method_ids", unit_id, default=()))
        has_db_ctx = unit_has_db_context(loader, unit_id, fp, unit_db, line_cache=line_cache)
        for mid in mids:
            mname = str(loader_get(loader, "convert_method_id_to_method_name", int(mid), default=""))
            if mname.startswith("%") and mname not in ("%unit_init", "%class_sinit"):
                continue
            display_mname = "<module>" if mname == "%unit_init" else ("<class>" if mname == "%class_sinit" else mname)
            is_web = is_web_handler_method(loader, int(mid), cache=web_cache, sh_cache=sh_cache, line_cache=line_cache)
            sids = list(loader_get(loader, "convert_method_id_to_stmt_ids", int(mid), default=()))
            for sid in sids:
                stmt = loader.get_stmt_gir(int(sid))
                if stmt is None:
                    continue
                ln = safe_line(stmt)
                code = cached_stmt_source(fp, stmt, line_cache)
                classified = _classify_sink_stmt(
                    stmt, code, lang=lang, has_db_context=has_db_ctx, sink_tables=sink_tables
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
