"""Core CFG dominator guard analysis and unguarded sensitive-operation scanning."""

from __future__ import annotations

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
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".c++": "cpp",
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
_WEB_HANDLER_BASE_RE = re.compile(
    r"(?:RequestHandler|BaseHandler|HTTPHandler|APIView|GenericAPIView|ViewSet|View|Controller|Resource|Endpoint|Servlet)$",
    re.IGNORECASE,
)
_WEB_HTTP_METHOD_NAMES = frozenset({
    "get", "post", "put", "patch", "delete", "head", "options",
    "index", "default", "dispatch", "handle", "serve", "call", "render",
})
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
_SQL_FRAGMENT_RE = re.compile(
    r"\b(SELECT\s+.+\s+FROM|INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|UPSERT\s+INTO|MERGE\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|EXPLAIN\s*\()",
    re.IGNORECASE,
)
_AMBIGUOUS_SQL_METHODS = frozenset({"execute", "executemany", "raw", "extra"})
_DB_CONTEXT_RE = re.compile(
    r"\b(sqlite3?|psycopg\d*|pymysql|mysql2?|sqlalchemy|django\.db|pyodbc|cx_Oracle|asyncpg|"
    r"database/sql|gorm|sqlx|pgx|sequelize|knex|typeorm|prisma|better-sqlite3|"
    r"PDO|mysqli|Doctrine|ActiveRecord|Sequel|rusqlite|diesel|tokio_postgres|sea_orm|"
    r"cursor|db_backend|RawSQL|SELECT\s+.+\s+FROM|INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b",
    re.IGNORECASE,
)
_DB_RECEIVER_RE = re.compile(
    r"(cursor|^cur$|_cur$|conn|connection|^db$|_db$|sql|engine|session|queryset|objects|\btx\b|(?:^|_)tx$|transaction)",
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
    "sanitize", "authorize", "require_", "assert_",
    "is_safe", "is_valid", "is_allowed",
)
_GUARD_CALL_EXACT = frozenset({"relative_to"})
_COND_ONLY_GUARD_CALLS = frozenset({"commonpath", "fullmatch", "is_relative_to"})
_AMBIGUOUS_SANITIZER_SHORT_NAMES = frozenset({"realpath", "resolve", "clean", "canonicalize"})
_ACCESS_CONTROL_VULN_TYPES = frozenset({
    "access_control", "broken_access_control", "auth_bypass", "missing_auth",
    "csrf", "privilege_escalation", "idor", "authorization",
})
_AUTH_GUARD_RE = re.compile(
    r"\b(auth\w*|login\w*|is_authenticated|is_staff|is_superuser|is_admin|"
    r"has_perm\w*|permission\w*|role\w*|forbid\w*|denied|csrf\w*|origin|token|require_\w+|"
    r"rate_?limit\w*|throttle\w*|staff_member_required|superuser_required|user_passes_test|"
    r"UseGuards|PreAuthorize|before_action)\b",
    re.IGNORECASE,
)
_SECURITY_GUARD_RE = re.compile(
    r"\b_*(validate\w*|verify\w*|check_perm\w*|check_auth\w*|check_access\w*|check_origin\w*|"
    r"check_path\w*|check_within\w*|check_boundary\w*|"
    r"auth\w*|login\w*|is_authenticated|is_staff|is_superuser|is_admin|has_perm\w*|"
    r"permission\w*|forbid\w*|denied|csrf\w*|origin|sanitize\w*|escape\w*|quote\w*|"
    r"commonpath|is_relative_to|relative_to|safe_join|secure_filename|isabs|"
    r"url_has_allowed_host_and_scheme|allowed_hosts|is_private|is_loopback|is_link_local|is_global|ip_address|"
    r"allowlist|whitelist|blocklist|reject|is_safe\w*|is_valid\w*|"
    r"is_allowed\w*|fullmatch|rate_?limit\w*|throttle\w*|"
    r"staff_member_required|superuser_required|user_passes_test|UseGuards|PreAuthorize|before_action)\b",
    re.IGNORECASE,
)
_PATH_PREFIX_GUARD_RE = re.compile(
    r"(?:startswith|startsWith|HasPrefix|str_starts_with|start_with\?|starts_with)\s*\([^)]*(?:base|root|dir|prefix|path|allowed)",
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
    text = str(raw_attrs).strip()
    if len(text) >= 2 and ((text[0] == "[" and text[-1] == "]") or (text[0] == "(" and text[-1] == ")")):
        text = text[1:-1]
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
    r"\b(?:startswith|startsWith|HasPrefix|str_starts_with|commonpath|is_relative_to|relative_to|"
    r"normpath|isabs|allowlist|whitelist|url_has_allowed_host_and_scheme|allowed_hosts|"
    r"is_private|is_loopback|is_link_local|ip_address|"
    r"escape|sanitize|quote|validate|verify|check_path|safe_join|secure_filename)\b",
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
    if short_norm in _COND_ONLY_GUARD_CALLS:
        # Boolean-returning checks only guard when tested inside a conditional/assert line (or GIR-only mock without source text).
        return (not code_line) or bool(re.match(r"^\s*(?:if|elif|assert|while|unless)\b", code_line))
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
    class_attrs_by_cid = {
        int(r.stmt_id): _split_method_attrs(getattr(r, "attrs", ""))
        for r in sh
        if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND
    }
    for row in sh:
        if int(getattr(row, "stmt_id", -1)) != mid:
            continue
        sc_id = int(getattr(row, "scope_id", -1))
        attrs = list(dict.fromkeys([*_split_method_attrs(getattr(row, "attrs", "")), *class_attrs_by_cid.get(sc_id, ())]))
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
    if sid not in g:
        return dec_guards
    if sid not in idom:
        # Disconnected block (e.g., except/finally handler): compute dominators from its component's zero-in entries.
        zero_in = [n for n in g.nodes() if g.in_degree(n) == 0 and n != _VIRTUAL_ENTRY]
        if not zero_in:
            return dec_guards
        g2 = g.copy()
        if _VIRTUAL_ENTRY not in g2:
            g2.add_node(_VIRTUAL_ENTRY)
        for e in zero_in:
            g2.add_edge(_VIRTUAL_ENTRY, e)
        try:
            idom = nx.immediate_dominators(g2, _VIRTUAL_ENTRY)
            g = g2
        except nx.NetworkXError:
            return dec_guards
        if sid not in idom:
            return dec_guards

    target_stmt = loader.get_stmt_gir(sid)
    target_fp = resolve_file_path(loader, loader.convert_stmt_id_to_unit_id(sid)) if target_stmt is not None else ""
    target_code = cached_stmt_source(target_fp, target_stmt, line_cache) if target_stmt is not None else ""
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
        if op in ("if_stmt", "switch_stmt", "assert_stmt"):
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
            else:
                branch = "assert"
            key = (fp, ln, "cfg_branch_guard", branch)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            code = cached_stmt_source(fp, d_stmt, line_cache)
            cond = get_gir_str(d_stmt)
            guard_text = code or cond
            has_sec = bool(_SECURITY_GUARD_RE.search(guard_text) or _PATH_PREFIX_GUARD_RE.search(guard_text))
            is_auth = bool(_AUTH_GUARD_RE.search(guard_text))
            has_non_auth_sec = bool(_NON_AUTH_SEC_RE.search(guard_text) or _PATH_PREFIX_GUARD_RE.search(guard_text))
            relevant = is_auth or not target_idents or bool(_extract_idents(guard_text) & target_idents)
            guard_entry: dict[str, Any] = {
                "file_path": fp, "line": ln, "stmt_id": int(d),
                "kind": "cfg_branch_guard", "branch": branch,
                "is_security_guard": bool(has_sec and relevant),
                "condition": cond, "code": code,
            }
            if is_auth and not has_non_auth_sec:
                guard_entry["guard_scope"] = "access_control"
            guard_entry["is_security_guard"] = _guard_applies_to_vuln(guard_entry, vuln_type)
            guards.append(guard_entry)
        else:
            call_code = cached_stmt_source(fp, d_stmt, line_cache)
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
                call_entry["is_security_guard"] = _guard_applies_to_vuln(call_entry, vuln_type)
                guards.append(call_entry)
    return guards


def format_guards_rel(loader: Any, guards: list[dict[str, Any]], root_dir: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for g in guards:
        entry: dict[str, Any] = {
            "file": rel_path(str(g.get("file_path") or ""), root_dir),
            "line": g.get("line"),
            "kind": g.get("kind"),
            "branch": g.get("branch"),
            "is_security_guard": bool(g.get("is_security_guard", False)),
            "code": g.get("code") or g.get("condition") or "",
        }
        if g.get("guard_scope"):
            entry["guard_scope"] = g["guard_scope"]
        out.append(entry)
    return out


_GENERIC_BASE_NAMES = frozenset({
    "", "virtual_parent", "object", "type", "ABC", "ABCMeta", "Exception", "BaseException",
    "Protocol", "Generic", "NamedTuple", "TypedDict", "Enum",
})
_CLASS_BASES_PY_RE = re.compile(r"^\s*class\s+[A-Za-z_]\w*\s*\(([^)]+)\)", re.DOTALL)
_CLASS_BASES_EXTENDS_RE = re.compile(
    r"\b(?:class|interface)\s+[A-Za-z_\\][\w\\]*(?:\s+extends\s+([^{;]+?))?(?:\s+implements\s+([^{;]+?))?\s*(?:\{|$)",
    re.DOTALL,
)
_CLASS_BASES_RUBY_RE = re.compile(r"^\s*class\s+[A-Za-z_][\w:]*\s*<\s*([A-Za-z_][\w:]*)")
_WEB_PARAM_TYPE_RE = re.compile(
    r"\b(?:HttpRequest|Request|ResponseWriter|GinContext|EchoContext|ServerRequest|WebRequest|Context)\b"
)


def _valid_base_name(raw: Any) -> str:
    sn = str(raw or "").strip()
    if not sn or sn.startswith("%") or sn in _GENERIC_BASE_NAMES:
        return ""
    return sn


def _parse_class_header_bases(fp: str, ln: int, line_cache: dict[str, list[str]]) -> set[str]:
    lines = line_cache.get(fp)
    if lines is None:
        try:
            with open(fp, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            lines = []
        line_cache[fp] = lines
    if ln < 1 or ln > len(lines):
        return set()
    chunk = "\n".join(lines[ln - 1:min(len(lines), ln + 5)])
    first = lines[ln - 1]
    out: set[str] = set()
    m_py = _CLASS_BASES_PY_RE.match(chunk)
    if m_py:
        for part in m_py.group(1).split(","):
            seg = part.strip()
            if not seg or "=" in seg or seg.startswith("*"):
                continue
            bn = _valid_base_name(seg.split("[", 1)[0])
            if bn and "(" not in bn:
                out.add(bn)
        return out
    m_rb = _CLASS_BASES_RUBY_RE.match(first)
    if m_rb:
        bn = _valid_base_name(m_rb.group(1))
        if bn:
            out.add(bn)
        return out
    m_ex = _CLASS_BASES_EXTENDS_RE.search(chunk)
    if m_ex and (m_ex.group(1) or m_ex.group(2)):
        for grp in (m_ex.group(1), m_ex.group(2)):
            if not grp:
                continue
            for part in grp.split(","):
                bn = _valid_base_name(part.split("<", 1)[0].strip().lstrip("\\"))
                if bn and "(" not in bn:
                    out.add(bn)
    return out


def class_base_names(
    loader: Any,
    class_id: int,
    *,
    type_graph_cache: dict[int, set[str]] | None = None,
    fp: str = "",
    line_cache: dict[str, list[str]] | None = None,
    transitive: bool = True,
) -> frozenset[str]:
    """Return base class names (direct + transitive, filtering %vv* temps) with multi-line header fallback."""
    if class_id <= 0:
        return frozenset()
    tg_edges: dict[int, set[int]] = {}
    tg = loader_get(loader, "get_type_graph") if hasattr(loader, "get_type_graph") else None
    graph = getattr(tg, "graph", None) if tg is not None else None
    if type_graph_cache is not None and -1 not in type_graph_cache:
        type_graph_cache[-1] = set()
        if graph is not None and graph.number_of_edges() > 0:
            for child_id, parent_id, data in graph.edges(data=True):
                edge = data.get("weight") if isinstance(data, dict) else data
                bn = _valid_base_name(getattr(edge, "parent_name", ""))
                if bn:
                    type_graph_cache.setdefault(int(child_id), set()).add(bn)
                if isinstance(parent_id, int) and parent_id > 0:
                    tg_edges.setdefault(int(child_id), set()).add(int(parent_id))
    elif graph is not None and transitive and graph.number_of_edges() > 0:
        for child_id, parent_id, _data in graph.edges(data=True):
            if isinstance(parent_id, int) and parent_id > 0:
                tg_edges.setdefault(int(child_id), set()).add(int(parent_id))

    lc = line_cache if line_cache is not None else {}
    names: set[str] = set()
    visited: set[int] = set()
    stack: list[tuple[int, int]] = [(int(class_id), 0)]
    while stack:
        cid, depth = stack.pop()
        if cid in visited or depth > 8:
            continue
        visited.add(cid)
        direct: set[str] = set()
        if type_graph_cache is not None:
            direct.update(bn for b in type_graph_cache.get(cid, ()) if (bn := _valid_base_name(b)))
        elif graph is not None and graph.has_node(cid):
            for _child_id, parent_id, data in graph.out_edges(cid, data=True):
                edge = data.get("weight") if isinstance(data, dict) else data
                bn = _valid_base_name(getattr(edge, "parent_name", ""))
                if bn:
                    direct.add(bn)
                if transitive and isinstance(parent_id, int) and parent_id > 0:
                    tg_edges.setdefault(cid, set()).add(int(parent_id))
        if not direct:
            cstmt = loader_get(loader, "get_stmt_gir", cid)
            raw_supers = getattr(cstmt, "supers", None) if cstmt is not None else None
            if raw_supers:
                items = _split_method_attrs(raw_supers) if isinstance(raw_supers, str) else list(raw_supers) if isinstance(raw_supers, (list, tuple, set)) else []
                for s in items:
                    bn = _valid_base_name(s)
                    if bn:
                        direct.add(bn)
            if not direct and cstmt is not None:
                c_fp = fp if cid == int(class_id) else resolve_file_path(loader, loader_get(loader, "convert_stmt_id_to_unit_id", cid))
                ln = safe_line(cstmt)
                if c_fp and ln:
                    direct.update(_parse_class_header_bases(c_fp, ln, lc))
        names.update(direct)
        if not transitive:
            break
        for pid in tg_edges.get(cid, ()):
            if pid not in visited:
                stack.append((pid, depth + 1))
        if graph is not None and graph.has_node(cid):
            for _c, pid in graph.out_edges(cid):
                if isinstance(pid, int) and pid > 0 and pid not in visited:
                    stack.append((pid, depth + 1))
    return frozenset(names)


def is_web_handler_method(
    loader: Any,
    mid: int | None,
    *,
    cache: dict[int, bool] | None = None,
    sh_cache: dict[int, tuple[Any, ...]] | None = None,
    line_cache: dict[str, list[str]] | None = None,
    type_graph_cache: dict[int, set[str]] | None = None,
) -> bool:
    """Return True if method carries a web route decorator, HTTP request param, or Web handler base class."""
    if mid is None or int(mid) <= 0:
        return False
    imid = int(mid)
    if cache is not None and imid in cache:
        return cache[imid]
    is_web = False
    raw_uid = loader_get(loader, "convert_stmt_id_to_unit_id", imid)
    uid = int(raw_uid) if raw_uid is not None else -1
    fp = resolve_file_path(loader, uid) if uid >= 0 else ""
    mname = ""
    enclosing_cid = -1
    if uid >= 0:
        sh = _cached_scope_hierarchy(loader, uid, sh_cache)
        unit_classes = {
            int(r.stmt_id) for r in sh if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND
        }
        for row in sh:
            if int(getattr(row, "stmt_id", -1)) == imid:
                mname = str(getattr(row, "name", "") or "").strip()
                sc_id = int(getattr(row, "scope_id", -1))
                if sc_id in unit_classes:
                    enclosing_cid = sc_id
                attrs = _split_method_attrs(getattr(row, "attrs", ""))
                if any(_WEB_ROUTE_DEC_RE.search(a.split("(", 1)[0].split(":", 1)[0].strip()) for a in attrs):
                    is_web = True
                break
    if not is_web and enclosing_cid > 0 and mname and not mname.startswith(("_", "%")):
        if mname.lower() in _WEB_HTTP_METHOD_NAMES:
            bases = class_base_names(loader, enclosing_cid, type_graph_cache=type_graph_cache, fp=fp, line_cache=line_cache)
            if any(_WEB_HANDLER_BASE_RE.search(re.split(r"[.:\\]", b)[-1]) for b in bases):
                is_web = True
    if not is_web:
        sids = list(loader_get(loader, "convert_method_id_to_stmt_ids", imid, default=()))
        p_idx = 0
        for sid in sids:
            st = loader_get(loader, "get_stmt_gir", int(sid))
            if st is None or str(getattr(st, "operation", "") or "") != "parameter_decl":
                if p_idx > 0:
                    break
                continue
            pname = str(getattr(st, "name", "") or "").strip().lower()
            if pname in ("self", "cls", "this", "%this", ""):
                continue
            ptype = str(getattr(st, "data_type", "") or "").strip()
            if (ptype and _WEB_PARAM_TYPE_RE.search(ptype)) or is_web_param_decl(st, fp, line_cache, p_idx):
                is_web = True
                break
            p_idx += 1
            if p_idx > 2:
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
    sink_mid = loader_get(loader, "convert_stmt_id_to_method_id", int(sink_sid)) if sink_sid else None
    tg_cache: dict[int, set[str]] = {}
    is_web = (
        is_web_handler_method(loader, src_mid, cache=web_cache, sh_cache=sh_cache, line_cache=line_cache, type_graph_cache=tg_cache)
        or is_web_handler_method(loader, sink_mid, cache=web_cache, sh_cache=sh_cache, line_cache=line_cache, type_graph_cache=tg_cache)
    )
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
