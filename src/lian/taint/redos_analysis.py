"""Cross-language static ReDoS literal extractor and backtracking detector."""

from __future__ import annotations

import re
from typing import Any

_STR_PREFIX_RE = re.compile(r"^(?:rb|br|RB|BR|[rubRUB])(?=['\"])")
_RUST_RAW_STR_RE = re.compile(r'^r(#+)"(.*?)"\1', re.DOTALL)
_PHP_DELIM_RE = re.compile(r"^([/#~@!%])(.*)\1[imsxADSUXJu]*$", re.DOTALL)
_JS_REGEX_LIT_RE = re.compile(r"^/(.*)/[dgimsuvy]*$", re.DOTALL)
_CONST_ASSIGN_RE = re.compile(
    r"^\s*(?:(?:export|pub(?:\([^)]*\))?|private|public|protected|static|readonly|const|final|let|var)\s+)*"
    r"\$?([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=\n]+)?=\s*(.+)$"
)
_IDENT_PATH_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*(?:\.|::))*([A-Za-z_][A-Za-z0-9_]*)$")
_FSTR_INTERP_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _advance_quote(text: str, i: int, quote: str | None) -> tuple[int, str | None, bool]:
    """Step over string delimiters and escaped chars; return (next_i, next_quote, consumed)."""
    ch = text[i]
    if quote:
        if ch == "\\" and quote != "`":
            return i + 2, quote, True
        if text.startswith(quote, i):
            return i + len(quote), None, True
        return i + 1, quote, True
    if text.startswith(("'''", '"""'), i):
        return i + 3, text[i:i + 3], True
    if ch in ("'", '"', "`"):
        return i + 1, ch, True
    return i, None, False


def _strip_inline_comment(text: str) -> str:
    """Strip trailing Python '#' or C-style '//' comment outside quotes."""
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ni, quote, consumed = _advance_quote(text, i, quote)
        if consumed:
            i = ni
            continue
        ch = text[i]
        if ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _unwrap_outer_parens(text: str) -> str:
    s = text.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        quote: str | None = None
        wraps_all = True
        i = 0
        while i < len(s):
            ni, quote, consumed = _advance_quote(s, i, quote)
            if consumed:
                i = ni
                continue
            ch = s[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    wraps_all = False
                    break
            i += 1
        if wraps_all and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _parse_str_literal_expr(expr: str, const_map: dict[str, str] | None = None) -> tuple[bool, str]:
    """Parse a static string literal, regex literal, const name, simple f-string, or '+'-concatenation."""
    arg = _unwrap_outer_parens(_strip_inline_comment(expr).rstrip(";").strip())
    if not arg:
        return False, ""
    if arg.startswith("/"):
        m_rx = _JS_REGEX_LIT_RE.match(arg)
        return (True, m_rx.group(1)) if m_rx else (False, "")

    def _scan_one_segment(seg: str) -> tuple[bool, str]:
        s = _unwrap_outer_parens(seg.strip())
        if not s:
            return False, ""
        # Check pure identifier or Class./self./cls./this./Self::CONST
        m_id = _IDENT_PATH_RE.match(s)
        if m_id and const_map:
            name = m_id.group(1)
            if name in const_map:
                return True, const_map[name]
            return False, ""
        # Scan 1+ adjacent string literals separated only by whitespace.
        pos = 0
        parts: list[str] = []
        while pos < len(s):
            while pos < len(s) and s[pos].isspace():
                pos += 1
            if pos >= len(s):
                break
            m_rust = _RUST_RAW_STR_RE.match(s[pos:])
            if m_rust:
                parts.append(m_rust.group(2))
                pos += m_rust.end()
                continue
            is_fstr = False
            m_fpref = re.match(r"^(?:rf|fr|RF|FR|[fF])(?=['\"])", s[pos:])
            if m_fpref:
                is_fstr = True
                pos += m_fpref.end()
            else:
                m_pref = _STR_PREFIX_RE.match(s[pos:])
                if m_pref:
                    pos += m_pref.end()
                elif s[pos] not in ("'", '"', "`"):
                    return False, ""
            if s.startswith(("'''", '"""'), pos):
                delim = s[pos:pos + 3]
            elif pos < len(s) and s[pos] in ("'", '"', "`"):
                delim = s[pos]
            else:
                return False, ""
            pos += len(delim)
            start_body = pos
            closed = False
            while pos < len(s):
                if s[pos] == "\\" and delim != "`":
                    pos += 2
                    continue
                if s.startswith(delim, pos):
                    body = s[start_body:pos]
                    if delim == "`" and "${" in body:
                        return False, ""
                    if is_fstr:
                        if not const_map:
                            return False, ""
                        ok_all = True
                        def _sub_f(mf: re.Match[str]) -> str:
                            nonlocal ok_all
                            nm = mf.group(1)
                            if nm in const_map:
                                return const_map[nm]
                            ok_all = False
                            return mf.group(0)
                        body = _FSTR_INTERP_RE.sub(_sub_f, body)
                        if not ok_all or ("{" in body and re.search(r"\{[A-Za-z_][^}]*\}", body)):
                            return False, ""
                    parts.append(body)
                    pos += len(delim)
                    closed = True
                    break
                pos += 1
            if not closed:
                return False, ""
        return (True, "".join(parts)) if parts else (False, "")

    # Split on top-level '+' only (respecting quotes and brackets).
    if "+" in arg:
        chunks: list[str] = []
        buf_start = 0
        quote: str | None = None
        depth = 0
        i = 0
        while i < len(arg):
            ni, quote, consumed = _advance_quote(arg, i, quote)
            if consumed:
                i = ni
                continue
            ch = arg[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}" and depth > 0:
                depth -= 1
            elif ch == "+" and depth == 0:
                chunks.append(arg[buf_start:i])
                buf_start = i + 1
            i += 1
        chunks.append(arg[buf_start:])
        if len(chunks) > 1:
            combined: list[str] = []
            for ch_expr in chunks:
                ok_c, val_c = _parse_str_literal_expr(ch_expr, const_map=const_map)
                if not ok_c:
                    return False, ""
                combined.append(val_c)
            return True, "".join(combined)
    return _scan_one_segment(arg)


def extract_unit_str_constants(
    fp: str,
    line_cache: dict[str, list[str]],
    *,
    base_consts: dict[str, str] | None = None,
) -> dict[str, str]:
    """Extract constant string assignments (multi-line, annotated, class-level, 2-pass forward refs)."""
    seed = dict(base_consts or {})
    if not fp:
        return seed
    lines = line_cache.get(fp)
    if lines is None:
        try:
            with open(fp, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            lines = []
        line_cache[fp] = lines
    candidates: list[tuple[str, str]] = []
    i = 0
    n = len(lines)
    while i < n:
        ln = lines[i]
        m = _CONST_ASSIGN_RE.match(ln)
        if m:
            name = m.group(1)
            rhs = _strip_inline_comment(m.group(2)).rstrip(";").strip()
            if name.isupper() or name.startswith(("PATTERN_", "RE_", "REGEX_")) or (rhs and rhs[0] in ("'", '"', "`", "r", "b", "f")):
                if rhs.startswith("(") and not rhs.endswith(")"):
                    buf = [rhs[1:]]
                    for j in range(1, min(20, n - i)):
                        nxt = _strip_inline_comment(lines[i + j]).strip()
                        if nxt.endswith((")", "),", ");")):
                            tail = nxt[:-2] if nxt.endswith(("),", ");")) else nxt[:-1]
                            if tail.strip():
                                buf.append(tail.strip())
                            break
                        if nxt:
                            buf.append(nxt)
                    candidates.append((name, " ".join(buf)))
                elif rhs.startswith(('"""', "'''", 'r"""', "r'''", 'b"""', "b'''")) and rhs.count(rhs[-3:] if len(rhs) >= 3 else '"""') < 2:
                    q = '"""' if '"""' in rhs[:4] else "'''"
                    buf = [rhs]
                    for j in range(1, min(20, n - i)):
                        buf.append(lines[i + j])
                        if q in lines[i + j]:
                            break
                    candidates.append((name, "\n".join(buf)))
                else:
                    candidates.append((name, rhs))
        i += 1
    local_consts: dict[str, str] = {}
    for _pass in range(2):
        changed = False
        cur_map = {**seed, **local_consts} if seed else local_consts
        for name, expr in candidates:
            if name in local_consts:
                continue
            ok, val = _parse_str_literal_expr(expr, const_map=cur_map)
            if ok:
                local_consts[name] = val
                changed = True
                if seed:
                    cur_map = {**seed, **local_consts}
        if not changed:
            break
    return {**seed, **local_consts} if seed else local_consts


def _split_call_args(call_text: str, short_name: str) -> list[str]:
    """Extract top-level argument expressions for the first call matching short_name(...)."""
    if not call_text or not short_name:
        return []
    m = re.search(rf"\b{re.escape(short_name)}\s*\(", call_text)
    if not m:
        return []
    args: list[str] = []
    start = i = m.end()
    n = len(call_text)
    depth_p = depth_b = depth_c = 0
    quote: str | None = None
    closed = False
    while i < n:
        ni, quote, consumed = _advance_quote(call_text, i, quote)
        if consumed:
            i = ni
            continue
        ch = call_text[i]
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            if depth_p == 0 and depth_b == 0 and depth_c == 0:
                tail = call_text[start:i].strip()
                if tail:
                    args.append(tail)
                closed = True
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
            seg = call_text[start:i].strip()
            if seg:
                args.append(seg)
            start = i + 1
        i += 1
    if not closed:
        tail = call_text[start:].strip()
        if tail:
            args.append(tail)
    return args


def _extract_arg_literal(
    call_text: str,
    short_name: str,
    arg_index: int = 0,
    *,
    const_map: dict[str, str] | None = None,
) -> tuple[bool, str]:
    args = _split_call_args(call_text, short_name)
    if arg_index >= len(args):
        return False, ""
    raw_arg = args[arg_index].strip()
    m_kw = re.match(r"^[A-Za-z_]\w*\s*=\s*(.+)$", raw_arg, re.DOTALL)
    if m_kw and not raw_arg.startswith(("'", '"', "`")):
        raw_arg = m_kw.group(1).strip()
    return _parse_str_literal_expr(raw_arg, const_map=const_map)


def _extract_first_arg_literal(
    call_text: str,
    short_name: str,
    *,
    const_map: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Extract static literal (or known same-file constant / '+'-concatenation) for first call arg."""
    return _extract_arg_literal(call_text, short_name, 0, const_map=const_map)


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
            return f"NEG:{body[1:]}"
        if re.search(r"a-z|A-Z|\\w", body):
            return "WORD"
        if re.search(r"0-9|\\d", body):
            return "DIGIT"
        if re.search(r"\\s| ", body):
            return "SPACE"
        return f"CLASS:{body}"
    return f"LIT:{atom[0]}"


def _neg_excludes_tag(neg_body: str, other: str) -> bool:
    if other.startswith("LIT:"):
        ch = other[4:]
        if not ch:
            return False
        if ch in neg_body or f"\\{ch}" in neg_body:
            return True
        if ch.isspace() and "\\s" in neg_body:
            return True
        if (ch.isalnum() or ch == "_") and "\\w" in neg_body:
            return True
        if ch.isdigit() and "\\d" in neg_body:
            return True
        return False
    if other in ("\\s", "SPACE") and "\\s" in neg_body:
        return True
    if other in ("\\w", "WORD") and "\\w" in neg_body:
        return True
    if other in ("\\d", "DIGIT") and "\\d" in neg_body:
        return True
    return False


def _tags_overlap(t1: str, t2: str) -> bool:
    if not t1 or not t2:
        return False
    if t1 == t2 or "ANY" in (t1, t2):
        return True
    if t1.startswith("NEG:"):
        return not _neg_excludes_tag(t1[4:], t2)
    if t2.startswith("NEG:"):
        return not _neg_excludes_tag(t2[4:], t1)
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
    while s.startswith("("):
        m_grp = re.match(r"^\((?:\?(?::|>|[imsx-]+:|P?<[^>]+>))?", s)
        s = s[m_grp.end():] if m_grp else s[1:]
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
                elif kind == "<":
                    gt = pattern.find(">", i + 3)
                    start_body = (gt + 1) if gt > 0 else i + 3
                elif kind in "imsxauL-":
                    m_fl = re.match(r"\(\?[imsxauL-]+(:?)", pattern[i:])
                    if m_fl:
                        if m_fl.group(1) == ":":
                            start_body = i + m_fl.end()
                        else:
                            i += m_fl.end()
                            if i < n and pattern[i] == ")":
                                i += 1
                            continue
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


