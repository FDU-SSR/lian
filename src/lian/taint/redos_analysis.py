"""Cross-language static ReDoS literal extractor and backtracking detector."""

from __future__ import annotations

import re
from typing import Any

_STR_PREFIX_RE = re.compile(r"^(?:rb|br|RB|BR|[rubRUB])(?=['\"])")
_PHP_DELIM_RE = re.compile(r"^([/#~@!%])(.*)\1[imsxADSUXJu]*$", re.DOTALL)
_JS_REGEX_LIT_RE = re.compile(r"^/(.*)/[dgimsuvy]*$", re.DOTALL)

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


