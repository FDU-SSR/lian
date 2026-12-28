#!/usr/bin/env python3
"""Lint the Lian Agent Skill directory (frontmatter, links, trigger words, required references)."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REQUIRED_REFERENCES = [
    "installation.md", "quickstart.md", "cli.md", "callgraph.md", "dataflow.md",
    "points-to.md", "taint.md", "workflows.md", "limitations.md",
]
REQUIRED_PHRASES = [
    "lian doctor", "lian status", "lian analyze", "确认", "不可信", "limitations.md", "workflows.md",
    "setup.py --detect",
]
REQUIRED_SCRIPTS = [
    "scripts/setup.sh", "scripts/setup.py", "scripts/runtime_detection.py",
    "scripts/host_registration.py", "scripts/mcp_probe.py", "scripts/platform_rules.py", "scripts/setup.cmd", "scripts/runtime_layout.py",
]
TRIGGER_WORDS = [
    "data flow", "call", "taint", "vulnerability", "impact", "patch",
    "数据流", "调用", "污点", "漏洞", "影响",
]
SUPPORTED_METADATA_KEYS = {"requires-lian"}


def parse_frontmatter(text: str):
    match = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not match:
        return None, ""
    return match.group(1), text[match.end():]


def check(skill_dir: Path) -> list[dict]:
    problems = []

    def add(check_name: str, ok: bool, detail: str):
        problems.append({"check": check_name, "ok": bool(ok), "detail": detail})

    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        add("skill_md_exists", False, f"{skill_md} not found")
        return problems
    text = skill_md.read_text(encoding="utf-8")
    front, body = parse_frontmatter(text)
    add("frontmatter", front is not None, "YAML frontmatter present" if front else "missing frontmatter")
    if front is None:
        return problems
    name_match = re.search(r"^name:\s*['\"]?([A-Za-z0-9._-]+)['\"]?\s*$", front, re.M)
    add("name", bool(name_match and name_match.group(1) == "lian"),
        f"name={name_match.group(1) if name_match else None}")
    desc_lines = []
    lines = front.splitlines()
    for index, line in enumerate(lines):
        if line.startswith("description:"):
            first = line.split(":", 1)[1].strip()
            if first and first not in (">", ">-", "|", "|-"):
                desc_lines.append(first)
            for following in lines[index + 1:]:
                if not following.startswith((" ", "\t")):
                    break
                desc_lines.append(following.strip())
            break
    description = " ".join(desc_lines)
    add("description_length", 40 <= len(description) <= 1024, f"{len(description)} chars")
    missing_triggers = [word for word in TRIGGER_WORDS if word.lower() not in description.lower()]
    add("description_triggers", not missing_triggers,
        "all scenario keywords present" if not missing_triggers else f"missing: {missing_triggers}")
    meta = re.search(r"^metadata:\s*\n((?:[ \t]+.*\n?)+)", front, re.M)
    requires = ""
    if meta:
        requires_match = re.search(r"requires-lian:\s*['\"]?([^'\"\n]+)['\"]?", meta.group(1))
        requires = requires_match.group(1).strip() if requires_match else ""
        keys = set(re.findall(r"^\s+([A-Za-z0-9_-]+):", meta.group(1), re.M))
        add("metadata_keys", keys <= SUPPORTED_METADATA_KEYS, f"keys={sorted(keys)}")
    add("requires_lian", bool(re.match(r"^>=\d+\.\d+\.\d+$", requires)), f"requires-lian={requires or None}")
    add("skill_length", len(text.splitlines()) <= 300, f"{len(text.splitlines())} lines")
    missing_phrases = [phrase for phrase in REQUIRED_PHRASES if phrase not in text]
    add("required_phrases", not missing_phrases,
        "all required workflow/security phrases present" if not missing_phrases else f"missing: {missing_phrases}")

    refs_dir = skill_dir / "references"
    missing_refs = [name for name in REQUIRED_REFERENCES if not (refs_dir / name).is_file()]
    add("required_references", not missing_refs, f"missing: {missing_refs or 'none'}")

    link_problems = []
    for md in sorted(skill_dir.rglob("*.md")):
        content = md.read_text(encoding="utf-8")
        for target in re.findall(r"\[[^\]]*\]\(([^)]+)\)", content):
            target = target.strip().split()[0].strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            path_part = target.split("#", 1)[0]
            if path_part.startswith("/"):
                link_problems.append(f"{md.relative_to(skill_dir)}: absolute link {target}")
                continue
            resolved = (md.parent / path_part).resolve()
            try:
                resolved.relative_to(skill_dir.resolve())
            except ValueError:
                link_problems.append(f"{md.relative_to(skill_dir)}: link escapes Skill directory: {target}")
                continue
            if not resolved.exists():
                link_problems.append(f"{md.relative_to(skill_dir)}: missing link target {target}")
        for ref in re.findall(r"`(references/[A-Za-z0-9._/-]+)`", content):
            if not (skill_dir / ref).exists():
                link_problems.append(f"{md.relative_to(skill_dir)}: missing referenced file {ref}")
    add("links", not link_problems, "; ".join(link_problems) or "all relative links resolve inside the Skill")

    unsafe = []
    for path in list(skill_dir.rglob("*.md")) + list((skill_dir / "scripts").glob("*")) if (skill_dir / "scripts").is_dir() else list(skill_dir.rglob("*.md")):
        if not path.is_file():
            continue
        content = path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"(curl|wget)\s+[^\n|]*\|\s*(bash|sh)\b", content):
            unsafe.append(str(path.relative_to(skill_dir)))
    add("no_unpinned_pipe_install", not unsafe, f"unsafe pipe install in: {unsafe}" if unsafe else "none found")

    for script in REQUIRED_SCRIPTS:
        add(f"script_{Path(script).name}", (skill_dir / script).is_file(),
            f"{script} {'present' if (skill_dir / script).is_file() else 'missing'}")
    release_path = skill_dir / "release.json"
    release_ok, release_detail = False, "missing release.json"
    if release_path.is_file():
        try:
            import json as _json
            release = _json.loads(release_path.read_text(encoding="utf-8"))
            release_ok = bool(release.get("version") and release.get("requires_lian") and release.get("package")
                              and isinstance(release.get("platforms"), dict)
                              and "linux_x86_64" in release["platforms"])
            release_detail = (f"package={release.get('package')} version={release.get('version')} "
                              f"platforms={sorted(release.get('platforms', {}))}")
            if release_ok and requires and str(release.get("requires_lian")) != requires:
                release_ok = False
                release_detail += " (requires_lian differs from SKILL.md)"
        except ValueError as error:
            release_detail = f"invalid JSON: {error}"
    add("release_metadata", release_ok, release_detail)
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("skill_dir", nargs="?", default=str(Path(__file__).resolve().parent.parent / "skills" / "lian"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    results = check(Path(args.skill_dir).resolve())
    failed = [item for item in results if not item["ok"]]
    if args.json:
        print(json.dumps({"skill_dir": str(Path(args.skill_dir).resolve()), "ok": not failed,
                          "results": results}, ensure_ascii=False, indent=2))
    else:
        for item in results:
            print(f"[{'ok' if item['ok'] else 'FAILED'}] {item['check']}: {item['detail']}")
        print("skill lint:", "ok" if not failed else "failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
