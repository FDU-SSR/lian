#!/usr/bin/env python3
"""Build per-language tree-sitter parser binaries from pinned grammar commits.

Examples (run inside WSL/Linux):
    python3 scripts/build_parsers.py --platform linux_x86_64
    python3 scripts/build_parsers.py --platform windows_x86_64 --zig /path/to/zig
    python3 scripts/build_parsers.py --platform windows_x86_64 --output-dir /tmp/parsers

Windows builds need a Windows cross compiler. ``zig cc`` (from the ``ziglang`` PyPI
package) works: pass ``--zig`` or set ``LIAN_ZIG``. On a native Windows runner MSVC is
preferred when available.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "scripts" / "grammars.lock.json"
DEFAULT_OUTPUT_ROOT = ROOT / "src" / "lian" / "lib"
SUPPORTED_BUILD_PLATFORMS = ("linux_x86_64", "windows_x86_64")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_grammar(language: str, info: dict, cache_dir: Path) -> Path:
    subdir = info.get("subdir")
    target = cache_dir / language / (f"{info['commit']}-repo" if subdir else info["commit"])
    source_dir = target / subdir if subdir else target
    if (source_dir / "src" / "parser.c").is_file():
        return source_dir
    cache_dir.mkdir(parents=True, exist_ok=True)
    url = f"https://github.com/{info['repo']}/archive/{info['commit']}.tar.gz"
    archive = cache_dir / f"{language}-{info['commit']}.tar.gz"
    print(f"[fetch] {language} {info['repo']}@{info['commit'][:12]}", flush=True)
    if not archive.is_file():
        with urllib.request.urlopen(url, timeout=120) as response, archive.open("wb") as handle:
            shutil.copyfileobj(response, handle)
    with tempfile.TemporaryDirectory(dir=str(cache_dir), prefix=f"extract-{language}-") as scratch:
        with tarfile.open(archive, "r:gz") as tar:
            members = []
            for member in tar.getmembers():
                name = Path(member.name)
                if name.is_absolute() or ".." in name.parts:
                    continue
                members.append(member)
            tar.extractall(scratch, members=members)
        extracted = next(Path(scratch).iterdir())
        if not ((extracted / subdir if subdir else extracted) / "src" / "parser.c").is_file():
            raise SystemExit(f"{language}: parser.c not found in {info['repo']}@{info['commit']}")
        target.parent.mkdir(parents=True, exist_ok=True)
        # Copy the whole repository so grammars with shared headers (typescript/php) keep them.
        shutil.copytree(extracted, target, dirs_exist_ok=True)
    return source_dir




def zig_prefix(args) -> list[str]:
    explicit = args.zig or os.environ.get("LIAN_ZIG")
    if explicit:
        return shlex.split(explicit)
    found = shutil.which("zig")
    if found:
        return [found]
    probe = subprocess.run([sys.executable, "-m", "ziglang", "version"], text=True, capture_output=True)
    if probe.returncode == 0:
        return [sys.executable, "-m", "ziglang"]
    return []


def compiler_version(prefix: list[str] | None, fallback: str) -> str:
    if prefix:
        try:
            result = subprocess.run([*prefix, "version"], text=True, capture_output=True, timeout=30)
            if result.returncode == 0 and result.stdout.strip():
                return f"{' '.join(prefix)} {result.stdout.strip()}"
        except (OSError, subprocess.SubprocessError):
            pass
    return fallback

def compiler_command(platform: str, args, sources: list[Path], source_dir: Path, output: Path) -> list[str]:
    includes = ["-Isrc"]
    if source_dir.name != source_dir.parent.name and (source_dir.parent / "common").is_dir():
        includes.append("-I..")
    if platform == "linux_x86_64":
        compiler = args.cc or os.environ.get("CC") or "cc"
        return [compiler, "-shared", "-fPIC", "-O2", *includes, *[str(p) for p in sources], "-o", str(output)]
    # windows_x86_64: use a Zig cross compiler (explicit --zig/LIAN_ZIG, zig on PATH,
    # or the ziglang Python package via `python -m ziglang`).
    prefix = zig_prefix(args)
    if prefix:
        return [*prefix, "cc", "-target", "x86_64-windows-gnu", "-shared", "-O2", *includes,
                *[str(p) for p in sources], "-Wl,--export-all-symbols", "-o", str(output)]
    compiler = args.cc or shutil.which("cl")
    if os.name == "nt" and compiler:
        return [compiler, "/nologo", "/LD", "/O2", "/Isrc", *[str(p) for p in sources], f"/Fe{output}"]
    raise SystemExit("Windows parser builds need --zig, LIAN_ZIG, zig on PATH, `pip install ziglang`, or MSVC cl")


def compile_language(language: str, info: dict, platform: str, cache_dir: Path, output_root: Path, args) -> dict:
    source_dir = fetch_grammar(language, info, cache_dir)
    src = source_dir / "src"
    sources = [src / "parser.c"]
    for extra in ("scanner.c", "scanner.cc", "scanner.cpp"):
        candidate = src / extra
        if candidate.is_file():
            sources.append(candidate)
            break
    output = output_root / platform / f"{language}{'.so' if platform == 'linux_x86_64' else '.dll'}"
    output.parent.mkdir(parents=True, exist_ok=True)
    command = compiler_command(platform, args, sources, source_dir, output)
    result = subprocess.run(command, cwd=source_dir, text=True, capture_output=True, timeout=900)
    if result.returncode != 0 or not output.is_file():
        raise SystemExit(f"{language} ({platform}) failed:\n{' '.join(command)}\n{result.stdout[-2000:]}\n{result.stderr[-2000:]}")
    for side in (output.with_suffix(".pdb"), source_dir / "parser.lib", source_dir / "parser.exp"):
        try:
            side.unlink()
        except OSError:
            pass
    info_out = {"language": language, "platform": platform, "repo": info["repo"], "commit": info["commit"],
                "license": info.get("license", ""), "file": output.name, "sha256": sha256(output),
                "size": output.stat().st_size, "compiler": command[0],
                "compiler_command": " ".join(command[:5])}
    print(f"[ok] {platform}/{output.name} {info_out['size']} bytes sha256={info_out['sha256'][:16]}", flush=True)
    return info_out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", action="append", choices=SUPPORTED_BUILD_PLATFORMS,
                        help="target platform (repeatable; default: current platform)")
    parser.add_argument("--languages", help="comma separated language list (default: all pinned)")
    parser.add_argument("--cache-dir", type=Path, default=Path.home() / ".cache" / "lian-grammars")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_ROOT)
    parser.add_argument("--record", type=Path, help="write build manifest JSON here")
    parser.add_argument("--cc", help="C compiler (Linux cc/gcc/clang or Windows cl)")
    parser.add_argument("--zig", help="zig executable/script for Windows cross builds")
    parser.add_argument("--list", action="store_true", help="print pinned grammars and exit")
    args = parser.parse_args()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))["languages"]
    if args.list:
        for language, info in lock.items():
            print(f"{language}: {info['repo']}@{info['commit']} ({info.get('license', '')})")
        return 0
    platforms = args.platform or [("windows_x86_64" if os.name == "nt" else "linux_x86_64")]
    languages = [name.strip() for name in args.languages.split(",") if name.strip()] if args.languages else list(lock)
    unknown = [name for name in languages if name not in lock]
    if unknown:
        raise SystemExit(f"unknown languages: {', '.join(unknown)}")
    records = []
    for platform in platforms:
        for language in languages:
            records.append(compile_language(language, lock[language], platform, args.cache_dir, args.output_dir, args))
    if args.record:
        args.record.parent.mkdir(parents=True, exist_ok=True)
        prefix = zig_prefix(args)
        lock_data = json.loads(LOCK.read_text(encoding="utf-8"))["languages"]
        args.record.write_text(json.dumps({
            "schema_version": 1, "lock": str(LOCK.relative_to(ROOT)),
            "lock_sha256": sha256(LOCK),
            "compiler": compiler_version(prefix, args.cc or "system compiler"),
            "grammars": {name: {"repo": info["repo"], "commit": info["commit"], "license": info.get("license", "")}
                         for name, info in lock_data.items()},
            "records": records}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
