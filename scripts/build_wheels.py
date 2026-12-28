#!/usr/bin/env python3
"""Build the Skill runtime from a temporary copy of the committed Lian source."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INTEGRATION = ROOT / "integrations" / "lian-skill"
RUNTIME = INTEGRATION / "runtime"
sys.path.insert(0, str(ROOT / "skills" / "lian" / "scripts"))
from platform_rules import SUPPORTED_PLATFORMS, platform_key  # noqa: E402


def build(args, target: str, outdir: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="lian-skill-wheel-") as directory:
        temporary = Path(directory)
        checkout = temporary / "lian"
        archive_path = temporary / "source.zip"
        subprocess.run([
            "git", "-C", str(ROOT), "archive", "--format=zip", f"--output={archive_path}",
            "HEAD", "src", "lib", "default_settings", "LICENSE.txt", "setup.py",
        ], check=True)
        with zipfile.ZipFile(archive_path) as archive:
            archive.extractall(checkout)
        subprocess.run(["git", "apply", "--no-index", "--whitespace=nowarn",
                        str(RUNTIME / "engine.patch")], cwd=checkout, check=True)
        for name in ("lib", "default_settings"):
            (checkout / name).rename(checkout / "src" / "lian" / name)
        shutil.copytree(RUNTIME / "overlay", checkout, dirs_exist_ok=True)
        shutil.copyfile(INTEGRATION / "README.md", checkout / "README.md")
        if target == "windows_x86_64":
            command = [sys.executable, "scripts/build_parsers.py", "--platform", target]
            if args.grammar_cache:
                command.extend(["--cache-dir", str(args.grammar_cache.resolve())])
            if args.zig:
                command.extend(["--zig", args.zig])
            subprocess.run(command, cwd=checkout, check=True)
        subprocess.run([args.python, "-m", "build", "--wheel", "--outdir", str(outdir), str(checkout)],
                       env=dict(os.environ, LIAN_TARGET_PLATFORM=target), check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", action="append", choices=SUPPORTED_PLATFORMS,
                        help="target platform (repeatable; defaults to the current platform)")
    parser.add_argument("--outdir", type=Path, default=ROOT / "dist")
    parser.add_argument("--python", default=sys.executable, help="Python used to run the wheel build")
    parser.add_argument("--grammar-cache", type=Path, help="cache for the Windows parser build")
    parser.add_argument("--zig", help="Zig executable for the Windows parser build")
    args = parser.parse_args()
    outdir = args.outdir.expanduser().resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    for target in args.platform or [platform_key()]:
        build(args, target, outdir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
