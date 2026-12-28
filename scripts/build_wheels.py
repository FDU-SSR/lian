#!/usr/bin/env python3
"""Build platform-specific lian-analyzer wheels from this checkout.

Each wheel contains only the parser binaries for its target platform
(``LIAN_TARGET_PLATFORM`` filters ``lian/lib/<platform>/``). The build directory is
cleaned before every platform so artifacts from one platform cannot leak into another.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from lian.platform_rules import SUPPORTED_PLATFORMS, platform_key  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", action="append", choices=SUPPORTED_PLATFORMS,
                        help="target platform (repeatable; default: current platform)")
    parser.add_argument("--outdir", type=Path, default=ROOT / "dist")
    parser.add_argument("--python", default=sys.executable, help="Python used to run `python -m build`")
    args = parser.parse_args()
    platforms = args.platform or [platform_key()]
    args.outdir = args.outdir.expanduser().resolve()
    args.outdir.mkdir(parents=True, exist_ok=True)
    for platform in platforms:
        for stale in (ROOT / "build", ROOT / "src" / "lian_analyzer.egg-info"):
            if stale.exists():
                shutil.rmtree(stale, ignore_errors=True)
        env = dict(os.environ, LIAN_TARGET_PLATFORM=platform)
        command = [args.python, "-m", "build", "--wheel", "--outdir", str(args.outdir), str(ROOT)]
        print(f"[build] {platform}: {' '.join(command)}", flush=True)
        result = subprocess.run(command, env=env, text=True)
        if result.returncode != 0:
            return result.returncode
    for wheel in sorted(args.outdir.glob("lian_analyzer-*.whl")):
        print(wheel)
    return 0


if __name__ == "__main__":
    sys.exit(main())
