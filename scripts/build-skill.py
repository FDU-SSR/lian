#!/usr/bin/env python3
"""Build the Linux Skill runtime and install it on Linux / WSL.

This is the single build/release script for the Lian Skill.  It builds the engine
wheel with the agent runtime from ``agent-runtime/`` and also orchestrates the
repository install so ``scripts/install-skill.sh`` stays a thin wrapper.

Commands:
    build-skill.py wheel      build dist/lian_analyzer-<version>-py3-none-linux_x86_64.whl
    build-skill.py installer  build the single-file dist/lian-skill-install.sh bundle
    build-skill.py all        build both artifacts
    build-skill.py install    build (when needed) and run the Skill installer

The build stages a temporary source copy from the committed engine inputs
(``git archive HEAD``) plus the working-tree README, applies the engine patch
from ``agent-runtime/engine.patch`` and maps the flattened runtime sources from
``agent-runtime/`` into the package before calling ``python -m build``.  Only
Linux x86_64 (including WSL 2 Ubuntu x86_64) is supported.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "agent-runtime"
RUNTIME_PACKAGE_ITEMS = ("agent", "api.py", "capabilities.json", "capabilities.py",
                         "entry.py", "platform_rules.py", "schemas", "util")
RUNTIME_ROOT_ITEMS = ("MANIFEST.in", "THIRD_PARTY_NOTICES.md", "licenses", "pyproject.toml")
SKILL_DIR = ROOT / "skills" / "lian"
SETUP_SCRIPT = SKILL_DIR / "setup.py"
DIST = ROOT / "dist"
PLATFORM = "linux_x86_64"
WHEEL_TAG = "py3-none-linux_x86_64"
BUNDLE_NAME = "lian-skill-install.sh"

IGNORE_NAMES = ("__pycache__", ".pytest_cache", "*.pyc", "*.pyo", ".DS_Store")


def _platform_rules():
    path = RUNTIME / "platform_rules.py"
    spec = importlib.util.spec_from_file_location("_lian_platform_rules", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load platform rules from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _build_python(requested: str | None) -> tuple[str, tempfile.TemporaryDirectory | None]:
    """Return an interpreter that can import ``build``, bootstrapping a temp venv if needed."""
    if requested:
        return requested, None
    check = subprocess.run([sys.executable, "-c", "import build"], capture_output=True, text=True)
    if check.returncode == 0:
        return sys.executable, None
    scratch = tempfile.TemporaryDirectory(prefix="lian-build-venv-")
    venv = Path(scratch.name) / "venv"
    created = subprocess.run([sys.executable, "-m", "venv", str(venv)], capture_output=True, text=True)
    if created.returncode:
        scratch.cleanup()
        raise SystemExit(
            "The build needs the Python 'build' package, and a temporary build venv could not be created.\n"
            f"{created.stderr.strip()}\nInstall python3-venv and retry, or pass --python <interpreter>."
        )
    python = venv / "bin" / "python"
    installed = subprocess.run(
        [str(python), "-m", "pip", "install", "--disable-pip-version-check", "build"],
        capture_output=True, text=True,
    )
    if installed.returncode:
        scratch.cleanup()
        raise SystemExit(
            "The build needs the Python 'build' package and it could not be installed.\n"
            f"{installed.stderr.strip()[-800:]}\nCheck network access or install 'build' manually."
        )
    return str(python), scratch


def _stage_checkout(stage: Path, scratch: Path) -> None:
    """Extract committed engine inputs (LF blobs) and the working-tree README."""
    archive = scratch / "source.zip"
    subprocess.run(
        [
            "git", "-C", str(ROOT), "archive", "--format=zip", f"--output={archive}", "HEAD",
            "src", "lib", "default_settings", "LICENSE.txt", "setup.py",
        ],
        check=True,
    )
    with zipfile.ZipFile(archive) as source:
        source.extractall(stage)
    shutil.copy2(ROOT / "README.md", stage / "README.md")


def _copy_agent_runtime(checkout: Path) -> None:
    """Map the flattened agent-runtime files into the temporary engine package."""
    package_target = checkout / "src" / "lian"
    items = [(name, package_target) for name in RUNTIME_PACKAGE_ITEMS]
    items += [(name, checkout) for name in RUNTIME_ROOT_ITEMS]
    for name, target_dir in items:
        source = RUNTIME / name
        if not source.exists():
            raise SystemExit(f"missing agent runtime file: {source}")
        target = target_dir / name
        if source.is_dir():
            shutil.copytree(source, target, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns(*IGNORE_NAMES))
        else:
            target_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)


def build_wheel(outdir: Path, python: str | None = None, log_stream=None) -> Path:
    outdir = outdir.expanduser().resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    build_python, scratch = _build_python(python)
    try:
        with tempfile.TemporaryDirectory(prefix="lian-skill-wheel-") as directory:
            scratch_dir = Path(directory)
            checkout = scratch_dir / "lian"
            checkout.mkdir()
            _stage_checkout(checkout, scratch_dir)
            subprocess.run(
                ["git", "apply", "--no-index", "--whitespace=nowarn", str(RUNTIME / "engine.patch")],
                cwd=checkout, check=True,
            )
            for name in ("lib", "default_settings"):
                version_target = checkout / "src" / "lian" / name
                if version_target.exists():
                    shutil.rmtree(version_target) if version_target.is_dir() else version_target.unlink()
                (checkout / name).rename(version_target)
            _copy_agent_runtime(checkout)
            env = dict(os.environ, LIAN_TARGET_PLATFORM=PLATFORM)
            output = {"stdout": log_stream, "stderr": log_stream} if log_stream is not None else {}
            result = subprocess.run(
                [build_python, "-m", "build", "--wheel", "--outdir", str(outdir), str(checkout)],
                env=env, **output,
            )
            if result.returncode:
                raise SystemExit(f"wheel build failed with exit code {result.returncode}")
    finally:
        if scratch is not None:
            scratch.cleanup()
    wheels = sorted(outdir.glob(f"lian_analyzer-*-{WHEEL_TAG}.whl"))
    if not wheels:
        raise SystemExit(f"wheel build produced no {WHEEL_TAG} wheel in {outdir}")
    return wheels[-1]


def _skill_files() -> list[Path]:
    files = []
    for path in sorted(SKILL_DIR.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(SKILL_DIR)
        if any(part.startswith(".") or part == "__pycache__" for part in relative.parts):
            continue
        if path.suffix in (".pyc", ".pyo"):
            continue
        files.append(path)
    return files


def build_installer(wheel: Path, outdir: Path) -> Path:
    outdir = outdir.expanduser().resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    wheel = wheel.expanduser().resolve()
    rules = _platform_rules()
    report = rules.preflight_wheel(wheel, platform=PLATFORM)
    if not report["ok"]:
        raise SystemExit(f"incompatible Lian wheel: {report['detail']}. {report['fix']}")
    wheel_data = wheel.read_bytes()
    wheel_digest = hashlib.sha256(wheel_data).hexdigest()
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as archive:
        for path in _skill_files():
            archive.writestr(
                (Path("skills") / "lian" / path.relative_to(SKILL_DIR)).as_posix(),
                path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED,
            )
        archive.writestr(wheel.name, wheel_data)
    archive_data = bundle.getvalue()
    archive_digest = hashlib.sha256(archive_data).hexdigest()
    encoded = base64.encodebytes(archive_data).decode("ascii")
    header = '''#!/usr/bin/env bash
# Install Lian (engine runtime, Skill and stdio MCP server) from this single file.
set -euo pipefail
if ! command -v python3 >/dev/null 2>&1; then
    echo "Install Python 3 (with venv) inside WSL or Linux, then rerun this installer." >&2
    exit 1
fi
exec python3 - "$@" <<'LIAN_INSTALLER_PY'
import base64
import hashlib
import io
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

if sys.version_info < (3, 10):
    sys.exit("The Lian installer requires Python 3.10 or newer.")


def install(payload, expected, wheel_name, wheel_digest, setup_path):
    archive = base64.b64decode(payload)
    if hashlib.sha256(archive).hexdigest() != expected:
        sys.exit("The bundled Lian installer is damaged. Get a fresh copy and retry.")
    with tempfile.TemporaryDirectory(prefix="lian-installer-") as directory:
        root = Path(directory)
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            bundle.extractall(root)
        return subprocess.call([
            sys.executable, str(root / setup_path), "--wheel", str(root / wheel_name),
            "--wheel-sha256", wheel_digest, *sys.argv[1:],
        ])


'''
    tail = (
        f"sys.exit(install('''\n{encoded}''', {archive_digest!r}, "
        f"{wheel.name!r}, {wheel_digest!r}, 'skills/lian/setup.py'))\n"
        "LIAN_INSTALLER_PY\n"
    )
    output = outdir / BUNDLE_NAME
    with tempfile.TemporaryDirectory(dir=outdir, prefix=".lian-bundle-") as stage:
        generated = Path(stage) / BUNDLE_NAME
        with generated.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(header)
            handle.write(tail)
        generated.chmod(0o755)
        generated.replace(output)
    return output


def _option(args: list[str], name: str) -> str | None:
    for index, value in enumerate(args):
        if value == name and index + 1 < len(args):
            return args[index + 1]
        if value.startswith(name + "="):
            return value.split("=", 1)[1]
    return None


def install(argv: list[str]) -> int:
    """Build when necessary, then hand the installation to the self-contained Skill script."""
    if not SETUP_SCRIPT.is_file():
        raise SystemExit(f"Skill installer not found: {SETUP_SCRIPT}")
    if any(flag in argv for flag in ("-h", "--help")):
        return subprocess.call([sys.executable, str(SETUP_SCRIPT), *argv])
    direct = any(flag in argv for flag in ("--detect", "--uninstall", "--prune-runtimes"))
    wheel_arg = _option(argv, "--wheel")
    if direct or wheel_arg:
        return subprocess.call([sys.executable, str(SETUP_SCRIPT), *argv])

    detection = subprocess.run(
        [sys.executable, str(SETUP_SCRIPT), "--detect", "--json", *argv],
        capture_output=True, text=True,
    )
    try:
        import json
        detected = json.loads(detection.stdout)
    except ValueError:
        detected = {}
    if detected.get("runtime") == "compatible":
        return subprocess.call([sys.executable, str(SETUP_SCRIPT), *argv])

    with tempfile.TemporaryDirectory(prefix="lian-install-wheel-") as directory:
        # Keep stdout for the installer's single JSON object / human summary.
        wheel = build_wheel(Path(directory), log_stream=sys.stderr)
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        return subprocess.call([
            sys.executable, str(SETUP_SCRIPT), "--wheel", str(wheel),
            "--wheel-sha256", digest, *argv,
        ])


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "install":
        return install(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    wheel_parser = sub.add_parser("wheel", help="build the Linux Lian wheel")
    wheel_parser.add_argument("--outdir", type=Path, default=DIST)
    wheel_parser.add_argument("--python", help="Python interpreter used for `python -m build`")

    installer_parser = sub.add_parser("installer", help="build dist/lian-skill-install.sh")
    installer_parser.add_argument("--outdir", type=Path, default=DIST)
    installer_parser.add_argument("--wheel", type=Path, help="existing Linux wheel to embed")
    installer_parser.add_argument("--python", help="Python interpreter used when a wheel has to be built")

    all_parser = sub.add_parser("all", help="build the wheel and the single-file installer")
    all_parser.add_argument("--outdir", type=Path, default=DIST)
    all_parser.add_argument("--python", help="Python interpreter used for `python -m build`")

    sub.add_parser("install", help="build when needed and install runtime + Skill + MCP (args are passed to setup.py)")

    args = parser.parse_args(argv)
    if args.command == "wheel":
        print(build_wheel(args.outdir, args.python))
        return 0
    if args.command == "installer":
        wheel = args.wheel.expanduser().resolve() if args.wheel else build_wheel(args.outdir, args.python)
        print(build_installer(wheel, args.outdir))
        return 0
    if args.command == "all":
        wheel = build_wheel(args.outdir, args.python)
        print(wheel)
        print(build_installer(wheel, args.outdir))
        return 0
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
