#!/usr/bin/env python3
"""Bundle a compatible Linux wheel and the Claude Code installer in one Bash file."""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import re
import tempfile
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills" / "lian" / "scripts"))
from platform_rules import preflight_wheel  # noqa: E402

ENTRY_FILES = (
    "scripts/install.py",
    "integrations/mcp/requirements.txt",
    "integrations/mcp/lian-mcp.py",
    "integrations/mcp/value_trace.py",
)
RUNTIME_FILES = {
    "lian/entry.py",
    "lian/platform_rules.py",
    "lian/capabilities.json",
    "lian/agent/mcp_server.py",
    "lian/lib/linux_x86_64/python.so",
}

HEADER = '''#!/usr/bin/env bash
# Install the bundled Lian runtime, Claude Code Skill, and stdio MCP server.
set -euo pipefail
if ! command -v python3 >/dev/null 2>&1; then
    echo "Install Python 3 and python3-venv inside Ubuntu WSL, then rerun this installer." >&2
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


def install(payload, expected, wheel_name, wheel_digest):
    archive = base64.b64decode(payload)
    if hashlib.sha256(archive).hexdigest() != expected:
        sys.exit("The bundled Lian installer is damaged. Get a fresh copy and retry.")
    with tempfile.TemporaryDirectory(prefix="lian-installer-") as directory:
        root = Path(directory)
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            bundle.extractall(root)
        return subprocess.call([
            sys.executable, str(root / "scripts" / "install.py"), "all", *sys.argv[1:],
            "--host", "claude-code", "--source", "wheel", "--wheel", str(root / wheel_name),
            "--wheel-sha256", wheel_digest,
        ])


'''


def checked_wheel(path: Path) -> bytes:
    report = preflight_wheel(path, platform="linux_x86_64")
    if not report["ok"]:
        raise ValueError(f"incompatible Lian wheel: {report['detail']}. {report['fix']}")
    data = path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        missing = RUNTIME_FILES - set(wheel.namelist())
    if missing:
        raise ValueError("incompatible Lian wheel, missing " + ", ".join(sorted(missing)))
    return data


def archive_bytes(wheel_name: str, wheel_data: bytes) -> bytes:
    files = [ROOT / name for name in ENTRY_FILES]
    skill = ROOT / "skills" / "lian"
    files += [path for path in sorted(skill.rglob("*"))
              if path.is_file() and not path.is_symlink()
              and not any(part.startswith(".") or part == "__pycache__" for part in path.relative_to(skill).parts)]
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        for path in files:
            content = path.read_bytes()
            if path.suffix == ".sh":
                content = content.replace(b"\r\n", b"\n")
            bundle.writestr(zipfile.ZipInfo(path.relative_to(ROOT).as_posix()), content,
                            compress_type=zipfile.ZIP_DEFLATED)
        bundle.writestr(zipfile.ZipInfo(wheel_name), wheel_data)
    return archive.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, help="candidate Lian wheel to embed")
    parser.add_argument("--output", type=Path, default=Path("dist/lian-skill-install.sh"))
    args = parser.parse_args()
    try:
        wheel_data = checked_wheel(args.wheel)
        archive = archive_bytes(args.wheel.name, wheel_data)
        encoded = base64.encodebytes(archive).decode("ascii")
        archive_digest = hashlib.sha256(archive).hexdigest()
        wheel_digest = hashlib.sha256(wheel_data).hexdigest()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".lian-bundle-") as stage:
            generated = Path(stage) / args.output.name
            with generated.open("w", encoding="utf-8", newline="\n") as out:
                out.write(HEADER)
                out.write(f"sys.exit(install('''\n{encoded}''', {archive_digest!r}, "
                          f"{args.wheel.name!r}, {wheel_digest!r}))\nLIAN_INSTALLER_PY\n")
            generated.chmod(0o755)
            generated.replace(args.output)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Could not build the Lian installer: {error}\n")
    print(args.output.resolve())


if __name__ == "__main__":
    main()
