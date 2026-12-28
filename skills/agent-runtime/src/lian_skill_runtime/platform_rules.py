"""Single source of truth for platform keys, parser files, wheel tags and launchers.

This small standard-library-only module is shipped inside the ``lian`` package from the
build-time ``agent-runtime/`` source so the engine and CLI agree on platform selection.
"""
from __future__ import annotations

import platform
import re
from pathlib import Path

PLATFORMS = {
    "linux_x86_64": {
        "system": "linux",
        "machines": ("x86_64", "amd64"),
        "parser_suffix": ".so",
        "wheel_tag": "linux_x86_64",
        "launcher_kind": "bash",
        "launcher_name": "start-mcp.sh",
        "legacy_launcher_name": "start-lian-mcp.sh",
        "venv_bin": "bin",
        "venv_python": "bin/python",
        "cli_relative": "bin/lian",
        "cli_name": "lian",
        "host_executable_suffixes": (),
    },
    "windows_x86_64": {
        "system": "windows",
        "machines": ("x86_64", "amd64", "x64"),
        "parser_suffix": ".dll",
        "wheel_tag": "win_amd64",
        "launcher_kind": "cmd",
        "launcher_name": "start-mcp.cmd",
        "legacy_launcher_name": "start-lian-mcp.sh",
        "venv_bin": "Scripts",
        "venv_python": "Scripts/python.exe",
        "cli_relative": "Scripts/lian.exe",
        "cli_name": "lian.exe",
        "host_executable_suffixes": (".exe", ".cmd", ".bat"),
    },
}

SUPPORTED_PLATFORMS = tuple(PLATFORMS)
FALLBACK_PLATFORM = "generic"


def platform_key(system: str | None = None, machine: str | None = None) -> str:
    """Return the normalized platform key for this machine (or the given values)."""
    system_name = (system or platform.system()).lower()
    machine_name = (machine or platform.machine()).lower()
    for key, info in PLATFORMS.items():
        if system_name == info["system"] and machine_name in info["machines"]:
            return key
    return FALLBACK_PLATFORM


def platform_info(key: str | None = None) -> dict:
    return PLATFORMS.get(key or platform_key(), {})


def is_supported(key: str | None = None) -> bool:
    return (key or platform_key()) in PLATFORMS


def parser_suffix(key: str | None = None) -> str:
    return platform_info(key).get("parser_suffix", ".so")


def parser_filename(language: str, key: str | None = None) -> str:
    return f"{language}{parser_suffix(key)}"


def parser_path(parser_dir, language: str, key: str | None = None) -> Path:
    key = key or platform_key()
    return Path(parser_dir) / key / parser_filename(language, key)


def parser_files(parser_dir, key: str | None = None) -> list[Path]:
    key = key or platform_key()
    directory = Path(parser_dir) / key
    suffix = parser_suffix(key)
    if not directory.is_dir():
        return []
    return sorted(directory.glob(f"*{suffix}"))


def wheel_tag(key: str | None = None) -> str:
    return platform_info(key).get("wheel_tag", key or FALLBACK_PLATFORM)


def launcher_name(key: str | None = None) -> str:
    return platform_info(key).get("launcher_name", "start-mcp.sh")


def legacy_launcher_name(key: str | None = None) -> str:
    return platform_info(key).get("legacy_launcher_name", "start-lian-mcp.sh")


def venv_bin(venv_dir, key: str | None = None) -> Path:
    return Path(venv_dir) / platform_info(key).get("venv_bin", "bin")


def venv_python(venv_dir, key: str | None = None) -> Path:
    return Path(venv_dir) / platform_info(key).get("venv_python", "bin/python")


def venv_cli(venv_dir, key: str | None = None) -> Path:
    return Path(venv_dir) / platform_info(key).get("cli_relative", "bin/lian")


def platform_label(key: str | None = None) -> str:
    key = key or platform_key()
    if key == "linux_x86_64":
        return "Linux x86_64"
    if key == "windows_x86_64":
        return "Windows x86_64"
    return f"{platform.system()} {platform.machine()}"


_WHEEL_PLATFORM = re.compile(r"-py3-none-([A-Za-z0-9_.]+)\.whl$")
_WHEEL_NAME = re.compile(r"^lian_analyzer-([A-Za-z0-9_.+!]+)-py3-none-([A-Za-z0-9_.]+)\.whl$")


def wheel_version(filename: str) -> str:
    match = _WHEEL_NAME.search(Path(filename).name)
    return match.group(1) if match else ""



def wheel_platform_tag(filename: str) -> str:
    """Extract the platform tag from ``lian_analyzer-<version>-py3-none-<tag>.whl``."""
    match = _WHEEL_PLATFORM.search(Path(filename).name)
    return match.group(1) if match else ""


def preflight_wheel(path, expected_sha256=None, platform=None, package="lian-analyzer") -> dict:
    """Validate a local wheel before preview/install: checksum, platform tag, internal WHEEL tag and parser.

    Returns a machine-readable report; the wheel is accepted only when ``ok`` is True.
    """
    import hashlib
    import zipfile

    wheel = Path(path)
    key = platform or platform_key()
    required_tag = wheel_tag(key)
    required_parser = f"lian_skill_runtime/engine/lib/{key}/python{parser_suffix(key)}"
    expected_full_tag = f"py3-none-{required_tag}"
    result = {
        "ok": False, "wheel": str(wheel), "platform": key,
        "required_tag": required_tag, "required_full_tag": expected_full_tag,
        "required_parser": required_parser, "filename_tag": "", "internal_tags": [],
        "sha256": "", "reasons": [], "detail": "", "fix": "",
    }
    if not wheel.is_file():
        result["reasons"].append("wheel_not_found")
        result["detail"] = f"wheel not found: {wheel}"
        result["fix"] = "Check the --wheel path."
        return result
    digest = hashlib.sha256()
    with wheel.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    result["sha256"] = digest.hexdigest()
    if expected_sha256 is not None:
        expected = str(expected_sha256).strip().lower()
        if digest.hexdigest().lower() != expected:
            result["reasons"].append("checksum_mismatch")
            result["detail"] = f"wheel checksum mismatch for {wheel.name}: expected {expected}, got {digest.hexdigest()}"
            result["fix"] = "Re-download the candidate wheel and compare its SHA-256 with the release checksum."
            return result
    try:
        with zipfile.ZipFile(wheel) as archive:
            names = set(archive.namelist())
            wheel_meta_name = next((name for name in names if name.endswith(".dist-info/WHEEL")), "")
            wheel_meta = archive.read(wheel_meta_name).decode("utf-8", errors="replace") if wheel_meta_name else ""
    except (zipfile.BadZipFile, OSError) as error:
        result["reasons"].append("invalid_archive")
        result["detail"] = f"not a readable wheel archive: {wheel.name} ({error})"
        result["fix"] = "Use a wheel produced by `python -m build` or the official release."
        return result
    filename_tag = wheel_platform_tag(wheel.name)
    result["filename_tag"] = filename_tag
    result["version"] = wheel_version(wheel.name)
    internal_tags = []
    for line in wheel_meta.splitlines():
        if line.strip().startswith("Tag:"):
            internal_tags.append(line.split(":", 1)[1].strip())
    result["internal_tags"] = internal_tags
    if not filename_tag:
        result["reasons"].append("invalid_filename")
    elif filename_tag != required_tag:
        result["reasons"].append("platform_mismatch")
    if not internal_tags or expected_full_tag not in internal_tags or (filename_tag and not any(tag.endswith('-' + filename_tag) for tag in internal_tags)):
        result["reasons"].append("tag_mismatch")
    legacy_parser = f"lian/lib/{key}/python{parser_suffix(key)}"
    if not {required_parser, legacy_parser}.intersection(names):
        result["reasons"].append("parser_missing")
    current_files = {required_parser, "lian_skill_runtime/entry.py",
                     "lian_skill_runtime/capabilities.json", "lian_skill_runtime/engine/src/lian/main.py"}
    legacy_files = {legacy_parser, "lian/entry.py", "lian/capabilities.json"}
    if not (current_files <= names or legacy_files <= names):
        result["reasons"].append("wheel_structure_invalid")
    if result["reasons"]:
        result["detail"] = (
            f"current platform {key} requires {package} wheel tagged {expected_full_tag} with {required_parser}; "
            f"got file {wheel.name!r} (filename tag {filename_tag or 'missing'}, internal tags {internal_tags or 'missing'})"
        )
        if "platform_mismatch" in result["reasons"] or "invalid_filename" in result["reasons"]:
            result["fix"] = (f"Current platform is {key}; use the {package} wheel tagged {expected_full_tag} "
                             f"(for example lian_analyzer-<version>-{expected_full_tag}.whl).")
        elif "tag_mismatch" in result["reasons"]:
            result["fix"] = "The wheel filename tag does not match its internal WHEEL metadata; rebuild the wheel."
        elif "parser_missing" in result["reasons"] or "wheel_structure_invalid" in result["reasons"]:
            result["fix"] = f"The wheel is not a complete {key} Lian package; use a matching release wheel."
        else:
            result["fix"] = "Use a valid wheel for this platform."
        return result
    result["ok"] = True
    result["detail"] = f"wheel {wheel.name} matches {expected_full_tag} with {required_parser}"
    return result
