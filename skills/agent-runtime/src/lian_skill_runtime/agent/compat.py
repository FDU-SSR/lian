"""Version compatibility constants shared by the CLI, doctor and the Skill contract."""
from __future__ import annotations

from lian_skill_runtime import __version__

# Must match metadata.requires-lian in skills/lian/SKILL.md.
MIN_SKILL_ENGINE_VERSION = "0.1.0"


def version_tuple(value: str) -> tuple[int, ...]:
    parts = []
    for token in str(value).strip().lstrip("v").split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def skill_engine_compatible(version: str = __version__, minimum: str = MIN_SKILL_ENGINE_VERSION) -> bool:
    return version_tuple(version) >= version_tuple(minimum)
