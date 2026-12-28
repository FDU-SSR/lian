#!/usr/bin/env python3
"""Compatibility shim and platform-aware wheel configuration.

All package metadata lives in ``pyproject.toml``. This file marks the wheel as
platform-specific (it carries native tree-sitter parser binaries), tags it
``py3-none-<platform>`` and, when ``LIAN_TARGET_PLATFORM`` is set (for example
``linux_x86_64`` or ``windows_x86_64``), packages only that platform's parser
directory. Without the variable the current platform is used.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from setuptools import Distribution, setup

try:
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # older setuptools
    from wheel.bdist_wheel import bdist_wheel as _bdist_wheel

try:
    from setuptools.command.build_py import build_py as _build_py
except ImportError:  # pragma: no cover
    _build_py = None

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from lian.platform_rules import SUPPORTED_PLATFORMS, platform_key, wheel_tag  # noqa: E402


def target_platform() -> str:
    value = os.environ.get("LIAN_TARGET_PLATFORM", "").strip() or platform_key()
    if value not in SUPPORTED_PLATFORMS:
        raise SystemExit(f"unsupported LIAN_TARGET_PLATFORM: {value!r}; choose one of {', '.join(SUPPORTED_PLATFORMS)}")
    return value


class BinaryDistribution(Distribution):
    def has_ext_modules(self):
        return True


class LianWheel(_bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        _, _, plat = super().get_tag()
        if os.environ.get("LIAN_TARGET_PLATFORM", "").strip():
            plat = wheel_tag(target_platform())
        return ("py3", "none", plat)


if _build_py is not None:
    class LianBuildPy(_build_py):
        """Keep only the target platform's files under ``lian/lib/``."""

        def find_data_files(self, package, src_dir):
            files = super().find_data_files(package, src_dir)
            if package != "lian":
                return files
            target = target_platform()
            filtered = []
            for name in files:
                normalized = str(name).replace("\\", "/")
                marker = "/lib/"
                if marker in normalized:
                    parts = normalized.split(marker, 1)[1].split("/")
                    if len(parts) >= 2 and parts[0] != target:
                        continue
                filtered.append(name)
            return filtered
else:  # pragma: no cover
    LianBuildPy = None

cmdclass = {"bdist_wheel": LianWheel}
if LianBuildPy is not None:
    cmdclass["build_py"] = LianBuildPy

setup(distclass=BinaryDistribution, cmdclass=cmdclass)
