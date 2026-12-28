#!/usr/bin/env python3
"""Repository entry point for building and installing the Lian Skill."""
import runpy
from pathlib import Path

if __name__ == "__main__":
    runtime = Path(__file__).resolve().parents[1] / "skills" / "agent-runtime"
    runpy.run_path(str(runtime / "build.py"), run_name="__main__")
