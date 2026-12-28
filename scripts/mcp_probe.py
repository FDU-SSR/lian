"""Compatibility entry point for the readiness probe bundled with the Skill."""
from pathlib import Path
from runpy import run_path

if __name__ == "__main__":
    run_path(str(Path(__file__).resolve().parents[1] / "skills/lian/scripts/mcp_probe.py"), run_name="__main__")
