"""Lightweight console entry point.

Agent commands (doctor, capabilities, analyze, status, query, runs, workspace, mcp)
are dispatched without importing the analysis engine's heavy dependencies, so
``lian doctor`` and ``lian capabilities`` work even when optional packages are
missing. Legacy engine commands (lang, semantic, taint, run) load lian.main.
"""
from __future__ import annotations

import subprocess
import sys


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--version", "-V"):
        from lian_skill_runtime import __version__
        print(f"lian {__version__}")
        return 0
    from lian_skill_runtime.agent.cli import COMMANDS, main as agent_main
    agent_requested = bool(argv) and (
        argv[0] in COMMANDS
        or (argv[0] in ("--workspace", "-w") and len(argv) > 2 and argv[2] in COMMANDS)
    )
    if not argv or argv[0] in ("-h", "--help"):
        agent_main(["--help"])
        return 0
    if agent_requested:
        return agent_main(argv)
    from lian_skill_runtime.engine import ENGINE_ROOT, engine_environment, engine_main_path
    return subprocess.call([sys.executable, str(engine_main_path()), *argv],
                           cwd=ENGINE_ROOT, env=engine_environment())


if __name__ == "__main__":
    sys.exit(main())
