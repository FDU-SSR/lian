"""Lightweight console entry point.

Agent commands (doctor, capabilities, analyze, status, query, runs, workspace, mcp)
are dispatched without importing the analysis engine's heavy dependencies, so
``lian doctor`` and ``lian capabilities`` work even when optional packages are
missing. Legacy engine commands (lang, semantic, taint, run) load lian.main.
"""
from __future__ import annotations

import sys


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--version", "-V"):
        from lian import __version__
        print(f"lian {__version__}")
        return 0
    from lian.agent.cli import COMMANDS, main as agent_main
    agent_requested = bool(argv) and (
        argv[0] in COMMANDS
        or (argv[0] in ("--workspace", "-w") and len(argv) > 2 and argv[2] in COMMANDS)
    )
    if not argv or argv[0] in ("-h", "--help"):
        agent_main(["--help"])
        return 0
    if agent_requested:
        return agent_main(argv)
    from lian.main import main as engine_main
    return engine_main(argv)


if __name__ == "__main__":
    sys.exit(main())
