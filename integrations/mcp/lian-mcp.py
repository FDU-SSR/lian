"""Compatibility wrapper for the Lian MCP server.

The server implementation lives with the engine runtime (`lian.agent.mcp_server`)
so the CLI and MCP share one workspace and query layer. LIAN_SRC points at either
the engine's `src` directory or the site-packages directory of an installed wheel.
LIAN_WORKSPACE selects the analysis workspace (default: /tmp/lian_workspace).
"""
import os
import sys

LIAN_SRC = os.environ["LIAN_SRC"]
if LIAN_SRC not in sys.path:
    sys.path.insert(0, LIAN_SRC)

from lian.agent.mcp_server import run  # noqa: E402

if __name__ == "__main__":
    run()
