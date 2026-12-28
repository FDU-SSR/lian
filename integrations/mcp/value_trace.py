"""Compatibility shim: value tracing and source snapshots now live in the engine runtime."""
import os
import sys

_LIAN_SRC = os.environ.get("LIAN_SRC")
if _LIAN_SRC and _LIAN_SRC not in sys.path:
    sys.path.insert(0, _LIAN_SRC)

from lian.agent.value_trace import project_snapshot, trace_graphs  # noqa: E402,F401
