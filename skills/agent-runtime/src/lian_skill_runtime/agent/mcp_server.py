"""MCP server exposing the shared Lian workspace and query layer over stdio.

Tool names, parameters and messages are compatible with the original lian-mcp.py.
Run with ``lian mcp serve`` or by importing this module with ``LIAN_SRC`` /
``LIAN_WORKSPACE`` set (the compatibility wrapper lian-mcp.py does the latter).
"""
from __future__ import annotations

import os

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from lian_skill_runtime.agent.errors import LianError
from lian_skill_runtime.agent.queries import QueryService
from lian_skill_runtime.agent.workspace import Workspace

WORKSPACE = Workspace(os.environ.get("LIAN_WORKSPACE"))
SERVICE = QueryService(WORKSPACE)

mcp = MCPServer(
    "lian",
    instructions="run the lian static analyzer on code and explore results: methods, "
                 "source code, taint flows. Use run_lian first to analyze a file or folder; "
                 "each analyzed path is kept, current_run says which one the tools read and "
                 "use_run switches back to an earlier one. Then use annotate_flows to show the "
                 "user where each flow goes in their code, annotate_calls to show who calls a "
                 "function, and annotate_all for a whole file. Functions can be named by name "
                 "(add file= when a name is used in several files). Use trace_value for a named "
                 "Python value at a specific definition and use; flows_from lists every read site "
                 "reachable from a definition and flows_to lists definitions that can reach a use.",
)


def _run(function):
    try:
        return function()
    except LianError as error:
        raise ToolError(error.message) from error


@mcp.tool()
def run_lian(path: str, language: str = "python") -> dict:
    """runs lian on a file or folder and makes it the current run that the other tools read.
    results of other paths are kept (see current_run / use_run); running the same path again replaces its results."""
    def call():
        if language != "python":
            raise LianError(f"Unsupported language {language}. Use one of:['python'].")
        with WORKSPACE.lock():
            return WORKSPACE.analyze(path, language, options=None, force=False)
    return _run(call)


@mcp.tool()
def current_run() -> dict:
    """say which analyzed path the tools are reading now, and list every saved run (switch with use_run)."""
    def call():
        with WORKSPACE.lock():
            return WORKSPACE.current_run_payload()
    return _run(call)


@mcp.tool()
def use_run(path: str, language: str = "python") -> dict:
    """switch the tools back to an earlier run. path: the analyzed file or folder (full path or its name)."""
    def call():
        with WORKSPACE.lock():
            result = WORKSPACE.use_run(path, language)
        SERVICE.set_run(None)
        return result
    return _run(call)


@mcp.tool()
def list_methods(file: str = "", name_contains: str = "", offset: int = 0, limit: int = 100) -> dict:
    """list the functions lian analyzed, sorted by file and line, as one compact list.
    file: only functions in this file (a name like "taint.py" or a path). name_contains: only names containing this text.
    big results come in pages: if next_offset is set, call again with offset=next_offset."""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).list_methods(file, name_contains, offset, limit)
    return _run(call)


@mcp.tool()
def find_method(name: str) -> dict:
    """find functions by exact name. several files can use the same name."""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).find_method(name)
    return _run(call)


@mcp.tool()
def get_method_source(function: str, file: str = "") -> dict:
    """return the source code of one function. function: its name (or a method_id).
    file: needed only when several files have a function with that name."""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).get_method_source(function, file)
    return _run(call)


@mcp.tool()
def find_callers(method_name: str) -> dict:
    """list the names of functions that call the given function"""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).find_callers(method_name)
    return _run(call)


@mcp.tool()
def call_path(from_function: str, to_function: str, from_file: str = "", to_file: str = "") -> dict:
    """show how one function reaches another through calls. each path is a list of calls: caller, callee,
    and the file and line of the call. functions are given by name (or method_id); add from_file / to_file
    when a name is used in several files."""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).call_path(from_function, to_function, from_file, to_file)
    return _run(call)


@mcp.tool()
def trace_value(path: str, source_file: str, source_line: int, source_symbol: str,
                use_file: str, use_line: int, use_symbol: str) -> dict:
    """Trace a named Python value from a definition to a use in a saved analysis.

    `path` is the full file or project path passed to run_lian. The endpoint files
    are absolute or relative to that project, and line numbers are one-based.
    A path is evidence of possible propagation. No observed path is inconclusive.
    """
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).trace_value(
                path, source_file, source_line, source_symbol, use_file, use_line, use_symbol)
    return _run(call)


@mcp.tool()
def flows_from(path: str, source_file: str, source_line: int, source_symbol: str) -> dict:
    """List every read site reachable from a named Python value definition in a saved analysis.

    `path` is the full file or project path passed to run_lian; files are absolute or
    relative to that project and line numbers are one-based. An observed result lists
    candidate uses and example paths; no path is inconclusive, not proof of absence.
    """
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).flows_from(path, source_file, source_line, source_symbol)
    return _run(call)


@mcp.tool()
def flows_to(path: str, use_file: str, use_line: int, use_symbol: str) -> dict:
    """List definition sites that can reach a named Python value use in a saved analysis.

    `path` is the full file or project path passed to run_lian; files are absolute or
    relative to that project and line numbers are one-based. Results are candidate
    sources with example paths; no path is inconclusive, not proof of absence.
    """
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).flows_to(path, use_file, use_line, use_symbol)
    return _run(call)


@mcp.tool()
def list_taint_flows(file: str = "") -> dict:
    """list the taint flows lian found, each with its flow number (pass it to annotate_flows), where the
    source and sink are, their code, and the lines of the steps in between.
    file: only flows that pass through this file. the flow numbers stay the same when filtered."""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).list_taint_flows(file)
    return _run(call)


@mcp.tool()
def annotate_flows(flow: int = 0, file: str = "", context: int = 1) -> str:
    """show lian's taint flows on the original source code, with SOURCE, step and SINK marked.
    flow: one flow number from list_taint_flows, or 0 for all. file: only flows that pass through this file.
    show the result to user in a code block"""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).annotate_flows(flow, file, context)
    return _run(call)


@mcp.tool()
def annotate_calls(method_name: str, file: str = "", context: int = 1) -> str:
    """show a function's call relationships on the source code: where it is defined, every line
    that calls it (with the caller's name), and every call it makes (with where that function is defined).
    method_name: exact function name. file: only the function of that name in this file.
    show the result to user in a code block."""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).annotate_calls(method_name, file, context)
    return _run(call)


@mcp.tool()
def annotate_all(file: str = "") -> str:
    """show one whole source file with everything lian knows marked on it: each function's definition
    and who calls it, every call, and the SOURCE, steps and SINK of each taint flow.
    file: a file name like "taint.py", or a path. leave it empty to get the list of files to choose from.
    show the result to user in a code block."""
    def call():
        with WORKSPACE.lock():
            return QueryService(WORKSPACE).annotate_all(file)
    return _run(call)


def run():
    mcp.run()


if __name__ == "__main__":
    run()
