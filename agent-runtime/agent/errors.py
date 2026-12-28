"""Error types and exit codes shared by the Lian CLI and MCP server."""
from __future__ import annotations

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_ENV = 3
EXIT_STATE = 4
EXIT_ANALYSIS = 5
EXIT_QUERY = 6


class LianError(Exception):
    """A user-facing failure with a stable exit code and an optional next step."""

    def __init__(self, message: str, code: int = EXIT_QUERY, fix: str = "",
                 status: str = "error", details: dict | None = None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.fix = fix
        self.status = status
        self.details = details or {}
