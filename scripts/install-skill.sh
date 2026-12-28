#!/usr/bin/env bash
# Copy the Lian Skill into a coding agent and register the Lian MCP server.
# The engine must already be installed (see install.sh), otherwise the Skill is copied
# and the missing runtime is reported for a later retry.
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec python3 "$directory/install.py" skill "$@"
