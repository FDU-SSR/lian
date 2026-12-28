#!/usr/bin/env bash
# Complete Lian Skill installer for Linux x86_64 / WSL 2 Ubuntu x86_64.
# Builds the engine wheel when needed, then installs the runtime, copies the
# Skill and registers the lian-skill MCP server through skills/lian/scripts/setup.py.
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec python3 "$directory/build-skill.py" install "$@"
