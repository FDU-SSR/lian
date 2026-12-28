#!/usr/bin/env bash
# Bootstrap the Lian runtime for an already-installed Lian Skill.
# Usage: bash setup.sh [--wheel /path/to/lian_analyzer.whl | --version X] [--dry-run] [--json] ...
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec python3 "$directory/setup.py" "$@"
