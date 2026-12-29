#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
    PYTHON="$ROOT_DIR/.venv/bin/python"
else
    PYTHON="python3"
fi

export PYTHONPATH="$ROOT_DIR/src${PYTHONPATH:+:$PYTHONPATH}"

if [[ $# -eq 0 ]]; then
    "$PYTHON" "$ROOT_DIR/src/lian/main.py" run --help
    exit 1
fi

exec "$PYTHON" "$ROOT_DIR/src/lian/main.py" run "$@"
