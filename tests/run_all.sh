#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

TARGET="${1:-all}"
if [[ -z "${PYTHON:-}" ]]; then
    if [[ -x ".venv/bin/python" ]]; then
        PYTHON=".venv/bin/python"
    else
        PYTHON="python3"
    fi
fi

export PYTHONPATH="src:skills/agent-runtime/src${PYTHONPATH:+:$PYTHONPATH}"

case "$TARGET" in
    all)
        exec "$PYTHON" -m unittest discover -s tests -t .
        ;;
    frontend|infra|semantics|agent)
        exec "$PYTHON" -m unittest discover -s "tests/$TARGET" -t .
        ;;
    *)
        echo "Usage: $0 [all|frontend|infra|semantics|agent]" >&2
        exit 1
        ;;
esac
