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
    "$PYTHON" -m lian.main --help
    exit 1
fi

case "$1" in
    run|semantic|taint|lang|-h|--help)
        exec "$PYTHON" -m lian.main "$@"
        ;;
    *)
        exec "$PYTHON" -m lian.main run "$@"
        ;;
esac
