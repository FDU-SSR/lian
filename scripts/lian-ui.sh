#!/bin/sh

DIR=$(dirname "$(realpath "$0")")
STREAMLIT_BIN="streamlit"
if [ -x "$DIR/../.venv/bin/streamlit" ]; then
    STREAMLIT_BIN="$DIR/../.venv/bin/streamlit"
fi

exec "$STREAMLIT_BIN" run "$DIR/app.py" --server.showEmailPrompt false --theme.base light "$@"
