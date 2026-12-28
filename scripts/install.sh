#!/usr/bin/env bash
# Install the Lian engine, dependencies, parser check and the MCP launcher.
# Add --with-skill to also copy the Skill and register the MCP server (see install-skill.sh).
set -euo pipefail
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
subcommand=engine
with_skill=0
for arg in "$@"; do
    if [[ $arg == --with-skill ]]; then
        with_skill=1
    fi
done
if [[ $with_skill == 1 ]]; then
    args=()
    for arg in "$@"; do
        [[ $arg == --with-skill ]] || args+=("$arg")
    done
    exec python3 "$directory/install.py" all ${args[@]+"${args[@]}"}
fi
exec python3 "$directory/install.py" "$subcommand" "$@"
