# Lian Skill runtime

This directory contains the CLI, MCP server, and Python API for the Skill in
`skills/lian/`. Build the Linux x86-64 wheel with
`python3 scripts/build-skill.py wheel` from the repository root.

The builder bundles Lian's committed `src/lian/`, `lib/`, and
`default_settings/` with their original layout. The adapter runs that engine in
a subprocess and filters the input before the run. It maps the saved file paths
back to the original project so CLI and MCP queries can cite the source.

The installed entry points are `lian`, `lian mcp serve`, and
`lian_skill_runtime.api`.
