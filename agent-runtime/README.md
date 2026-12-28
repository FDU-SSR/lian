# Lian agent runtime

This directory is the engine-side runtime used by the Lian Skill. It is **not**
a second copy of the Skill: the single Skill lives in `skills/lian/`.

`scripts/build-skill.py` stages a temporary copy of the engine, applies
`engine.patch`, copies the runtime files (`MANIFEST.in`, `THIRD_PARTY_NOTICES.md`,
`licenses/`, `pyproject.toml`, `src/`) into the package and builds the Linux
wheel (`lian-analyzer`). The runtime adds the `lian` CLI (`doctor`,
`capabilities`, `analyze`, `status`, `query`, `runs`, `workspace`, `mcp serve`),
the MCP server and the Python API to the otherwise unchanged upstream engine.

The upstream engine sources in `src/lian/` are never modified by this runtime;
they are patched only inside the temporary build directory.
