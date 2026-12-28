# Lian agent runtime

This directory is the engine-side runtime used by the Lian Skill. It is **not**
a second copy of the Skill: the single Skill lives in `skills/lian/`.

`scripts/build-skill.py` stages a temporary copy of the engine, applies
`engine.patch`, maps the runtime package files (`agent/`, `api.py`,
`capabilities.json`, `capabilities.py`, `entry.py`, `platform_rules.py`,
`schemas/`, `util/`) into `src/lian/` of the package, copies the build metadata
(`MANIFEST.in`, `THIRD_PARTY_NOTICES.md`, `licenses/`, `pyproject.toml`) into the
package root and builds the Linux wheel (`lian-analyzer`). The runtime adds the
`lian` CLI (`doctor`, `capabilities`, `analyze`, `status`, `query`, `runs`,
`workspace`, `mcp serve`), the MCP server and the Python API to the otherwise
unchanged upstream engine.

The upstream engine sources in `src/lian/` are never modified by this runtime;
they are patched only inside the temporary build directory.
