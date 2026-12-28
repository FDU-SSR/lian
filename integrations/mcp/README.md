# Lian MCP integration

Run `lian mcp serve` to expose Lian's analysis and query tools over stdio.
Install the `mcp` extra when installing the engine with pip.
The [Skill guide](../lian-skill/README.md) covers installation and registration.

Existing integrations that invoke `lian-mcp.py` can use the compatibility
entry point in this directory. Set `LIAN_SRC` to the checkout's `src` directory
or the installed engine's `site-packages`, and optionally set `LIAN_WORKSPACE`
to a directory for analysis results.
