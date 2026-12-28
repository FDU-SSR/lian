# Lian Skill Runtime

Provides the `lian` CLI, `lian mcp serve` MCP server (compatible with both `mcp` 1.x `FastMCP` and 2.x `MCPServer`), and `lian_skill_runtime.api` Python interface wrapping the unmodified Lian engine.

Build the Linux x86_64 wheel from the repository root:

```bash
python3 scripts/build-skill.py wheel
```

The builder packages `src/lian/`, `lib/linux_x86_64/`, and `default_settings/` from `HEAD`. At runtime, source inputs are filtered before execution and saved file paths are mapped back to the original project.
