"""Readiness probe for a Lian MCP launcher.

Starts the launcher over stdio, lists its tools, and makes one real tool call
(current_run) to prove the server is usable. Prints a JSON summary on success.
"""
import json
import os
import sys

import anyio
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REQUIRED_TOOLS = {"run_lian", "current_run", "use_run", "trace_value", "call_path"}


async def probe(launcher: str) -> dict:
    command, args = launcher, []
    if os.name == "nt" and launcher.lower().endswith((".cmd", ".bat")):
        command, args = "cmd.exe", ["/d", "/c", launcher]
    params = StdioServerParameters(command=command, args=args, env=dict(os.environ))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = sorted(tool.name for tool in (await session.list_tools()).tools)
            missing = sorted(REQUIRED_TOOLS - set(tools))
            if missing:
                raise RuntimeError(f"MCP server is missing required tools: {', '.join(missing)}")
            result = await session.call_tool("current_run", {})
            text = result.content[0].text if result.content else ""
            if getattr(result, "is_error", getattr(result, "isError", False)):
                raise RuntimeError(f"current_run failed: {text}")
            json.loads(text)  # the tool must return valid JSON
            return {"tools": tools, "current_run": json.loads(text)}


async def probe_with_timeout(launcher: str) -> dict:
    with anyio.fail_after(60):
        return await probe(launcher)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: mcp_probe.py <launcher>", file=sys.stderr)
        return 2
    try:
        summary = anyio.run(probe_with_timeout, sys.argv[1])
    except Exception as error:  # noqa: BLE001 - report every probe failure to the installer
        print(f"MCP probe failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
