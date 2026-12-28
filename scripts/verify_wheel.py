#!/usr/bin/env python3
"""Install a built lian-analyzer wheel into a fresh venv and verify it outside any source tree.

Usage:
    python3 scripts/verify_wheel.py /path/to/lian_analyzer-<version>-py3-none-<platform>.whl
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/lian/scripts"))
from platform_rules import parser_path, platform_key, venv_cli, venv_python, wheel_platform_tag, wheel_tag

SAMPLE = '''\
def f1():
    p = f2()
    sink(p)
    return p

def f2():
    s = source()
    g = s
    sink(g)
    return s

def f3(x):
    f4(x)

def f4(x):
    sink(x)

def main():
    a = f1()
    f3(a)

main()
'''


def run(cmd, cwd=None, timeout=900):
    return subprocess.run([str(c) for c in cmd], cwd=cwd, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    wheel = Path(sys.argv[1]).resolve()
    if not wheel.is_file():
        print(f"wheel not found: {wheel}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="lian-verify-wheel-") as scratch:
        root = Path(scratch)
        venv = root / "venv"
        steps = []

        def step(name, ok, detail=""):
            steps.append({"name": name, "ok": bool(ok), "detail": detail})
            print(f"[{'ok' if ok else 'FAILED'}] {name}: {detail}", flush=True)
            return ok

        result = run([sys.executable, "-m", "venv", str(venv)])
        if not step("create venv", result.returncode == 0, result.stdout[-400:]):
            return 1
        python = venv_python(venv)
        lian_cli = venv_cli(venv)
        result = run([python, "-m", "pip", "install", "--disable-pip-version-check", f"{wheel}[mcp]"])
        if not step("pip install wheel", result.returncode == 0, result.stdout[-800:]):
            return 1
        result = run([lian_cli, "--version"], cwd=root)
        version = result.stdout.strip()
        if not step("lian --version", result.returncode == 0 and version.startswith("lian "), version):
            return 1
        check = (
            "import json, pathlib\n"
            "from lian import capabilities\n"
            "from lian.config import config\n"
            "print(json.dumps({'package_dir': config.PACKAGE_DIR, 'lib': config.LANG_SO_DIR,"
            " 'settings': config.DEFAULT_SETTINGS, 'caps': capabilities.current_capabilities()}))\n"
        )
        result = run([python, "-c", check], cwd=root)
        if result.returncode != 0:
            step("import and resource paths", False, result.stdout[-800:])
            return 1
        info = json.loads(result.stdout.strip().splitlines()[-1])
        caps = info["caps"]
        wheel_tag_expected = wheel_platform_tag(wheel.name)
        expected_platform = next((key for key in ("linux_x86_64", "windows_x86_64") if wheel_tag(key) == wheel_tag_expected), "")
        host_platform = platform_key()
        inside_venv = str(venv.resolve()) in info["package_dir"]
        lib_ok = parser_path(Path(info["lib"]), "python", caps.get("platform")).is_file()
        settings_ok = Path(info["settings"], "source.yaml").is_file()
        step("resources are inside the installed package",
             inside_venv and lib_ok and settings_ok,
             f"package={info['package_dir']} lib={info['lib']} settings={info['settings']}")
        verified_parse = [lang for lang, meta in caps.get("parse", {}).items() if meta.get("verified")]
        verified_query = [name for name, meta in caps.get("query", {}).get("python", {}).items()
                          if meta.get("verified")]
        step("capabilities report verified parsers and queries",
             caps.get("platform") == host_platform and caps.get("platform") == expected_platform
             and caps.get("platform_supported") and bool(verified_parse)
             and caps.get("parse", {}).get("python", {}).get("verified")
             and {"call_graph", "value_trace", "taint_flows"} <= set(verified_query),
             f"platform={caps.get('platform')} wheel_tag={wheel_tag_expected} parse_verified={len(verified_parse)} "
             f"query_verified={verified_query}")
        if caps.get("platform") != host_platform:
            step("wheel matches the running platform", False,
                 f"wheel platform {caps.get('platform')} does not match host {host_platform}")
            return 1

        project = root / "sample"
        project.mkdir()
        (project / "taint.py").write_text(SAMPLE, encoding="utf-8")
        workspace = root / "lian_workspace"
        log = run([lian_cli, "run", "-l", "python", "--nomock", "-f", "-w", workspace, project], cwd=root)
        flows_file = workspace / "taint" / "taint_data_flow.json"
        flows = json.loads(flows_file.read_text()) if flows_file.is_file() else []
        step("analyze a Python sample outside the source tree",
             log.returncode == 0 and len(flows) == 3,
             f"exit={log.returncode} taint_flows={len(flows)}")
        if log.returncode != 0:
            print(log.stdout[-1500:], file=sys.stderr)

        mcp_code = (
            "import json, os, sys, anyio\n"
            "from mcp.client.session import ClientSession\n"
            "from mcp.client.stdio import StdioServerParameters, stdio_client\n"
            "async def main():\n"
            "    params = StdioServerParameters(command=sys.argv[1], args=['mcp', 'serve'], env=dict(os.environ, LIAN_WORKSPACE=sys.argv[2]))\n"
            "    async with stdio_client(params) as (read, write):\n"
            "        async with ClientSession(read, write) as session:\n"
            "            await session.initialize()\n"
            "            tools = sorted(t.name for t in (await session.list_tools()).tools)\n"
            "            print(json.dumps({'tools': tools}))\n"
            "anyio.run(main)\n"
        )
        mcp_ws = root / "mcp-workspace"
        mcp_log = run([python, "-c", mcp_code, str(lian_cli), str(mcp_ws)], cwd=root)
        tools = []
        try:
            text = mcp_log.stdout or ""
            tools = json.loads(text[text.index("{"):]).get("tools", [])
        except ValueError:
            tools = []
        step("MCP stdio server lists the expected tools",
             mcp_log.returncode == 0 and len(tools) >= 15 and "run_lian" in tools and "trace_value" in tools,
             f"exit={mcp_log.returncode} tools={len(tools)}")
        if mcp_log.returncode != 0:
            print(mcp_log.stdout[-1500:], file=sys.stderr)

        ok = all(item["ok"] for item in steps)
        print(json.dumps({"wheel": wheel.name, "version": version, "ok": ok, "steps": steps},
                         ensure_ascii=False))
        return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
