# Use with AI Agents

Lian ships an Agent Skill that turns natural-language questions into precise program analysis. Users do not need to know GIR, SFG, pointer analysis, or Lian commands.

## Quick Start (0.1.0 candidate)

Use WSL 2 Ubuntu x86_64 with native Claude Code, Python 3.10+, `venv`, and `npx`. Start from the Lian checkout root.

`npx skills add` installs the Skill into the agent's Skill directory. The wheel supplies the engine for this candidate, and the agent can reuse an existing compatible engine. The hosted Skill command and PyPI distribution still need release verification.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install build
.venv/bin/python scripts/build_wheels.py --platform linux_x86_64
realpath dist/lian_analyzer-*-py3-none-linux_x86_64.whl
sha256sum dist/lian_analyzer-*-py3-none-linux_x86_64.whl

npx -y skills@1.12.2 add "$PWD" --skill lian -g -a claude-code --copy -y
cd examples/request_db
claude
```

Ask Claude Code to use Lian to explain how the ordinary and demo usernames reach SQLite in `request_to_db.py`, with source locations and evidence from a value-flow query. If the engine is missing, approve the install after reviewing the plan and provide the candidate wheel path and SHA-256. Open a new session to continue if the host needs to reload its MCP tools.

The check passes when Claude Code calls `run_lian` and `trace_value`, observes the flow from line 17 to line 13, and identifies line 25 as the definition reaching the demo call on line 26.

To install the engine and register the Skill together, run `bash scripts/install.sh --with-skill --wheel /absolute/path/to/candidate.whl` from the checkout. See the [Skill installation reference](../../skills/lian/references/installation.md) for separate commands.

## What the agent does

1. Loads the `lian` Skill and checks readiness with `lian doctor --json` and `lian status --project <path> --json`.
2. Analyzes the project when needed (`lian analyze <path> --json`, with `--async` + `status --wait` for long runs).
3. Queries functions, call chains, value propagation (`trace-value`), and taint flows with `lian query ... --json` (or the equivalent `lian-skill` MCP tools).
4. Answers with `file:line` evidence and states analysis limitations.

## Supported hosts

| Host | Skill location | MCP registration | Status |
| --- | --- | --- | --- |
| Claude Code (WSL 2 Ubuntu x86_64) | `~/.claude/skills/lian` or `<project>/.claude/skills/lian` | `claude mcp` (`lian-skill`) | Verified |
| Claude Code (Windows x86_64 native) | `%USERPROFILE%\.claude\skills\lian` or `<project>\.claude\skills\lian` | `claude mcp` (`lian-skill`), launcher `start-mcp.cmd` | Native engine CLI/MCP verified; host adapter config-tested |
| Codex CLI | `~/.agents/skills/lian` or `<project>/.agents/skills/lian` | `[mcp_servers.lian-skill]` in `~/.codex/config.toml` or project `.codex/config.toml` | Adapter implemented; real client pending |
| Cursor / other Skills CLI hosts | host-defined | not automatic | Unverified |
| A3 | — | — | Pending |

Windows-native hosts cannot drive a WSL engine; use the native Windows x86_64 engine (`py3-none-win_amd64` wheel, `py -3 ...setup.py`) or run the host inside WSL 2 Ubuntu. macOS/ARM are not supported in 0.1.0.

## Use cases

| Scenario | Example question |
| --- | --- |
| Code understanding | Help me understand the core business logic of this project |
| Call relationships | Which modules call this function? |
| Dynamic calls | Which functions might this indirect call reach? |
| Data provenance | Where does this variable's value come from? |
| Data propagation | Where does user input eventually flow? |
| Vulnerability detection | Does this project have a path traversal vulnerability? |
| Vulnerability understanding | Explain how this vulnerability is formed |
| Change impact | Which modules are affected if I change this function? |
| Code review | Did this commit introduce a security problem? |
| Patch verification | Does this patch actually block the dangerous flow? |

For CLI commands, JSON schemas, exit codes, and detailed workflows see the Skill references ([`skills/lian/references/`](../../skills/lian/references/) in the source tree).

## Python API

```python
from lian.api import analyze, capabilities, query, status

result = analyze("/abs/path/to/project", force=True)
print(result["run_id"], result["status"])
print(status("/abs/path/to/project")["status"])
print(query("trace-value", path="/abs/path/to/project",  # same path that was analyzed
            source_file="app.py", source_line=10, source_symbol="value",
            use_file="app.py", use_line=20, use_symbol="value")["status"])
```

`analyze`, `status`, `query`, and `capabilities` return the same dictionaries as the corresponding CLI `--json` output (including error envelopes). `query` supports `methods`, `find-method`, `method-source`, `callers`, `callees`, `call-path`, `trace-value`, `flows-from`, `flows-to`, `taint-flows`, and `annotate`.
