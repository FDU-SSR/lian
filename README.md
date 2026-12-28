# The Lian Program Analysis Framework

**Lian** is a next-generation, high-precision program analysis framework designed for multi-language environments. It aims to deliver unified and powerful program analysis capabilities across diverse programming languages, including pointer analysis, dataflow analysis, and taint analysis.

## News

* 2026/07 The work behind Lian has been accepted by ISSTA 2026 "Fine-Grained Privacy Leakage Detection in OpenHarmony Apps".

## Background

Program analysis is a foundational technology in system security. The prior program analysis tools designed for mainstream statically typed languages (such as C/C++ and Java) are already highly mature and robust. However, in today's diverse programming language ecosystem, high-precision program analysis capabilities remain severely lacking, significantly hindering the analysis and enhancement of software security and reliability.

In past, many programming languages have become extremely popular:

- **Python** dominates artificial intelligence and data engineering;
- **TypeScript** became the #1 most-used language on GitHub in 2025. jointly with **JavaScript**, they power web and cross-platform application development;
- **Go** and **Rust** play critical roles in cloud services and systems programming.

Yet, traditional analysis tools still struggle to support these languages effectively:

- **Tight language binding**: Analysis logic is deeply coupled with the syntax and type systems of specific languages (e.g., C/C++, Java). Supporting a new language often requires rebuilding the entire system from scratch.
- **Failure under dynamic behavior**: Analysis algorithms heavily rely on stable object layouts and explicit type declarations. When analyzing untyped code or programs with dynamically evolving object structures, they either produce overly coarse approximations or suffer from state explosion.

## Unified Program Analysis

Despite vast syntactic differences across languages, program behaviors at the execution level can all be reduced to a common set of semantic operations, enabling unified analysis.

- **Generic Intermediate Representation (GIR)**: A concise and universal IR that supports both statically and dynamically typed languages. Translating any source language into GIR requires only ~1,600 lines of code.
  
- **Unified Analysis Engine**: High-precision pointer analysis, dataflow analysis, and taint analysis are implemented atop GIR. 

- **Support Inconsistency**: The framework provides an extensible plugin architecture to support custom analyses and be compatible with the features in various languages.

## Key Features

* **Source-code input**: Analyzing source code directly. No compiler is required.  
* **Multi-language support**: Supporting 11 high-level languages (`Python, JavaScript, TypeScript, Java, Go, Rust, C, C++, C#, PHP, Ruby`) as well as intermediate/bytecode formats (`OpenHarmony ArkTS / ABC bytecode, LLVM IR, Rust MIR, Smali`).  
* **Pointer-level precision**: Implementing flow-sensitive and context-sensitive pointer analysis.  
* **Multi-core parallel scalability**: Supporting Linux multiprocessing parallelization (`-c <cores>`) across frontend parsing and P1/P2/P3 semantic phases with low-memory copy-on-write sharing, validated on million-LOC open-source repositories.  
* **Dynamic semantics modeling**: Accurately handling prototype chains, higher-order functions, and dynamic property resolution.  
* **Security-oriented**: Providing a powerful taint analysis engine, enabling rapid development of vulnerability discovery tools.

## Usage

### System Requirements

* Linux environment  
* Python 3.10+

### Download and Install

Clone the repository:

```shell
$ git clone https://github.com/yang-guangliang/lian.git
$ cd lian
```

Install dependencies:

```shell
$ pip install -r requirements.txt
```

### Running Lian

Lian supports both a graphical user interface and command-line mode:

**1. Launching the visual analysis tool:**

```shell
$ ./scripts/lian-ui.sh
```

<kbd>![](docs/cn/img/lian-ui.png)</kbd>

**2. Performing analysis via command line:**

```shell
$ ./scripts/lian.sh -l <language> <path_to_code>
```

For ABC bytecode files, use:

```shell
$ ./scripts/lian.sh -l abc <path_to_abc_bytecode.txt>
```

To enable Phase II interprocedural summary analysis and multi-core multiprocessing on Linux, use:

```shell
$ ./scripts/lian.sh -l rust --enable-p2 -c 4 -f <path_to_code>
```

- `-l <lang>`: Target language name(s), comma-separated (supports `python`, `java`, `javascript`, `typescript`, `go`, `rust`, `c`, `cpp`, `csharp`, `php`, `ruby`, `abc`, `llvm`, `smali`).
- `--enable-p2`: Enables Phase II preliminary interprocedural summary analysis.
- `-c <cores>`: Sets CPU worker count for parallel frontend parsing and P1/P2/P3 semantic analysis (Linux `fork`).

**3. Bounding context-sensitive analysis with a context budget:**

The P3 top-down analysis is context-sensitive: a method called from different call sites is analyzed in separate contexts, which can lead to context explosion on large code bases. To keep the analysis tractable, Lian provides an optional *context budget*:

```shell
$ ./scripts/lian.sh --enable-context-budget -l <language> <path_to_code>
```

When enabled, the P3 analysis bounds call-site expansion and per-entry runtime using the following limits (all defined in `src/lian/config/config.py`):

| Parameter | Default | Meaning |
|---|---|---|
| `MAX_METHOD_CONTEXT` | `5` | Maximum number of contexts a single method may be expanded into |
| `MAX_TOTAL_CONTEXT` | `12000` | Maximum total number of contexts expanded per entry point |
| `MAX_ENTRY_SECONDS` | `300` | Per-entry wall-clock timeout limit in seconds (`<= 0` to disable) |

Budget-blocked call sites are not expanded inline; instead, the analysis falls back to the callee's existing summary, trading a small amount of precision for bounded analysis time and memory usage.

The context budget is **off by default**. Enable `--enable-context-budget` when analyzing large code bases becomes too slow or consumes too much memory, and tune the constants in `src/lian/config/config.py` to balance precision and performance.

## Lian Agent Skill

The [Lian Skill](skills/lian/SKILL.md) lets an Agent analyze Python code in natural language. The Agent calls Lian's analysis and value-flow tools and backs its answers with `file:line` source evidence. The Skill is maintained in the `skills/lian` directory of this repository.

Typical uses:

- tracing the functions through which user input reaches a sink such as a SQLite write;
- determining where a variable is overwritten and which value subsequent calls use;
- finding who calls a function and which callers a change may affect;
- call chains, indirect calls, taint flows, change impact, and patch verification.

### Requirements

The Lian Skill and its runtime currently support **Linux x86_64** and **WSL 2 Ubuntu x86_64** only. macOS, ARM, and native Windows installation are not supported.

- Python 3.10 or newer with the `venv` module (on Ubuntu, install `python3-venv`);
- `git` and network access for downloading Python dependencies;
- a native Claude Code or Codex host running inside WSL/Linux, in the same environment as the engine;
- Node.js with `npx` only when distributing the Skill through the Skills CLI.

### Installation

#### Option 1: Install from the repository (recommended)

Run the following from the repository root in WSL 2 Ubuntu x86_64 or Linux x86_64:

```bash
bash scripts/install-skill.sh
```

This is the single complete installation entry point in the repository for the engine, Skill, and MCP server. It builds the Linux wheel from a temporary source copy when needed, installs it into an isolated runtime virtual environment (or reuses a compatible existing runtime), copies the Skill, writes the `start-mcp.sh` launcher, and registers the `lian-skill` MCP server. The default install directory is `$LIAN_INSTALL_DIR`, or `${XDG_DATA_HOME:-~/.local/share}/lian-to-skill` when that variable is unset. A successful installation exits with code 0 and reports the `[ok] mcp_registration` step (with `--json`, a `"status": "ok"` result).

Common options:

| Option | Description |
|---|---|
| `--wheel <path>` | Install from a matching Linux x86_64 wheel instead of building one |
| `--wheel-sha256 <sha>` | Verify the wheel's SHA-256 and refuse to install on mismatch |
| `--host claude-code\|codex` | Select the host (Claude Code or Codex) |
| `--scope user\|project` | Install for the current user or the current project |
| `--project-dir <dir>` | Project directory used by project-scope installation |
| `--config-dir <dir>` | Override the host configuration directory |
| `--install-dir <dir>` | Override the runtime install directory |
| `--dry-run` | Preview the installation without writing files |
| `--json` | Produce machine-readable output |
| `--detect` | Only detect an existing runtime (read-only) |
| `--uninstall` | Remove the MCP registration, unmodified Skill copy, and runtime managed by this installer |
| `--prune-runtimes` | Remove old managed runtimes other than the current and previous ones |

**Single-file installer.** The repository can also build a standalone `dist/lian-skill-install.sh` that embeds the Linux wheel and the Skill and invokes the Skill's `setup.py`. If you already have this file, you can skip the repository checkout and run:

```bash
bash /path/to/lian-skill-install.sh
```

Build it with `python3 scripts/build-skill.py installer` (or `python3 scripts/build-skill.py all` to build both artifacts); `python3 scripts/build-skill.py wheel` builds only `dist/lian_analyzer-0.1.0-py3-none-linux_x86_64.whl`.

#### Option 2: Distribute only the Skill and install the runtime on demand

The Skill directory is `skills/lian`. In the candidate release stage, it can be distributed with the Skills CLI from a local or authorized repository; run the following from the repository root, for example:

```bash
npx -y skills@1.12.2 add "$PWD" --skill lian -g -a claude-code --copy -y
```

For Claude Code user scope, the Skill should then be present at `~/.claude/skills/lian/SKILL.md`.

You can also copy `skills/lian` directly into the host's Skill directory (for Claude Code: `~/.claude/skills/lian` for user scope, or `<project>/.claude/skills/lian` for project scope; for Codex: `~/.agents/skills/lian` or `<project>/.agents/skills/lian`). When only the Skill is present, the Agent first runs a read-only detection:

```bash
python3 <Skill directory>/scripts/setup.py --detect --json
```

It then shows the version, platform, source, install directory, and scope, and runs the installer without `--detect` only after obtaining explicit consent:

```bash
python3 <Skill directory>/scripts/setup.py
```

Available options include `--wheel <path>` and `--wheel-sha256 <sha>`, `--version <version>`, `--host claude-code|codex`, `--scope user|project`, `--install-dir <dir>`, `--dry-run`, `--json`, `--uninstall`, and `--prune-runtimes`. A compatible existing runtime is reused; otherwise the wheel is installed into an isolated venv. If no matching wheel is available, build one from this repository with `python3 scripts/build-skill.py wheel` (output: `dist/lian_analyzer-0.1.0-py3-none-linux_x86_64.whl`) and supply its absolute path and SHA-256.

### Ask a question in any Python project

After installation, open a new host session (Claude Code or Codex) in any Python project directory and ask, for example:

> Use Lian to analyze this project: through which functions does user input reach the SQLite write? Point out where it is overwritten and give the file and line numbers.

A newly registered MCP server usually appears only in a new session. If the `lian-skill` tools are not visible in the current session, open a new session in the target project directory and ask again. The Agent loads the Lian Skill, actually calls Lian's analysis and value-flow tools, and answers with `file:line` evidence. It should distinguish facts returned by Lian from conclusions drawn by reading the source itself.

### Verify the results

- For a repository installation, check the `[ok] mcp_registration` step in the terminal output (exit code 0, or `"status": "ok"` with `--json`), and run `claude mcp get lian-skill` to confirm that the MCP registration points to the `start-mcp.sh` launcher under the install directory. In Claude Code, `/mcp` shows whether `lian-skill` is connected; for Codex, check the `[mcp_servers.lian-skill]` section in `~/.codex/config.toml` or `<project>/.codex/config.toml`.
- In an accepted answer, the Agent has actually called Lian's analysis and value-flow tools (for example `run_lian` and `trace_value` through the `lian-skill` MCP server) instead of only reading the code, and it cites source `file:line` evidence for each key claim.
- For the example question, the answer should point to the entry where user input is read, the functions and calls it passes through, the SQLite write location, and any statement that overwrites the value. For overwrite cases, it should state the original value, the overwriting statement, and which value the later call actually uses.

### More information and uninstall

See [SKILL.md](skills/lian/SKILL.md) for the full Agent workflow, and [installation.md](skills/lian/references/installation.md) for installation, update, and troubleshooting details.

Uninstall:

```bash
# Installed from the repository
bash scripts/install-skill.sh --uninstall

# Skill-only installation
python3 <Skill directory>/scripts/setup.py --uninstall
```

Uninstall removes the MCP registration, unmodified Skill copies, and runtimes managed by the installer. To clean up old managed runtimes other than the current and previous ones, use `--prune-runtimes`.

## Documentation and Support

For more technical details, please refer to [Documentation](https://yian-lang.net/lian/en). Also, we provide [Lecture Notes on Program Analysis](https://yian-lang.net/lian/en/02.background/2-1.basics/) (covering fundamentals, dataflow analysis, pointer analysis, and taint analysis), as a reference.

Feel free to submit feedback and suggestions via [Issues](https://github.com/yang-guangliang/lian/issues),[Discussions](https://github.com/yang-guangliang/lian/discussions), and [Pull Requests](https://github.com/yang-guangliang/lian/pulls)!

## Project Status

Lian is an active and research-driven project. Lian is independently developed by the [SSR (System Security and Reliability) research group](https://yian-lang.net/guangliang) at Fudan University. We are committed to building a generic, scalable, and high-precision program security analysis infrastructure.

