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

* Linux, macOS, or Windows (11 mainstream languages use official PyPI `tree-sitter-*` packages automatically; prebuilt `linux_x86_64` `.so` libraries remain bundled for `abc`, `smali`, `llvm`, and offline fallback; multi-core `-c` uses Linux `fork`)
* Python 3.10+

### Download and Install

Clone the repository:

```shell
$ git clone https://github.com/yang-guangliang/lian.git
$ cd lian
```

Install Lian (CLI only):

```shell
$ pip install -e .
```

Optional extras:

```shell
$ pip install -e ".[ui]"    # Streamlit Web UI
$ pip install -e ".[mcp]"   # MCP agent support
```

Or run via Docker:

```shell
$ docker build -t lian .
$ docker run --rm -v "$PWD":/work lian run /work
```

### Running Lian

Lian supports both a command-line interface and a graphical web interface:

**1. Performing analysis via command line:**

```shell
$ lian run <path_to_code>
```

Languages are auto-detected from source file extensions when `-l` is omitted (`.`-prefixed skip dirs and `.txt` are ignored; pass `-l abc` explicitly for ABC bytecode).

Common options:

```shell
$ lian run --sarif --fail-on-finding <path_to_code>   # export SARIF 2.1.0 & exit 2 on findings
$ lian run --format json <path_to_code>               # pure JSON findings on stdout
$ lian run -l rust --enable-p2 -c 4 -f <path_to_code> # explicit language, P2 & multi-core
$ lian taint --default-settings <rules_dir> -w <ws>   # re-run taint on an existing workspace
```

The wrapper script `./scripts/lian.sh` forwards all subcommands (`run`, `semantic`, `taint`, `lang`) and defaults to `run`.

**2. Launching the visual analysis tool:**

```shell
$ ./scripts/lian-ui.sh
```

<kbd>![](docs/cn/img/lian-ui.png)</kbd>

For ABC bytecode files, use:

```shell
$ lian run -l abc <path_to_abc_bytecode.txt>
```

- `-l <lang>`: Target language name(s), comma-separated (supports `python`, `java`, `javascript`, `typescript`, `go`, `rust`, `c`, `cpp`, `csharp`, `php`, `ruby`, `abc`, `llvm`, `smali`; auto-detected when omitted).
- `--enable-p2`: Enables Phase II preliminary interprocedural summary analysis.
- `-c <cores>`: Sets CPU worker count for parallel frontend parsing and P1/P2/P3 semantic analysis (Linux `fork`).
- `--format text|json|sarif`: Controls terminal output format for taint findings.
- `--fail-on-finding`: Exits with code `2` when taint findings are reported (useful in CI).
- `--rules <dir>` (alias `--additional-settings`): Layers custom `source.yaml` / `sink.yaml` / `propagation.yaml` / `entry.yaml` on top of built-in rules in `default_settings/` (see [default_settings/README.md](default_settings/README.md)).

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

## Install Lian Agent Skill

Use Lian from Claude Code or Codex to answer questions about call graphs, value flow, and taint paths with `file:line` evidence (Linux x86_64 / WSL 2 Ubuntu x86_64).

```bash
bash scripts/install-skill.sh
```

See [skills/lian/SKILL.md](skills/lian/SKILL.md) and [skills/lian/references/usage.md](skills/lian/references/usage.md) for usage and troubleshooting.

## Documentation and Support

For more technical details, please refer to [Documentation](https://yian-lang.net/lian/en). Also, we provide [Lecture Notes on Program Analysis](https://yian-lang.net/lian/en/02.background/2-1.basics/) (covering fundamentals, dataflow analysis, pointer analysis, and taint analysis), as a reference.

Feel free to submit feedback and suggestions via [Issues](https://github.com/yang-guangliang/lian/issues),[Discussions](https://github.com/yang-guangliang/lian/discussions), and [Pull Requests](https://github.com/yang-guangliang/lian/pulls)!

## Project Status

Lian is an active and research-driven project. Lian is independently developed by the [SSR (System Security and Reliability) research group](https://yian-lang.net/guangliang) at Fudan University. We are committed to building a generic, scalable, and high-precision program security analysis infrastructure.

