# 莲花Lian程序分析框架

莲花Lian系统是新一代面向多语言场景的高精度程序分析框架，旨在为多种语言提供统一的、强大的程序分析能力，包括指针分析、数据流分析、污点分析等。

## 最新进展

* 2026/07 Lian关于鸿蒙安全分析的工作已被顶会ISSTA 2026收录“Fine-Grained Privacy Leakage Detection in OpenHarmony Apps”。

## 背景

程序分析是安全领域基石性技术。针对主流静态语言（如 C/C++ 和 Java）的程序分析工具已经非常的成熟和强大。但是面向当前多样化的编程语言生态，程序分析的能力依然非常缺乏，严重影响软件安全性和可靠性的分析和加强。

很多编程语言已经非常流行。例如，Python在人工智能与数据工程领域占据主导地位；TypeScript在2025年已跃居GitHub语言流行度第一，它和JavaScript支撑着Web与跨平台应用开发；Go和Rust在云服务和系统编程中发挥重要作用。但是，到目前为止，传统工具在适配支持这些语言时往往存在以下问题：

- **语言绑定严重**：分析逻辑与特定语言（如 C/C++ 和 Java）的语法、类型系统深度耦合，支持新语言需推倒重来
- **动态行为失效**：分析算法非常依赖稳定的对象布局和类型声明，在处理无类型、动态对象演化时，要么过度近似，要么计算爆炸

## 统一程序分析

尽管语言语法千差万别，但在底层执行逻辑上，程序行为都可以规约为通用的语义操作，并进行统一的程序分析。

- **通用中间语言GIR (Generic IR)**：简洁、通用，既可支持静态类型语言，也可支持动态类型语言；仅需~1600行代码，即可将任一门语言翻译为GIR；

- **统一程序分析**：在GIR层上，实现高精度指针分析、数据流分析、污点分析；

- **兼顾语言差异性**：通过插件机制，支持自定义插件，为语言特性提供支持。

## 特点

* **源码输入**：支持源代码分析，无需编译器参与；
* **多语言支持**：支持 `Python、JavaScript、TypeScript、Java、Go、Rust、C、C++、C#、PHP、Ruby` 共 11 门高级语言，以及 `鸿蒙 ArkTS / ABC 字节码、LLVM IR、Rust MIR、Smali`；
* **指针级高精度**：实现流敏感（Flow-sensitive）和上下文敏感（Context-sensitive）的指针分析；
* **多核并行扩展性**：Linux 下支持通过 `-c <核数>` 对前端解析及 P1/P2/P3 全语义阶段启用多进程并行加速，结合共享只读基表控制峰值内存，支持百万行级大型开源项目分析；
* **动态语义建模**：支持对原型链、高阶函数、动态属性解析的分析；
* **安全导向**：提供强大的污点分析引擎，方便快速构建漏洞挖掘工具。

## 使用

### 系统要求

* Linux、macOS 或 Windows（11 门主流语言默认通过官方 PyPI `tree-sitter-*` 包自动跨平台加载；`abc`、`smali`、`llvm` 及离线回退继续使用随仓库自带的 `linux_x86_64` `.so`；多核 `-c` 并行基于 Linux `fork`）
* Python 3.10+

### 安装

克隆仓库:

```shell
$ git clone https://github.com/yang-guangliang/lian.git
$ cd lian
```

安装依赖（仅命令行核心）:

```shell
$ pip install -e .
```

可选扩展:

```shell
$ pip install -e ".[ui]"    # Streamlit 可视化界面
$ pip install -e ".[mcp]"   # MCP Agent 支持
```

也可以通过 Docker 一键运行:

```shell
$ docker build -t lian .
$ docker run --rm -v "$PWD":/work lian run /work
```

### 运行

Lian 支持命令行与可视化界面两种模式：

**1. 命令行直接分析：**

```shell
$ lian run <path_to_code>
```

省略 `-l` 时会按源码后缀自动识别语言（跳过 `.git`、`node_modules`、`.venv` 等目录，且不从 `.txt` 误识别 `abc`；分析 ABC 字节码时显式传入 `-l abc`）。

常用参数：

```shell
$ lian run --sarif --fail-on-finding <path_to_code>   # 输出 SARIF 2.1.0，扫出漏洞返回退出码 2
$ lian run --format json <path_to_code>               # 终端输出纯净 JSON 结果
$ lian run -l rust --enable-p2 -c 4 -f <path_to_code> # 指定语言、开启 P2 与多核并行
$ lian taint --default-settings <rules_dir> -w <ws>   # 基于已有工作区单独重跑污点分析
```

`./scripts/lian.sh` 会自动转发所有子命令（`run`、`semantic`、`taint`、`lang`），省略子命令时默认按 `run` 处理。

**2. 启动可视化工具：**

```shell
$ ./scripts/lian-ui.sh
```
<kbd>![](docs/cn/img/lian-ui.png)</kbd>

分析 ABC 字节码文件时，使用：

```shell
$ lian run -l abc <字节码文件路径.txt>
```

- `-l <语言>`：目标语言标识，支持英文逗号分隔（可选 `python`、`java`、`javascript`、`typescript`、`go`、`rust`、`c`、`cpp`、`csharp`、`php`、`ruby`、`abc`、`llvm`、`smali`；省略时自动识别）。
- `--enable-p2`：开启 P2 过程间初步摘要分析。
- `-c <核数>`：配置并行 CPU 核数，加速前端解析及 P1/P2/P3 语义分析阶段（Linux `fork`）。
- `--format text|json|sarif`：控制污点分析的终端输出格式。
- `--fail-on-finding`：发现污点结果时返回退出码 `2`（便于接入 CI）。
- `--rules <目录>`（同 `--additional-settings`）：在内置规则 `default_settings/` 之上叠加自定义 `source.yaml` / `sink.yaml` / `propagation.yaml` / `entry.yaml`（示例见 [default_settings/README.md](default_settings/README.md)）。

**3. 使用上下文预算限制上下文敏感分析：**

P3 自上而下分析是上下文敏感的：同一方法被不同调用点调用时，会在不同的上下文中分别分析，在大规模代码上可能引起上下文爆炸。为了控制分析规模，Lian 提供了可选的*上下文预算*：

```shell
$ ./scripts/lian.sh --enable-context-budget -l <language> <path_to_code>
```

开启后，P3 分析会按以下上限约束调用点展开规模与单入口分析耗时（均定义在 `src/lian/config/config.py` 中）：

| 参数 | 默认值 | 含义 |
|---|---|---|
| `MAX_METHOD_CONTEXT` | `5` | 单个方法最多被展开分析的上下文数 |
| `MAX_TOTAL_CONTEXT` | `12000` | 每个入口点允许展开的上下文总数 |
| `MAX_ENTRY_SECONDS` | `300` | 单入口分析墙钟超时上限（秒），`<= 0` 关闭 |

被预算拦截的调用点不再内联展开，分析会回退到被调用方法已有的摘要进行近似，用少量精度换取有界的分析时间和内存消耗。

该预算**默认关闭**。当大型代码库的分析过慢或内存占用过高时再开启 `--enable-context-budget`，并通过调整 `src/lian/config/config.py` 中的阈值来权衡精度与性能。

## 安装 Lian Agent Skill

在 Claude Code 或 Codex 中接入 Lian，用于查询调用关系、数据流向和污点路径，并给出 `文件:行号` 证据（仅支持 Linux x86_64 / WSL 2 Ubuntu x86_64）。

```bash
bash scripts/install-skill.sh
```

用法、常用命令和排障见 [skills/lian/SKILL.md](skills/lian/SKILL.md) 与 [skills/lian/references/usage.md](skills/lian/references/usage.md)。

## 文档与支持

更多技术细节，请参考[中文文档](https://yian-lang.net/lian/cn/)。我们也提供了[程序分析讲义](https://yian-lang.net/lian/cn/02.background/2-1.basics/)（共四章，包括基础、数据流、指针分析、污点分析），供参考。

欢迎通过[Issues](https://gitee.com/fdu-ssr/lian/issues)提交反馈和建议！

## 项目状态

Lian是一个活跃的、研究驱动项目，由[复旦大学SSR（系统安全与可靠性）研究组](https://yian-lang.net/guangliang)独立开发。我们致力于构建一个通用、可扩展、高精度的程序安全分析基础设施。

如有问题，也欢迎直接联系作者杨广亮： yanggl at fudan.edu.cn
