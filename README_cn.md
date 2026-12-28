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

* Linux 环境
* Python 3.10+

### 安装

克隆仓库:

```shell
$ git clone https://github.com/yang-guangliang/lian.git
$ cd lian
```

安装依赖:

```shell
$ pip install -r requirements.txt
```

### 运行

Lian 支持可视化界面与命令行两种模式：

**1. 启动可视化工具：**

```shell
$ ./scripts/lian-ui.sh
```
<kbd>![](docs/cn/img/lian-ui.png)</kbd>

**2. 命令行直接分析：**

```shell
$ ./scripts/lian.sh -l <language> <path_to_code>
```

分析 ABC 字节码文件时，使用：

```shell
$ ./scripts/lian.sh -l abc <字节码文件路径.txt>
```

开启二阶段过程间摘要分析与 Linux 多核并行分析时，使用：

```shell
$ ./scripts/lian.sh -l rust --enable-p2 -c 4 -f <path_to_code>
```

- `-l <语言>`：目标语言标识，支持英文逗号分隔（可选 `python`、`java`、`javascript`、`typescript`、`go`、`rust`、`c`、`cpp`、`csharp`、`php`、`ruby`、`abc`、`llvm`、`smali`）。
- `--enable-p2`：开启 P2 过程间初步摘要分析。
- `-c <核数>`：配置并行 CPU 核数，加速前端解析及 P1/P2/P3 语义分析阶段（Linux `fork`）。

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

## Lian Agent Skill（Agent 技能）

[Lian Skill](skills/lian/SKILL.md) 让你用自然语言分析 Python 代码。Agent 会调用 Lian 的分析与值流工具，并在回答中以 `文件:行号` 作为源码证据。Skill 位于本仓库的 `skills/lian` 目录。

典型用途：

- 追踪用户输入经过哪些函数，最终到达哪里（例如 SQLite 写入）；
- 判断一个变量在哪里被覆盖，以及后续调用使用的是哪个值；
- 查询谁调用了某个函数，了解改动可能影响哪些调用方；
- 调用链、间接调用、污点流、变更影响与补丁安全验证。

### 环境要求

Lian Skill 及其运行时目前仅支持 **Linux x86_64** 与 **WSL 2 Ubuntu x86_64**；macOS、ARM 与原生 Windows 安装不在支持范围内。

- Python 3.10+，包含 `venv` 模块（Ubuntu 需安装 `python3-venv`）；
- `git`，以及能下载 Python 依赖的网络；
- 在 WSL/Linux 内原生运行的 Claude Code 或 Codex 宿主，且与引擎处于同一环境；
- 仅在通过 Skills CLI 分发 Skill 时需要 Node.js 与 `npx`。

### 安装

#### 方式一：从仓库安装（推荐）

在 WSL 2 Ubuntu x86_64 或 Linux x86_64 的仓库根目录执行：

```bash
bash scripts/install-skill.sh
```

这是仓库中安装引擎、Skill 与 MCP 的唯一完整入口。它会按需从临时源码副本构建 Linux wheel，安装到隔离的运行时虚拟环境（已有兼容运行时会复用），复制 Skill、写入 `start-mcp.sh` 启动器，并注册 `lian-skill` MCP。默认安装目录为 `$LIAN_INSTALL_DIR`；未设置时为 `${XDG_DATA_HOME:-~/.local/share}/lian-to-skill`。安装成功时退出码为 0，并显示 `[ok] mcp_registration` 步骤（加 `--json` 时输出 `"status": "ok"`）。

常用选项：

| 选项 | 说明 |
|---|---|
| `--wheel <path>` | 使用匹配的 Linux x86_64 wheel 安装，而不是现场构建 |
| `--wheel-sha256 <sha>` | 校验 wheel 的 SHA-256，不一致时拒绝安装 |
| `--host claude-code\|codex` | 选择宿主（Claude Code 或 Codex） |
| `--scope user\|project` | 安装到当前用户或当前项目 |
| `--project-dir <dir>` | 项目级安装使用的项目目录 |
| `--config-dir <dir>` | 覆盖宿主配置目录 |
| `--install-dir <dir>` | 覆盖运行时安装目录 |
| `--dry-run` | 只预览安装步骤，不写入文件 |
| `--json` | 输出机器可读结果 |
| `--detect` | 只检测已有运行时（只读） |
| `--uninstall` | 清理本安装器管理的 MCP 注册、未改动的 Skill 副本与运行时 |
| `--prune-runtimes` | 清理当前与上一个之外的旧受管运行时 |

**单文件安装包。** 仓库还可以构建独立的 `dist/lian-skill-install.sh`，内嵌 Linux wheel 与 Skill，并调用 Skill 的 `setup.py`。如果已拿到该文件，可跳过克隆仓库，直接执行：

```bash
bash /实际路径/lian-skill-install.sh
```

构建命令：`python3 scripts/build-skill.py installer`（或 `python3 scripts/build-skill.py all`，同时生成 wheel 与安装包）；`python3 scripts/build-skill.py wheel` 仅构建 `dist/lian_analyzer-0.1.0-py3-none-linux_x86_64.whl`。

#### 方式二：仅分发 Skill，按需安装运行时

Skill 目录为 `skills/lian`。候选发布阶段可在仓库根目录通过 Skills CLI 从本地或已授权仓库分发，例如：

```bash
npx -y skills@1.12.2 add "$PWD" --skill lian -g -a claude-code --copy -y
```

安装完成后，Claude Code 用户作用域下应出现 `~/.claude/skills/lian/SKILL.md`。

也可以直接把 `skills/lian` 复制到宿主的 Skill 目录（Claude Code 用户作用域为 `~/.claude/skills/lian`，项目作用域为 `<项目>/.claude/skills/lian`；Codex 用户作用域为 `~/.agents/skills/lian`，项目作用域为 `<项目>/.agents/skills/lian`）。仅安装 Skill 时，Agent 会先执行只读检测：

```bash
python3 <Skill目录>/scripts/setup.py --detect --json
```

随后展示版本、平台、来源、安装目录与作用域，并在取得用户明确同意后才运行不带 `--detect` 的安装命令：

```bash
python3 <Skill目录>/scripts/setup.py
```

可用选项包括 `--wheel <path>`、`--wheel-sha256 <sha>`、`--version <version>`、`--host claude-code|codex`、`--scope user|project`、`--install-dir <dir>`、`--dry-run`、`--json`、`--uninstall`、`--prune-runtimes`。已有兼容运行时会复用；否则会把 wheel 安装到隔离的 venv。如果还没有匹配的 wheel，可在本仓库执行 `python3 scripts/build-skill.py wheel` 构建 `dist/lian_analyzer-0.1.0-py3-none-linux_x86_64.whl`，并把它的绝对路径与 SHA-256 提供给 Agent。

### 在任意 Python 项目中提问

安装完成后，在任意 Python 项目目录下新开宿主会话（Claude Code 或 Codex），例如提问：

> 请用 Lian 分析这个项目：用户输入经过哪些函数到达 SQLite 写入？请指出覆盖位置并给出文件和行号。

新注册的 MCP 通常需要新开会话才会出现。如果当前会话看不到 `lian-skill` 工具，在目标项目目录新开会话后继续提问即可。Agent 会加载 Lian Skill，真实调用 Lian 的分析与值流工具，并给出 `文件:行号` 证据；它应区分 Lian 返回的结果与仅通过阅读源码得出的判断。

### 核对结果

- 仓库安装可查看终端中的 `[ok] mcp_registration` 步骤（退出码 0；加 `--json` 时为 `"status": "ok"`），并执行 `claude mcp get lian-skill` 确认 MCP 注册指向安装目录下的 `start-mcp.sh` 启动器。Claude Code 中可用 `/mcp` 查看 `lian-skill` 是否连接；Codex 可检查 `~/.codex/config.toml` 或 `<项目>/.codex/config.toml` 中的 `[mcp_servers.lian-skill]` 段。
- 合格的回答应显示 Agent 真实调用了 Lian 的分析与值流工具（例如通过 `lian-skill` MCP 调用 `run_lian` 与 `trace_value`），而不是仅凭阅读源码作答；关键结论应给出源码 `文件:行号` 证据。
- 对示例问题，回答应指出用户输入的读取位置、经过的函数与调用、SQLite 写入点，以及发生覆盖的语句；存在覆盖时，还应说明原值、覆盖语句和后续调用实际使用的值。

### 更多信息与卸载

Agent 工作流详见 [SKILL.md](skills/lian/SKILL.md)；安装、更新与排障详见 [installation.md](skills/lian/references/installation.md)。

卸载：

```bash
# 从仓库安装
bash scripts/install-skill.sh --uninstall

# 仅安装 Skill
python3 <Skill目录>/scripts/setup.py --uninstall
```

卸载会清理安装器管理的 MCP 注册、未改动的 Skill 副本与运行时；需要清理当前与上一个之外的旧受管运行时，可使用 `--prune-runtimes`。

## 文档与支持

更多技术细节，请参考[中文文档](https://yian-lang.net/lian/cn/)。我们也提供了[程序分析讲义](https://yian-lang.net/lian/cn/02.background/2-1.basics/)（共四章，包括基础、数据流、指针分析、污点分析），供参考。

欢迎通过[Issues](https://gitee.com/fdu-ssr/lian/issues)提交反馈和建议！

## 项目状态

Lian是一个活跃的、研究驱动项目，由[复旦大学SSR（系统安全与可靠性）研究组](https://yian-lang.net/guangliang)独立开发。我们致力于构建一个通用、可扩展、高精度的程序安全分析基础设施。

如有问题，也欢迎直接联系作者杨广亮： yanggl at fudan.edu.cn
