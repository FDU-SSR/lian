# 与 AI 智能体一起使用

Lian 附带一个 Agent Skill，把自然语言问题转化为精确的程序分析。用户不需要了解 GIR、SFG、指针分析，也不需要记住 Lian 命令。

## Quick Start（0.1.0 候选版本）

使用 WSL 2 Ubuntu x86_64，准备原生 Claude Code、Python 3.10+、`venv` 和 `npx`。

`npx skills add` 把 Skill 安装到 Agent 目录。构建 wheel 是为了给候选版本提供单独的引擎安装包，首次使用时可以复用已有的兼容引擎。官方远端的 Skill 安装命令和 PyPI 包渠道仍待发布验收。

从 Lian 仓库根目录执行：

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

提问「用 Lian 分析 `request_to_db.py` 中普通请求和演示请求的用户名如何传到 SQLite。请给出实际查询结果和行号。」缺少引擎时，Agent 会先请你同意，再用你提供的候选 wheel 路径和校验值安装。注册后若宿主需要刷新，重新打开会话以接续原问题。

Claude Code 实际调用 `run_lian` 和 `trace_value`，给出第 17 行到第 13 行的值流，以及第 25 行的 `"guest"` 对第 26 行的到达定义，即为通过。

如果希望同时安装引擎和注册 Skill，从仓库根目录执行 `bash scripts/install.sh --with-skill --wheel /绝对路径/候选.whl`。两个步骤也可以分别执行，命令见 [Skill 安装参考](../../skills/lian/references/installation.md)。

## Agent 会做什么

1. 加载 `lian` Skill，用 `lian doctor --json` 与 `lian status --project <path> --json` 检查环境与已有结果。
2. 需要时分析项目（`lian analyze <path> --json`；长任务用 `--async` + `status --wait`）。
3. 用 `lian query ... --json`（或等价的 `lian-skill` MCP 工具）查询函数、调用链、值传播（`trace-value`）与污点流。
4. 用 `文件:行号` 给出证据，并说明分析范围与局限。

## 支持的宿主

| 宿主 | Skill 目录 | MCP 注册 | 状态 |
| --- | --- | --- | --- |
| Claude Code（WSL 2 Ubuntu x86_64） | `~/.claude/skills/lian` 或 `<项目>/.claude/skills/lian` | `claude mcp`（`lian-skill`） | 已验证 |
| Claude Code（Windows x86_64 原生） | `%USERPROFILE%\.claude\skills\lian` 或 `<项目>\.claude\skills\lian` | `claude mcp`（`lian-skill`），启动器 `start-mcp.cmd` | Windows 引擎 CLI/MCP 已验证；宿主适配配置级测试通过 |
| Codex CLI | `~/.agents/skills/lian` 或 `<项目>/.agents/skills/lian` | `~/.codex/config.toml` 或项目 `.codex/config.toml` 中的 `[mcp_servers.lian-skill]` | 适配已实现，真实客户端待验证 |
| Cursor 等其他 Skills CLI 宿主 | 由宿主决定 | 不自动注册 | 待验证 |
| A3 | — | — | 待确认 |

Windows 原生宿主不能驱动 WSL 中的引擎；请使用 Windows 原生 x86_64 引擎（`py3-none-win_amd64` wheel、`py -3 ...setup.py`），或在 WSL 2 Ubuntu 内运行宿主。0.1.0 不支持 macOS/ARM。

## 应用场景

| 场景 | 示例问题 |
| --- | --- |
| 代码理解 | 帮我理解这个项目的核心业务逻辑 |
| 调用关系 | 哪些模块会调用这个函数？ |
| 动态调用 | 这个间接调用可能调用哪些函数？ |
| 数据溯源 | 这个变量的值从哪里来？ |
| 数据传播 | 用户输入最终被传递到了哪些位置？ |
| 漏洞检测 | 这个项目是否存在路径穿越漏洞？ |
| 漏洞理解 | 帮我分析这个漏洞形成的完整过程 |
| 变更影响 | 修改这个函数会影响哪些模块？ |
| 代码审查 | 检查这次 commit 是否引入安全问题 |
| 安全验证 | 这个补丁是否真正阻断了危险数据流？ |

完整 CLI 命令、JSON 结构、退出码与场景配方见 Skill references（源码树中的 [`skills/lian/references/`](../../skills/lian/references/)）。

## Python API

```python
from lian.api import analyze, capabilities, query, status

result = analyze("/abs/path/to/project", force=True)
print(result["run_id"], result["status"])
print(status("/abs/path/to/project")["status"])
print(query("trace-value", path="/abs/path/to/project",  # 与当初分析的路径一致
            source_file="app.py", source_line=10, source_symbol="value",
            use_file="app.py", use_line=20, use_symbol="value")["status"])
```

`analyze`、`status`、`query`、`capabilities` 返回与对应 CLI `--json` 完全相同的字典（包括错误信封）。`query` 支持 `methods`、`find-method`、`method-source`、`callers`、`callees`、`call-path`、`trace-value`、`flows-from`、`flows-to`、`taint-flows`、`annotate`。
