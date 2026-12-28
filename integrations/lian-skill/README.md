# 莲花 Lian Skill

[Lian Skill](../../skills/lian/SKILL.md) 让你用自然语言分析 Python 代码。Agent 调用莲花检查数据流和调用关系，并在回答中引用源码文件和行号。

## 用途

- 追踪用户输入经过哪些函数，最终到达哪里。
- 判断一个变量在哪里被覆盖，以及后续调用使用的是哪个值。
- 查询谁调用了某个函数，了解改动可能影响哪些调用方。

## 安装指南

以下步骤以 WSL 2 Ubuntu x86_64 上的 Claude Code 为例。准备 WSL 原生的 Claude Code、Python 3.10+、`venv`、`npx`，以及能下载依赖的网络。在本分支的仓库根目录执行安装命令。Skill 的候选 wheel 从临时源码副本构建，并在独立环境中安装。

### 1. 安装 Skill

```bash
npx -y skills@1.12.2 add "$PWD" --skill lian -g -a claude-code --copy -y
```

安装完成后，Claude Code 用户目录下应出现 `~/.claude/skills/lian/SKILL.md`。Skill 首次使用时会检查已有引擎，兼容则复用。

### 2. 缺少引擎时准备候选 wheel

如果已经拿到匹配 Linux x86_64 的候选 wheel，记录它的绝对路径和 SHA-256 即可。如果手头只有源码，从仓库根目录构建一份。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install build
.venv/bin/python scripts/build_wheels.py --platform linux_x86_64
wheel="$(realpath dist/lian_analyzer-0.1.0-py3-none-linux_x86_64.whl)"
printf '%s\n' "$wheel"
sha256sum "$wheel"
```

### 3. 打开 SQLite 样例并提问

```bash
cd examples/request_db
claude
```

> 用 Lian 分析 `request_to_db.py`。普通请求和演示请求里的用户名怎样传到 SQLite 写入？请实际查询值流，指出覆盖发生的位置，并给出文件和行号。

缺少兼容引擎时，Agent 会先征求同意。确认后，提供候选 wheel 的绝对路径和 SHA-256，Agent 将安装引擎并注册 `lian-skill` MCP。注册后如果当前会话需要刷新，在样例目录新开会话，继续提问。

### 4. 核对结果

可以用 `claude mcp get lian-skill` 查看连接。验收时，Claude Code 应实际调用 `run_lian` 和 `trace_value`，并给出以下证据。

- 普通请求中，第 17 行读取的用户名传到了第 13 行的 SQLite 写入点。
- 演示请求中，第 23 行读取的原值在第 25 行被 `"guest"` 覆盖，第 26 行的调用使用覆盖后的值。

## 一键安装

如果已拿到 WSL 一键安装包，可以跳过上面的第 1、2 步。安装包自带 Linux wheel，一次完成引擎安装、Skill 安装和 MCP 注册。

```bash
bash /实际路径/lian-skill-install.sh
```

当终端显示 `[ok] mcp_registration` 和 `Lian installer: ok`，继续按第 3、4 步提问和验收。从仓库自行构建该安装包时，在第 2 步构建 wheel 之后执行 `python3 scripts/build-installer.py "$wheel"`，产物位于 `dist/lian-skill-install.sh`。

分开安装引擎和注册 Skill、Windows 原生安装以及排障命令见 [安装参考](../../skills/lian/references/installation.md)。
