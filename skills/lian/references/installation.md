# 安装、检测与卸载

## 1. 支持环境

- 操作系统：**Linux x86_64** 或 **WSL 2 Ubuntu x86_64**（不支持原生 Windows、macOS、ARM）
- Python：**3.10+**（需要 `python3-venv`）
- 宿主：**Claude Code** 或 **Codex**（须运行在 Linux/WSL 内）

## 2. 常用命令

```bash
# 完整安装（从仓库根目录执行：按需构建 wheel、安装运行时、复制 Skill 并注册 lian-skill MCP）
bash scripts/install-skill.sh

# 只读检测环境与已有安装（不写配置、不建 venv）
python3 skills/lian/setup.py --detect --json

# 预览将要修改哪些路径（不真正落盘）
python3 skills/lian/setup.py --dry-run

# 卸载受管的 Skill、运行时和 MCP 注册（保留 workspace/ 里的历史分析结果）
python3 skills/lian/setup.py --uninstall
```

- 指定宿主机或作用域：加 `--host claude-code|codex`、`--scope user|project`（`project` 模式配合 `--project-dir <目录>`）。
- 已有打包好的 wheel：加 `--wheel <path.whl> --wheel-sha256 <sha256>`。
- 安装完成后，在 Claude Code / Codex 里**新开会话**即可看到 `lian-skill` 工具。

## 3. 常见报错处理

| 报错关键词 | 原因与处理 |
| --- | --- |
| `unsupported platform` | 当前不是 Linux x86_64，请切到 x86_64 Linux 或 WSL 2 Ubuntu |
| `claude command was not found` / `Windows executable` | WSL 内未装原生 Claude Code 或 `PATH` 指到了 Windows 程序；装好 WSL 版后重跑 |
| `could not create the virtual environment` | 缺少 `python3-venv` 或安装目录不可写；安装后重跑 |
| `parser_missing`（缺 `lian_skill_runtime/engine/lib/linux_x86_64/python.so`） | wheel 不完整；用 `python3 scripts/build-skill.py wheel` 重新打包 |
| `pip could not install ...` / 缺少 `build` 包 | 网络或镜像问题；检查代理或设置 `PIP_INDEX_URL` 后重试 |

## 4. 安全说明

- 安装器不会改动你的模型配置、API Key 或认证信息。
- 卸载只删除 `manifest.json` 里记录且未被本地改动的受管文件；被改过的文件会保留并提示你人工处理。
- 在终端使用 CLI 时，若想复用 MCP 的分析记录，把 `LIAN_WORKSPACE` 指到同一个目录（或传 `--workspace`）。
