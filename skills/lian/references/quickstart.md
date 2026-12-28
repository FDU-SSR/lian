# Quick Start：三类使用者的最小入口

## 普通开发者 / 安全人员：用自然语言 + Agent

1. 安装 Skill（以及按需安装 Lian 引擎）。仅支持 Linux x86_64 / WSL 2 Ubuntu x86_64，Claude Code 与 Codex 均可在 WSL/Linux 内使用。
   - 仓库完整安装：在仓库根目录运行 `bash scripts/install-skill.sh`（按需构建 Linux wheel，安装引擎、复制 Skill、注册 `lian-skill` MCP）。
   - 仅复制了 Skill（如通过通用 Skills 分发 `npx skills add <官方仓库>`；首轮候选阶段可用本地目录或已授权仓库）：用 `python3 <Skill目录>/scripts/setup.py` 自举；候选阶段配 `--wheel <whl> --wheel-sha256 <sha>`，发布后可用 `--version <版本>`。
   - 引擎缺失或版本不兼容时，Agent 会按 [installation.md](installation.md) 展示来源与版本并请求确认。
2. 在 Python 项目目录中直接提问，例如：
   - 「这个项目的用户请求是怎么传到数据库操作的？」
   - 「`--output` 怎么传到报表写入的位置？开启 `--force-default` 后实际写到哪里？」
   - 「哪些模块会调用 `save_report`？」
3. Agent 会检查环境与已有结果、运行分析、查询数据流或调用链，并用 `文件:行号` 回答。

## 程序分析研究人员：CLI

```bash
# 1. 检查安装、解析器与工作区
lian doctor --json

# 2. 查看已验证的语言与查询能力
lian capabilities --json

# 3. 分析项目（自动识别语言；混合项目用 --language 指定）
lian analyze ./project --json
#    长项目可后台运行：
lian analyze ./project --async --json
lian status --project ./project --wait --json

# 4. 查询函数、调用关系与值传播
lian query methods --file cli_app.py --json
lian query callers write_report --json
lian query call-path run write_report --json
lian query trace-value --path "$PWD/project" \
  --source-file cli_app.py --source-line 2 --source-symbol requested \
  --use-file cli_app.py --use-line 8 --use-symbol destination --json

# 5. 污点流与源码标注
lian query taint-flows --json
lian query annotate --kind calls --method-name save_report
```

完整命令与参数见 [cli.md](cli.md)。

## 二次开发人员：Python API 与 MCP

当前版本提供与 CLI 相同的机器可读接口与可复用的查询层：

```python
from lian.api import analyze, capabilities, query, status

result = analyze("/abs/path/to/project", force=True)
print(result["run_id"], result["status"], result["files"])

state = status("/abs/path/to/project")
print(state["status"])                         # valid / stale / not_analyzed

methods = query("methods", project="/abs/path/to/project", file="cli_app.py")
trace = query(
    "trace-value",
    path="/abs/path/to/project",          # must match the analyzed path (the project directory)
    source_file="cli_app.py", source_line=2, source_symbol="requested",
    use_file="cli_app.py", use_line=8, use_symbol="destination",
)
print(methods["total"], trace["status"], trace["paths"])
print(capabilities()["capabilities"]["semantic_query_verified"])
```

- 示例中的文件名、函数名和行号仅作示意，请替换为实际分析的项目与端点。
- 同一套能力也可以作为 MCP 服务使用：`lian mcp serve`（stdio）；`bash scripts/install-skill.sh` 与 Skill 的 `scripts/setup.py` 会生成 `start-mcp.sh` 并注册名为 `lian-skill` 的 MCP 服务（15 个工具见 [cli.md](cli.md)）。
- CLI 的 `--json` 输出与 Python API 返回的是同一份数据结构，定义见 [cli.md](cli.md)。
