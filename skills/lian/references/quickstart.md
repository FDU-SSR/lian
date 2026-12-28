# Quick Start：三类使用者的最小入口

## 普通开发者 / 安全人员：用自然语言 + Agent

1. 安装 Skill（以及按需安装 Lian 引擎）：
   - 通用 Skills 分发：`npx skills add <官方仓库>`（首轮候选阶段可用本地目录或已授权仓库）。
   - 引擎缺失时，Agent 会按 [installation.md](installation.md) 展示来源与版本并请求确认。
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
lian query methods --file report.py --json
lian query callers save_report --json
lian query call-path main save_report --json
lian query trace-value --path "$PWD/project" \
  --source-file report.py --source-line 26 --source-symbol requested \
  --use-file report.py --use-line 12 --use-symbol destination --json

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

methods = query("methods", project="/abs/path/to/project", file="report.py")
trace = query(
    "trace-value",
    path="/abs/path/to/project",          # must match the analyzed path (the project directory)
    source_file="report.py", source_line=26, source_symbol="requested",
    use_file="report.py", use_line=12, use_symbol="destination",
)
print(methods["total"], trace["status"], trace["paths"])
print(capabilities()["capabilities"]["semantic_query_verified"])
```

- 同一套能力也可以作为 MCP 服务使用：`lian mcp serve`（stdio）；兼容入口是仓库中的 `integrations/mcp/lian-mcp.py`（需要 `LIAN_SRC`、可选 `LIAN_WORKSPACE`）。
- CLI 的 `--json` 输出与 Python API 返回的是同一份数据结构，定义见 [cli.md](cli.md)。
