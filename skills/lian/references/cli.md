# CLI 与 JSON 接口参考

所有带 `--json` 的命令在标准输出只打印一个 JSON 对象；进度、警告和子进程日志进入标准错误。`schema_version` 在 1.x 内只新增字段，不删除或改名已有字段。schema 文件随包提供在 `lian/schemas/`。

## 全局约定

- 工作区：`--workspace DIR`（可放在子命令前后）或环境变量 `LIAN_WORKSPACE`；默认 `/tmp/lian_workspace`。CLI 与 MCP 共用同一工作区与 `runs.json`。
- 源码定位：所有路径参数都会被规范化为绝对路径；结果里的文件路径相对分析根目录。
- 默认排除目录：`.git`、`.hg`、`.svn`、`.venv`、`venv`、`node_modules`、`__pycache__`、`build`、`dist`；默认尊重项目根目录 `.gitignore`。用 `--include <path或模式>` 显式纳入被排除项，用 `--no-gitignore` 关闭 `.gitignore`。
- 版本：`lian --version` 输出 `lian <版本>`，与 `lian doctor --json` 的 `version` 同源（`lian.__version__`）。
- 旧版引擎子命令 `lang`、`semantic`、`taint`、`run` 保留，行为不变。

## 退出码

| 码 | 含义 |
| --- | --- |
| 0 | 成功；`trace-value` 的 `no_path_observed` / `insufficient_evidence` 也属于成功 |
| 2 | 参数错误；`analyze` 自动识别到多种语言时返回 `status: ambiguous_languages`（JSON 中带 `candidates`） |
| 3 | 环境缺失：缺解析器、`doctor` 失败、`mcp` 包未安装 |
| 4 | 结果状态错误：未分析、源码已变（stale）、运行不存在 |
| 5 | 分析失败、超时，或没有可分析的源文件（`no_source_files`） |
| 6 | 查询错误：函数不存在或有歧义、端点无效 |

JSON 错误对象：`schema_version`、`command`、`status`（通常 `error`）、`version`、`error`/`message`、`exit_code`，有修复建议时带 `fix`。

## 命令一览

### `lian doctor [--json] [--workspace DIR]`

检查：`package`、`platform`、`parser`（当前平台解析器文件，detail 与顶层 `parser_details[]` 报告每个解析器的 `language`、`file`、`version`、`source`（`bundled-package` / `LIAN_HOME override` / `external-directory`）与 `sha256`）、`settings`（默认规则）、`parser_smoke`（真实解析两行 Python 样例）、`mcp`（可选依赖，缺失为 `warning`）、`workspace`（可写）。任何检查 `failed` 时 `status: failed`，退出码 3，顶层 `fix` 给出下一步。

### `lian capabilities [--json]`

输出当前平台两个维度的能力（来自 `capabilities.json`，由 `scripts/probe_capabilities.py` 实测生成，`current_capabilities()` 再按磁盘上实际存在的解析器收窄）：

- `parse`: `{语言: {available, verified, version}}`——解析器能否加载并用最小样例解析。当前 `linux_x86_64` 上 13 种语言（python、java、javascript、typescript、c、cpp、csharp、go、php、ruby、rust、smali、llvm）通过解析冒烟；`abc` 仅有二进制未验证。
- `query`: `{语言: {查询: {verified, version}}}`——真实样例验证过的语义查询。目前仅 Python：`call_graph`、`value_trace`、`flows_from`、`flows_to`、`taint_flows`。
- 另有 `platform`、`platform_supported`、`parsers`（可用）、`missing_parsers`、`semantic_query_verified`（兼容派生字段）。

解析通过不等于支持语义查询。不依赖分析引擎的重依赖，可在缺依赖时单独运行。

### `lian analyze <path> [选项] [--json]`

| 选项 | 说明 |
| --- | --- |
| `-l, --language L` | 指定语言；缺省按扩展名自动识别（`.txt` 不参与自动识别） |
| `--timeout N` | 分析超时秒数，默认 600 |
| `--async` | 后台运行，立即返回 `status: running`、`run_id`、`pid`、`log` |
| `--force`, `-f` | 即使已有有效结果也重新分析 |
| `--include PATTERN` | 可重复；把默认排除或被 `.gitignore` 忽略的路径纳入分析 |
| `--no-gitignore` | 不读取 `.gitignore` |
| `--additional-settings DIR` | 额外 source/sink/entry 规则目录 |
| `--default-settings DIR` | 覆盖默认规则目录 |
| `--enable-p2` / `--enable-context-budget` / `-c N` | 透传引擎分析选项，并记录在运行信息中 |

行为：先计算源码快照；若同路径、同语言、同选项且引擎版本一致的 `valid` 结果存在则直接复用（`status: reused`，`seconds: 0`），否则在独立代目录运行引擎、二次核对源码快照后发布。失败或中断不会覆盖上一次成功结果。成功返回 `analyzed`、`language`、`files`、`taint_flows`、`seconds`、`saved_runs`、`run_id`。

### `lian status --project <path> [--language L] [--wait] [--timeout N] [--json]`

返回 `status` 之一：

| status | 含义 |
| --- | --- |
| `valid` | 源码快照一致，结果可复用 |
| `stale` | 源码已变更，需要重新 `analyze` |
| `not_analyzed` | 没有该项目的保存结果 |
| `running` | 有后台分析正在运行（带 `run_id`、`pid`、`log`） |
| `incompatible` | 结果目录缺失或不完整 |

另有 `run_id`、`language`、`source_snapshot_valid`、`options`、`engine_version`、`last_success`（`finished`、`files`、`taint_flows`、`seconds`）。`--wait` 会轮询直到后台任务结束并自动发布结果（超时退出码 5）。

### `lian query <子命令> [--json] [--workspace DIR] [--run-id ID] [--project PATH] [--language L]`

不指定 `--run-id` / `--project` 时使用当前运行。`--project` 按项目路径选择其保存的运行。

| 子命令 | 参数 | 返回 | 对应 MCP 工具 |
| --- | --- | --- | --- |
| `methods` | `--file` `--name-contains` `--offset` `--limit` | `total`、`offset`、`returned`、`next_offset`、`methods[{name,file,line,method_id}]` | `list_methods` |
| `find-method` | `<name>` | `name`、`matches[{file,line,method_id}]` | `find_method` |
| `method-source` | `<function>` `--file` | `method_id`、`name`、`file`、`line`、`code`（或 `note`） | `get_method_source` |
| `callers` | `<method_name>` | `function`、`callers[]` | `find_callers` |
| `callees` | `<method_name>` `--file` | `function`、`location`、`callees[{callee,file,line,callee_definition}]` | 用 `annotate_calls`/`call_path` |
| `call-path` | `<from> <to>` `--from-file` `--to-file` | `from`、`to`、`total_paths`、`paths[[{caller,callee,file,line}]]` | `call_path` |
| `trace-value` | `--path` `--source-file` `--source-line` `--source-symbol` `--use-file` `--use-line` `--use-symbol` | 顶层 `status`（`observed`/`no_path_observed`/`insufficient_evidence`）、`source_found`、`source`、`use`、`paths`、`paths_omitted`、`reaching_definitions`、`analyzed`、`analysis_finished` | `trace_value` |
| `flows-from` | `--path` `--source-file` `--source-line` `--source-symbol` | 顶层 `status`、`source_found`、`source`、`uses[{file,line,symbol,operation}]`、`uses_omitted`、`paths`、`paths_omitted` | `flows_from` |
| `flows-to` | `--path` `--use-file` `--use-line` `--use-symbol` | 顶层 `status`、`use_found`、`use`、`sources[{file,line,symbol,operation}]`、`sources_omitted`、`paths`、`paths_omitted` | `flows_to` |
| `taint-flows` | `--file` | `total_flows`、`shown`、`folder`、`flows[{flow,source,source_code,sink,sink_code,steps}]` | `list_taint_flows` |
| `annotate` | `--kind {flows,calls,all}` `--flow` `--file` `--context` `--method-name` | `text`（与原 MCP 文本标注一致） | `annotate_flows` / `annotate_calls` / `annotate_all` |

查询前会核对源码快照：`stale` 时退出码 4 并提示重新分析。同名函数用 `--file`（`call-path` 用 `--from-file` / `--to-file`）消歧，否则退出码 6。

`trace-value` 示例：

```json
{
  "schema_version": 1,
  "command": "query trace-value",
  "status": "no_path_observed",
  "version": "0.1.0",
  "analyzed": "/abs/path/request_to_db.py",
  "analysis_finished": "2026-12-23 17:25:04",
  "source_found": true,
  "source": {"file": "request_to_db.py", "line": 23, "symbol": "requested_username"},
  "use": {"file": "request_to_db.py", "line": 26, "symbol": "username"},
  "paths": [],
  "paths_omitted": 0,
  "reaching_definitions": [{"file": "request_to_db.py", "line": 25, "operation": "assign_stmt"}]
}
```

### `lian runs list` / `lian runs use <目标> [--language L] [--json]`

- `list`：当前运行与全部保存运行（`current`、`saved_runs[{run_id,path,language,finished,files,taint_flows,current}]`、`workspace_dir`）。
- `use`：目标可以是 `run-id`（或其唯一前缀）、分析路径、路径的末级目录名。返回 `now_reading`、`run_id`、`language`、`finished`、`taint_flows`。

### `lian workspace list` / `lian workspace clean [--keep N] [--dry-run] [--json]`

- `list`：工作区目录、当前运行与保存运行。
- `clean`：删除未被任何运行引用的临时分析代目录；`--keep N` 额外只保留最新 N 个运行（当前运行在 N>0 时优先保留）。`--dry-run` 只列出将删除的内容。

### `lian mcp serve`

以 stdio 提供与 `lian-mcp.py` 同名同参数的 15 个 MCP 工具（原有 13 个加 `flows_from`、`flows_to`）；需要 `mcp` 包（`pip install 'lian-analyzer[mcp]'`）。工具名：`run_lian`、`current_run`、`use_run`、`list_methods`、`find_method`、`get_method_source`、`find_callers`、`call_path`、`trace_value`、`flows_from`、`flows_to`、`list_taint_flows`、`annotate_flows`、`annotate_calls`、`annotate_all`。

## 环境变量与 Python API

- `LIAN_WORKSPACE`：工作区目录（默认 `/tmp/lian_workspace`）。
- `LIAN_HOME`：可指向包含 `lib/` 或 `default_settings/` 的外部目录，覆盖包内资源。
- `LIAN_SRC`：仅旧版 `lian-mcp.py` 兼容包装需要，指向引擎 `src` 目录或安装 wheel 的 `site-packages`。
- 公共 Python API（T8）：`from lian.api import analyze, status, query, capabilities`。
  - `analyze(path, language=None, *, workspace=None, force=False, timeout=600, async_mode=False, include=None, respect_gitignore=True, additional_settings="", default_settings="", enable_p2=False, enable_context_budget=False, cores=1)` 返回与 `lian analyze <path> --json` 完全相同的字典。
  - `status(project, language=None, *, workspace=None, wait=False, timeout=600)` 对应 `lian status --json`。
  - `query(what, *, workspace=None, run_id=None, project=None, language=None, **params)` 对应 `lian query <what> ... --json`；`what` 为 `methods`、`find-method`、`method-source`、`callers`、`callees`、`call-path`、`trace-value`、`flows-from`、`flows-to`、`taint-flows`、`annotate`。
  - 失败时返回与 CLI 失败 JSON 相同的错误字典（`status`/`error`/`exit_code`/`fix`），不抛异常。
  - 底层对象仍可单独使用：`lian.agent.workspace.Workspace` 与 `lian.agent.queries.QueryService`（返回值与上表 JSON 字段一致）。
