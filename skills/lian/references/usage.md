# 使用速查：对话、CLI 与 Python API

## 1. 直接在对话里提问（推荐）

装好 Skill 后，在项目目录里直接用自然语言问即可，例如：

- “哪些函数调用了 `save_report`？具体在哪些行？”
- “`user_input` 这个变量最后传到了哪些地方？”
- “这个仓库里有没有从用户输入流到文件写入的污点路径？”

## 2. 常用 CLI 命令

所有命令都支持 `--json` 输出结构化结果；分析结果默认保存在 `LIAN_WORKSPACE`（或 `/tmp/lian_workspace`）。

```bash
# 检查环境和已验证能力
lian doctor --json
lian capabilities --json

# 分析项目（默认按扩展名自动识别语言；大项目可加 --async 和 --enable-context-budget）
lian analyze ./project --json
lian status --project ./project --wait --json

# 常用查询
lian query methods --file app.py --json
lian query callers save_report --json
lian query callees handle_request --json
lian query call-path handle_request save_report --json
lian query taint-flows --json
lian query annotate --kind calls --method-name save_report
```

追踪某个具体变量（行号从 1 开始；`source_line` 填定义/赋值行，`use_line` 可填读取/调用行或函数形参 `def ...` 行）：

```bash
lian query trace-value --path "$PWD/project" \
  --source-file app.py --source-line 12 --source-symbol name \
  --use-file app.py --use-line 45 --use-symbol target --json
```

也可只给一端：用 `flows-from` 查某个定义流向了哪些使用点，用 `flows-to` 查某个使用点可能来自哪些定义。

常用参数提醒：
- `-l, --language <lang>`：混合语言项目显式指定语言（如 `python`、`java`、`javascript`）。
- `--additional-settings ./rules`：附加自定义 source/sink/entry 规则目录；改动 YAML 后会自动失效旧缓存。
- `-f, --force`：忽略缓存强制重跑。
- `--include PATTERN` / `--no-gitignore`：纳入默认忽略的文件。

## 3. MCP 工具清单

`lian mcp serve`（安装后注册为 `lian-skill`）共提供 17 个工具：

- 分析与状态：`run_lian`、`run_status`、`current_run`、`use_run`
- 函数与调用图：`list_methods`、`find_method`、`get_method_source`、`find_callers`、`find_callees`、`call_path`
- 数据流与污点：`trace_value`、`flows_from`、`flows_to`、`list_taint_flows`
- 源码标注：`annotate_flows`、`annotate_calls`、`annotate_all`

> 提示：`run_lian` 也支持 `language`、`additional_settings`、`force`、`enable_context_budget`、`cores` 参数。

## 4. Python API（二次开发）

CLI 的 `--json` 输出和 Python API 返回同一份字典结构：

```python
from lian_skill_runtime.api import analyze, query, status

res = analyze("/abs/path/to/project")
print(status("/abs/path/to/project")["status"])
print(query("methods", project="/abs/path/to/project", file="app.py")["total"])
```

## 5. 常见状态含义

| 状态 | 含义 | 下一步 |
| --- | --- | --- |
| `valid` | 源码和规则都没变，结果可直接用 | 继续查询 |
| `stale` | 源码或规则文件改过 | 重新运行 `lian analyze` |
| `running` | 后台任务仍在执行 | 用 `lian status --wait` 等待 |
| `not_analyzed` | 还没有分析记录 | 先运行 `lian analyze` |
| `observed` | 观察到了可能的传播路径 | 核对 `paths` 中的 `文件:行号` |
| `no_path_observed` | 未找到连接路径 | **不代表一定没有**，结合源码复核 |
| `insufficient_evidence` | 证据不足（如端点没匹配上） | 核对文件名、行号与变量名 |

## 6. 当前能力边界

- **语义查询验证范围**：目前只有 **Python** 的调用图、值追踪、污点查询通过了完整样例验证；其他 13 种语言仅通过解析冒烟，不要把它们的数据流结果当作已验证能力。
- **Python 入口点**：默认从模块顶层代码（`%unit_init`）开始展开调用图；如果分析的是纯函数库或没有顶层调用的 Web 处理函数，请通过 `additional_settings` 传入 `entry.yaml`（例如 `- lang: python` 配 `method_list: ["handle_request"]`）。
- **动态特性**：函数参数回调一般能解析，但字典分发（如 `table.get(k)(x)`）、`getattr`/反射、`eval`/`exec` 等可能解析不到，需要配合读源码补齐。
- **没有独立的 `points-to` 查询命令**：查看间接调用请用 `callees` / `call-path`。
- **退出码**：`0` 成功，`2` 参数错误，`3` 环境问题，`4` 需先分析或结果过期，`5` 分析失败/超时，`6` 查询失败。
