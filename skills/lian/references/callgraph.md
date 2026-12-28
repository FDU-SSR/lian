# 调用关系与调用链

对应命令：`lian query methods`、`find-method`、`method-source`、`callers`、`callees`、`call-path`、`annotate --kind calls`。MCP 对应 `list_methods`、`find_method`、`get_method_source`、`find_callers`、`call_path`、`annotate_calls`。

## 先定位函数

- 只知道名字片段：`lian query methods --name-contains save --json`（分页用 `--offset`/`--limit`，`next_offset` 非空时继续取）。
- 只知道精确名：`lian query find-method save_report --json`，返回每处定义的 `file`、`line`、`method_id`。
- **同名函数**：`callers`/`callees` 遇到多义时会报错并列出位置；给 `methods`/`method-source` 传 `--file`，给 `call-path` 传 `--from-file` / `--to-file` 消歧。
- 读函数体确认参数、赋值、返回和分支：`lian query method-source save_report --json` 的 `code` 字段。

## 谁调用它 / 它调用谁

- `lian query callers save_report --json`：返回调用者函数名列表（按名字，忽略调用点）。需要具体调用点和行号时用 `annotate --kind calls --method-name save_report` 或 `callees`/`call-path`。
- `lian query callees handle_create_user --json`：返回该函数发起的每个调用 `{callee, file, line, callee_definition}`，含调用点行号。
- `lian query call-path handle_create_user insert_user --json`：返回两个函数之间的调用链，每条路径是 `{caller, callee, file, line}` 的列表；默认最多 20 条，`total_paths` 给出总数，超出时有 `note`。

回答时给出每条边的调用点 `文件:行号`，区分「直接调用」与「经过中间函数」。只返回函数名而不带位置时，用 `annotate` 或 `callees` 补齐。

## 调用图覆盖范围

- 调用关系来自 Lian 的 P3 调用路径结果；动态分派、函数参数调用、`getattr`、字典分发等间接调用可能只解析出部分目标或解析不到。先用 `callees` 查看分析结果；结果缺失不代表运行时不可能调用，必须说明这是分析覆盖缺口。
- 外部库、缺失模块、条件不可见的调用不会出现在图中；需要时结合源码说明。
- 具体边界见 [points-to.md](points-to.md) 与 [limitations.md](limitations.md)。

## 标注

`lian query annotate --kind calls --method-name <name> [--file F] [--context N]` 会在源码上标出函数定义、所有调用它的行（带调用者名）和它调用的每个函数（带被调函数定义位置）。人读模式直接输出带 `<--` 标记的源码；`--json` 时文本在 `text` 字段。
