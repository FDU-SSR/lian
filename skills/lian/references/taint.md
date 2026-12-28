# 污点流与自定义规则

对应命令：`lian query taint-flows [--file F] --json`、`lian query annotate --kind flows [--flow N] [--file F] [--context N]`；MCP 对应 `list_taint_flows`、`annotate_flows`。

## 读取默认污点结果

分析完成后，`taint-flows` 返回：

- `total_flows`：全部污点流条数；`shown`：过滤后条数；`folder`：分析根目录。
- 每条流带稳定编号 `flow`（过滤后编号不变）：`source` / `sink` 形如 `relative/file.py:行号`，`source_code` / `sink_code` 是对应源码行，`steps` 是中间步骤的位置列表。

`annotate --kind flows` 把 SOURCE、中间步骤、SINK 标在源码行上。回答漏洞类问题时按 SOURCE → 中间步骤 → SINK 组织，并引用源码核对分支条件。

**默认规则可能没有结果。** 例如样例 `examples/request_db/request_to_db.py` 默认 `taint_flows = 0`，因为普通字段读取和 SQLite 写入不在默认 source/sink 规则中。此时应说明使用了默认规则，并考虑用自定义规则重跑，而不是断言没有风险。

## 自定义 source / sink 规则

Lian 通过三个 YAML 文件描述规则：`source.yaml`（污点源）、`sink.yaml`（污点汇）、`propagation.yaml`（传播规则）。用 `--additional-settings DIR` 提供额外规则目录，它会与默认规则一起加载；分析结果记录在运行的 `options.additional_settings` 中，换规则后 `analyze` 不会复用旧结果。

示例（针对命令参数流向文件打开的路径穿越场景，`rules/source.yaml` 与 `rules/sink.yaml`）：

```yaml
# rules/source.yaml
- lang: python
  rules:
    - operation: call_stmt
      name: input
      tag: ["%target"]
```

```yaml
# rules/sink.yaml
- lang: python
  rules:
    - operation: call_stmt
      name: open
      target: [\%arg0]
      vuln_type: path_traversal
```

```bash
lian analyze ./project --additional-settings ./rules --json
lian query taint-flows --json
```

规则写法以 `lian/src/lian/default_settings/` 中的 `source.yaml`、`sink.yaml`、`propagation.yaml` 为模板（字段包括 `lang`、`rules`、`operation`、`name`、`target`/`src`/`dst`、`vuln_type` 等）。不同 Lian 版本支持的 operation 与占位符（如 `\%arg0`、`%target`）以随包默认规则为准；写新规则前先读默认规则里的同类示例，并用小样例验证 `taint-flows` 是否命中。

## 局限

- 污点分析依赖是否配置了合适的 source/sink/传播规则；规则未覆盖的库函数或语言特性不会产生结果。
- 只报告分析找到了可能路径，不代表运行时一定触发；结合源码条件说明。
- 如果用户问的是「某个具体变量传到了哪里」而不是已有污点流，优先用 `trace-value`（见 [dataflow.md](dataflow.md)），而不是依赖污点规则。


## 已实测示例：`examples/security/path_traversal.py`

仓库内提供了一个可复现的路径穿越样例与规则目录：

- 样例：`lian-mcp/examples/security/path_traversal.py`（第 7 行 `return input("file name: ")` 为污点源；第 11 行 `return open(os.path.join("/srv/reports", name), "rb").read()` 为汇）。
- 规则：`lian-mcp/examples/security/rules/source.yaml`（`operation: call_stmt`、`name: input`、`tag: ["%target"]`）与 `sink.yaml`（`operation: call_stmt`、`name: open`、`target: [\%arg0]`、`vuln_type: path_traversal`）。
- 实测结果：
  - 默认规则：`lian analyze path_traversal.py --json` → `taint_flows: 0`。
  - 自定义规则：`lian analyze path_traversal.py --additional-settings rules --json` → `taint_flows: 1`；
    `lian query taint-flows --json` → 1 条流：`path_traversal.py:7 -> path_traversal.py:11`。
- 换规则后 `options.additional_settings` 不同，`analyze` 不会复用旧结果；改规则后直接重新 `analyze` 即可。
