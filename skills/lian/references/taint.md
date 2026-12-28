# 污点分析与自定义规则

## 1. 查看默认污点结果

```bash
lian query taint-flows --json
lian query annotate --kind flows --context 2
```

- `taint-flows` 返回每条流的编号 `flow`、`source`（位置与源码行）、`sink`（位置与源码行）和中间步骤 `steps`。
- `annotate --kind flows` 会把 `SOURCE`、中间步骤和 `SINK` 直接标在源码行旁边。

默认规则未必覆盖你的业务函数，如果结果是 `0`，先确认规则里是否包含对应的 source/sink，不要直接断定没有漏洞。

## 2. 写一组最小自定义规则

新建目录 `./rules/`，按需要放 YAML 文件（不必全部都有）：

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

如果分析的是库代码（没有顶层入口），还可以加 `rules/entry.yaml`：

```yaml
# rules/entry.yaml
- lang: python
  method_list: ["handle_request"]
```

运行（支持同时合并 `source.yaml`、`sink.yaml`、`propagation.yaml`、`entry.yaml`、`icall.yaml` 以及 `*_from_code.yaml`）：

```bash
lian analyze ./project --additional-settings ./rules --json
lian query taint-flows --json
```

> 改完 `./rules/` 里的任意 YAML 后直接重跑即可，缓存会自动失效并重新分析。

## 3. 去哪里看完整规则模板

- 在仓库中：根目录 `default_settings/`
- 安装为 wheel 后：`lian_skill_runtime/engine/default_settings/`

需要写新规则时，先对照里面的 `source.yaml`、`sink.yaml`、`propagation.yaml` 抄字段名和占位符（如 `\%arg0`、`%target`）。
