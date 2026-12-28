# 10 个常见场景的配方

每个配方按「用户问法 → 需要的分析 → 命令 → 如何解释」组织。CLI 均可加 `--json`；MCP 工具名见 [cli.md](cli.md) 对照表。所有命令前先按 SKILL.md 第 0 节确认环境与项目路径。

## 1. 代码理解：帮我理解这个项目的核心业务逻辑

1. 读项目结构与入口文件；用 `lian analyze <project> --json` 得到分析结果。
2. `lian query methods --json`（分页）列出函数；`lian query call-path <入口> <关键函数> --json` 找主要链路。
3. `lian query method-source <function> --json` 读关键函数体。
4. 把调用图证据与源码阅读结合；只把 Lian 解析到的调用称为「分析得到」。

## 2. 调用关系：哪些模块会调用这个函数？

1. `lian query find-method <name> --json` 确认定义位置（同名时给 `--file`）。
2. `lian query callers <name> --json` 得到调用者；需要行号时 `lian query callees` 对每个调用者查，或 `lian query annotate --kind calls --method-name <name>`。
3. 需要调用链时 `lian query call-path <caller> <name> --json`。

## 3. 动态调用：这个间接调用可能调用哪些函数？

1. `lian query callees <caller> [--file F] --json` 看 Lian 解析出的目标。
2. 用 `method-source` 阅读函数参数、字典分发、`getattr` 等写法，列出源码候选实现。
3. 明确区分「Lian 解析到」与「源码推断」；未解析到的目标说明是分析覆盖缺口（见 [points-to.md](points-to.md)）。

## 4. 数据溯源：这个变量的值从哪里来？

1. 在源码中定位用户关心的使用行（`use_line`、`use_symbol`）。
2. 先跑后向查询：`lian query flows-to --path P --use-file F --use-line N --use-symbol S --json`，得到能到达该使用点的候选定义 `sources` 与示例路径。
3. 对关键候选定义再用 `lian query trace-value ...` 做精确端点验证；`no_path_observed` 时看 `reaching_definitions` 是否指向覆盖赋值（如 `username = "guest"`）。
4. 使用点优先取调用实参行（见 [dataflow.md](dataflow.md)）。`flows-to` 是符号级可达性，回答时把 `sources` 称为「候选定义」并给出路径证据。

## 5. 数据传播：用户输入最终被传递到了哪些位置？

1. 定位输入绑定行（如 `requested = request["username"]`、`requested = args.output`）。
2. 先跑前向查询：`lian query flows-from --path P --source-file F --source-line N --source-symbol S --json`，得到所有可达读取点 `uses`（含文件、行号、符号、语句类型）与示例路径。
3. 对回答中要强调的关键使用点，再用 `trace-value` 验证具体路径；对未出现在 `uses` 里的位置，用源码和调用图说明是否为分析覆盖缺口。
4. 回答时说明 `flows-from` 给出的是静态可达的候选读取点（符号级），并交代源码中和分析范围外的可能性。

## 6. 漏洞检测：帮我检查这个项目是否存在路径穿越漏洞

1. 先用默认规则分析并查 `lian query taint-flows --json`；若为 0 条，不代表安全，检查默认规则是否覆盖该场景。
2. 准备自定义 `source.yaml` / `sink.yaml` / `propagation.yaml`（见 [taint.md](taint.md)），用 `lian analyze <project> --additional-settings <rules-dir> --json` 重新分析（选项不同不会复用旧结果）。
3. 再查 `taint-flows`；对每条命中结合源码核对条件与过滤器是否真正缺失。
4. 没有命中时说明使用的规则、分析范围和局限。

## 7. 漏洞理解：帮我分析这个漏洞形成的完整过程

1. `lian query taint-flows --json` 找到对应 `flow` 编号。
2. `lian query annotate --kind flows --flow <编号>` 查看 SOURCE → 中间步骤 → SINK 的源码标注。
3. 用 `method-source` 和 `trace-value` 补充调用背景、参数传递和分支条件；按 SOURCE/步骤/SINK 组织解释。

## 8. 变更影响：修改这个函数会影响哪些模块？

1. `lian query callers <function> --json` 与 `lian query call-path <caller> <function> --json` 求直接与传递调用方。
2. 对受影响的调用点，用 `trace-value` 检查数据是否仍到达关键使用处（尤其在改了参数或返回值时）。
3. 区分「直接调用者」「传递调用者」和「源码依赖但未解析到」的部分。

## 9. 代码审查：检查这次 commit 是否引入安全问题

1. 用临时 worktree 把父提交检出到独立目录（不改动当前工作树）：
   ```bash
   git worktree add /tmp/lian-review-before <commit>^
   ```
2. 对父提交目录和当前项目分别分析（绝对路径不同，工作区会保存为两个运行）：
   ```bash
   lian analyze /tmp/lian-review-before --json
   lian analyze /path/to/current-project --json
   ```
3. 对比两次结果：`taint-flows` 新增/消失的流；对变更涉及的函数和值用 `trace-value` 分别查询（`--path` 指向各自目录）。
4. 把「新增」「消失」「仅一处证据不足」分开报告，并引用各自分析的行号。完成后可 `git worktree remove /tmp/lian-review-before`。

## 10. 安全验证：检查这个补丁是否真正阻断了危险数据流

1. 同第 9 节，分别分析补丁前（父提交）与补丁后的目录。
2. 在补丁前目录用 `trace-value` 或 `taint-flows` 确认存在危险路径；在补丁后目录用相同端点查询。
3. 只有补丁后返回 `no_path_observed` / `insufficient_evidence` 且源码核对确认新增了校验或覆盖时，才能说「已阻断」；若只是分析没找到路径，要说明证据不足。
4. 给出两边的文件行号与阻断语句位置。
