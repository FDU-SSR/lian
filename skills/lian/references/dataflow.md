# trace_value 端点选择与结果解释

当用户问「这个值从哪里来」「传到了哪里」「是不是被覆盖了」，需要用 `trace_value`（CLI 为 `lian query trace-value`）时阅读本文件。

## 端点怎么选

`trace_value` 需要两个端点：定义点（source）和使用点（use），每个端点由文件、从 1 开始的行号和变量名组成。

- **定义点**：真正把值赋给 Python 名称的那一行。例如 `requested_username = request["username"]`、`destination = "default.csv"`。参数声明本身就是定义时（例如函数形参），可以用参数所在行。
- **使用点**：读取该值的那一行。**优先选择调用实参所在行**（例如 `insert_user(db, username)` 这一行），而不是被调函数体内部使用该形参的语句行。
- 端点变量名写该行实际出现的名称：源处是 `requested_username`，使用处可能是另一个名字 `username`。

### 为什么优先用调用实参行

把使用点放在被调函数体内部时，Lian 的路径可能终止于形参声明（`parameter_decl`），或者对被调函数内重新绑定的名字返回 `no_path_observed`：

| 查询（同一个 `request_db` 样例） | 结果 | 说明 |
| --- | --- | --- |
| 第 17 行 `requested_username` → 第 19 行调用实参 `username` | `observed` | 路径经过 18 行调用 `require_username`、6 行形参、9 行 `return`，再回到 18 行 |
| 第 17 行 `requested_username` → 第 13 行 `username`（函数体内） | `observed` | 路径是 17 → 19 → 12（`insert_user` 的形参声明），不会展开到 13 行的 `execute` |
| 第 18 行 `username` → 第 13 行 `username` | `no_path_observed` | 形参 12 行是唯一到达定义；并不代表 18 行的值没有传进去 |

所以正确做法是：先用调用实参行拿到跨函数证据，再读源码确认被调函数体内的实际使用语句（上例是第 13 行的 `db.execute(...)`）。

**分析范围也要留意**：对单文件样例（如 `request_db/request_to_db.py`）优先直接分析该文件路径；实测按所在目录分析时，`17 → 19` 返回 `no_path_observed`（`reaching_definitions` 仍为 18），而按文件分析返回 `observed`。同一问题换范围后如果证据突然缺失，先核对 `analyzed` 路径是否一致，必要时改用单文件或整个项目重新分析再查。

## 覆盖与分支

对同一使用点，若结果返回 `no_path_observed`，要看 `reaching_definitions`：

- 如果到达定义指向一条新的赋值（例如第 25 行的 `username = "guest"`），说明原值在该处之后不再到达使用点，被新值覆盖。
- 随后从新定义再查一次到同一使用点，得到覆盖后的实际传播路径。

示例（`request_to_db.py` 的演示分支）：

| 查询 | 结果 | `reaching_definitions` |
| --- | --- | --- |
| 第 23 行 `requested_username` → 第 26 行调用实参 `username` | `no_path_observed` | 第 25 行（`assign_stmt`） |
| 第 25 行 `username` → 第 13 行 `username` | `observed`；路径 25 → 26 → 12 | 第 12 行 |

## 跨文件

`use_file` 可以是另一个文件；同名函数或不同文件中同名变量用完整相对路径区分。例如报表样例中 `report.py` 第 26 行的 `requested` 到 `report_writer.py` 第 2 行的 `destination` 返回 `observed`，而到 `report.py` 第 18 行的 `destination` 返回 `no_path_observed`、到达定义为第 17 行。

## 状态含义

| 状态 | 含义 | 回答时的措辞 |
| --- | --- | --- |
| `observed` | 找到可能的静态传播路径 | 说明路径步骤与触发条件；用源码核对分支 |
| `no_path_observed` | 本次分析未找到连接 | 结合到达定义和源码判断是覆盖、分支未走，还是分析范围不足；不要断言「不可能」 |
| `insufficient_evidence` | 端点或相关语义缺少证据 | 先核对文件、行号、变量名和分析范围 |

其他字段：

- `source_found`：分析是否识别到请求中的源定义；为 `false` 时先检查是否选到了真正的绑定行。
- `paths_omitted`：还有未展开的路径；可缩小到某个分支或使用点分别查询。
- `analyzed`、`analysis_finished`：结果来自哪个分析路径与何时完成；源码修改后旧结果会失效，需要重新分析。


## 前向与后向查询：`flows-from` 与 `flows-to`

`trace-value` 需要两个端点；只给一端时用这两个查询（同样基于状态流图的符号级传播）：

- `lian query flows-from --path P --source-file F --source-line N --source-symbol S --json`（MCP：`flows_from`）：返回从该定义可达的读取点 `uses[{file,line,symbol,operation}]`、`uses_omitted`、`paths`（示例路径）、`paths_omitted`、`source_found`、顶层 `status`。
- `lian query flows-to --path P --use-file F --use-line N --use-symbol S --json`（MCP：`flows_to`）：返回能到达该使用点的候选定义 `sources[...]`、`sources_omitted`、`paths`、`paths_omitted`、`use_found`、顶层 `status`。

实测（`request_to_db.py` 按单文件分析）：

| 查询 | 结果 |
| --- | --- |
| `flows-from` 第 17 行 `requested_username` | `observed`；`uses`：第 7、9 行（`require_username` 内 `username`）、第 13 行（SQLite `db.execute` 的 `array_write`）、第 18 行与第 19 行调用实参；6 条示例路径 |
| `flows-to` 第 19 行 `username` | `observed`；`sources`：第 6 行形参、第 17 行 `requested_username`、第 18 行 `username`；2 条路径 |
| `flows-to` 第 13 行 `username`（SQL 执行行） | `observed`；`sources` 含第 12 行形参、第 17 行 `requested_username`（普通分支）与第 25 行 `username`（`"guest"` 覆盖分支） |

解释要点：

- `uses` / `sources` 是**候选位置**（符号级可达性），不是精确切片；内部以 `%` 开头的临时符号已过滤。
- 列表最多显示 100 项（超出看 `uses_omitted` / `sources_omitted`），路径最多 20 条（`paths_omitted`）。
- `status` 含义与 `trace-value` 相同：`observed` / `no_path_observed` / `insufficient_evidence`。需要强调某个具体传播链时，再用 `trace-value` 对该端点精确查询。
