# trace_value 端点选择与结果解释

当用户问「这个值从哪里来」「传到了哪里」「是不是被覆盖了」，需要用 `trace_value`（CLI 为 `lian query trace-value`）时阅读本文件。下文的内联示意代码不依赖仓库文件；行号随示意代码给出，实际查询以真实文件为准。

## 示意代码

`cli_app.py`（行号从 1 开始）：

```python
def run(args):
    requested = args.output                 # 第 2 行：定义点
    if args.force_default:
        destination = "default.csv"         # 第 4 行：覆盖分支的到达定义
        write_report(destination)           # 第 5 行：覆盖分支的使用点
    else:
        destination = requested             # 第 7 行：普通分支的到达定义
        write_report(destination)           # 第 8 行：普通分支的使用点
```

`writer.py`（行号从 1 开始）：

```python
def write_report(destination):              # 第 1 行：形参声明
    open(destination, "w").write("ok")      # 第 2 行：函数体内的实际写入
```

## 端点怎么选

`trace_value` 需要两个端点：定义点（source）和使用点（use），每个端点由文件、从 1 开始的行号和变量名组成。

- **定义点**：真正把值赋给 Python 名称的那一行，例如 `requested = args.output`、`destination = "default.csv"`。参数声明本身就是定义时（例如函数形参），可以用参数所在行。
- **使用点**：读取该值的那一行。**优先选择调用实参所在行**（例如 `write_report(destination)` 这一行），而不是被调函数体内部使用该形参的语句行。
- 端点变量名写该行实际出现的名称：源处是 `requested`，使用处可能是另一个名字 `destination`。

### 为什么优先用调用实参行

把使用点放在被调函数体内部时，Lian 的路径可能终止于形参声明（`parameter_decl`），或者对被调函数内重新绑定的名字返回 `no_path_observed`。在示意代码上，典型的查询与结果模式如下：

| 查询（示意代码） | 预期结果 | 说明 |
| --- | --- | --- |
| `cli_app.py:2 requested` → `cli_app.py:8 destination`（调用实参行） | `observed` | 路径经过第 7 行赋值到第 8 行调用实参，跨函数证据最完整 |
| `cli_app.py:2 requested` → `writer.py:2 destination`（被调函数体内） | `observed`，但路径可能终止于 `writer.py:1` 的 `parameter_decl` | 不会展开到第 2 行的实际写入 |
| `cli_app.py:7 destination` → `writer.py:2 destination` | `no_path_observed`；`reaching_definitions` 仅有 `writer.py:1` | 形参第 1 行是唯一到达定义；并不代表第 7 行的值没有传进去 |

所以正确做法是：先用调用实参行拿到跨函数证据，再读源码确认被调函数体内的实际使用语句（上例是 `writer.py:2` 的 `open(destination, ...)`）。

**分析范围也要留意**：分析范围应包含定义、使用点和相关模块；同一问题换范围后如果证据突然缺失，先核对 `analyzed` 路径是否与 `--path` 一致，再按实际范围重新分析。不要把一个范围下的 `no_path_observed` 直接外推到另一个范围。

## 覆盖与分支

对同一使用点，若结果返回 `no_path_observed`，要看 `reaching_definitions`：

- 如果到达定义指向一条新的赋值（例如覆盖分支第 4 行的 `destination = "default.csv"`），说明原值在该分支之后不再到达使用点，被新值覆盖。
- 随后从新定义再查一次到同一使用点，得到覆盖后的实际传播路径。

仍以示意代码的覆盖分支为例：

| 查询（示意代码） | 预期结果 | `reaching_definitions` |
| --- | --- | --- |
| `cli_app.py:2 requested` → `cli_app.py:5 destination` | `no_path_observed` | `cli_app.py:4`（`assign_stmt`） |
| `cli_app.py:4 destination` → `cli_app.py:5 destination` | `observed`；路径 4 → 5（也可继续查 `writer.py:2`） | `cli_app.py:4` |

默认值、第三方库行为、条件选择可能来自源码本身；把源码结论与 Lian 传播结果分别说清楚。多个调用点共享同一个被调函数时，分别在各自调用实参处查询，再查共享写入点。

## 跨文件

`use_file` 可以是另一个文件；同名函数或不同文件中同名变量用完整相对路径区分。例如 `cli_app.py:2` 的 `requested` 传到 `writer.py` 时，先用调用实参行 `cli_app.py:8` 的 `destination` 取得跨函数证据，再读 `writer.py:2` 确认写入；文件路径相对分析根目录，也可写绝对路径。若把使用点选在 `writer.py` 内的符号，注意路径可能停在 `writer.py:1` 的形参声明（见上文）。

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
- `paths`、`reaching_definitions`：逐条对照路径步骤与候选到达定义；上表是示意，实际结果以查询返回和源码为准。

## 前向与后向查询：`flows-from` 与 `flows-to`

`trace-value` 需要两个端点；只给一端时用这两个查询（同样基于状态流图的符号级传播）：

- `lian query flows-from --path P --source-file F --source-line N --source-symbol S --json`（MCP：`flows_from`）：返回从该定义可达的读取点 `uses[{file,line,symbol,operation}]`、`uses_omitted`、`paths`（示例路径）、`paths_omitted`、`source_found`、顶层 `status`。
- `lian query flows-to --path P --use-file F --use-line N --use-symbol S --json`（MCP：`flows_to`）：返回能到达该使用点的候选定义 `sources[{file,line,symbol,operation}]`、`sources_omitted`、`paths`、`paths_omitted`、`use_found`、顶层 `status`。

在示意代码上，`flows-from` 从 `cli_app.py:2` 的 `requested` 出发时，`uses` 是可达读取点的候选（包含两个分支中的赋值与调用实参，以及被调函数内的候选读取）；`flows-to` 对 `cli_app.py:8` 的 `destination` 会列出上游定义候选，对 `writer.py:2` 的 `destination` 则会列出形参声明与上游赋值候选（含被覆盖的旧值）。具体候选随分析范围和版本略有差异，以实际返回为准；需要强调某条具体传播链时，再用 `trace-value` 精确查询。

解释要点：

- `uses` / `sources` 是**候选位置**（符号级可达性），不是精确切片；内部以 `%` 开头的临时符号已过滤。
- 列表最多显示 100 项（超出看 `uses_omitted` / `sources_omitted`），路径最多 20 条（`paths_omitted`）。
- `status` 含义与 `trace-value` 相同：`observed` / `no_path_observed` / `insufficient_evidence`。需要强调某个具体传播链时，再用 `trace-value` 对该端点精确查询。
