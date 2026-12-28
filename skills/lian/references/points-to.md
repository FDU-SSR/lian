# 指针分析与间接调用（当前边界）

## 当前版本暴露了什么

- **调用链**：`lian query callers/callees/call-path` 反映 Lian P3 分析得到的调用关系；如果间接调用的目标被解析出来，会出现在 `callees` 与 `call-path` 中。
- **没有独立的指针分析查询**：0.1.0 的 CLI/MCP **没有** `lian query points-to` 命令。不要编造不存在的子命令或字段。
- **前向/后向数据流**：`lian query flows-from` / `flows-to` 基于状态流图给出候选读取点/定义与示例路径，可用于数据传播与溯源。

## 回答「这个间接调用可能调用哪些函数」

1. 先用 `lian query callees <caller> [--file F] --json` 查看该调用点是否解析出了目标；结果里的 `file`/`line` 可对上源码中的调用语句。
2. 结合 `method-source` 阅读函数参数、字典、`getattr` 等分发方式，列出源码上可能的候选实现。
3. 区分两类证据：
   - Lian 调用图给出的目标 → 说「Lian 分析解析到」；
   - 仅由源码推断的目标 → 说「由源码推断」，并说明 Lian 未解析到或无法确认。
4. 若 `callees` 为空或只列出少量目标，明确说明动态调用/反射/外部库超出静态分析覆盖范围，不要把「分析未列出」说成「运行时不会调用」。

## 示例：函数参数分派与字典分派

下面的内联示意代码不依赖仓库文件，仅用于说明 0.1.0 对两类动态分派的解析边界：

```python
def add(a, b):
    return a + b

def sub(a, b):
    return a - b

def mul(a, b):
    return a * b

def apply(operation, a, b):
    return operation(a, b)

def compute(op, a, b):
    table = {"add": add, "sub": sub, "mul": mul}
    return table.get(op, mul)(a, b)

def main():
    apply(sub, 3, 4)
    compute("add", 1, 2)
```

在该例子上的查询结果（示意，行号省略；实际行号以查询输出和源码为准）：

| 查询 | 结果 | 说明 |
| --- | --- | --- |
| `lian query callees apply` | `sub` | 通过具体调用 `apply(sub, 3, 4)` 的函数参数分派被解析，调用点是 `operation(a, b)` |
| `lian query callees compute` | 空 | 字典 `.get(op, mul)` 分派未解析出 `add`/`sub`/`mul` |
| `lian query callers add` / `mul` | 空 | 与上一致：未解析到间接目标 |
| `lian query callers sub` | `apply` | 函数参数分派成功 |
| `lian query call-path main add` | 0 条 | 间接调用链未解析 |

回答动态调用问题时：先 `callees` 看 Lian 解析到的目标；对字典分发、`getattr`、回调等未解析部分，用 `method-source` 阅读源码列出候选，并明确标注「源码推断」。

## 局限

- 指针分析本身是 Lian 内部的能力，但当前 CLI/MCP 查询层只暴露了调用图与数据流结果，未暴露 points-to 集合。
- 间接调用精度受上下文敏感度、动态特性、外部库建模影响；详见 [limitations.md](limitations.md)。
