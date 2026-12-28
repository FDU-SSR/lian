# 报表路径数据流验收

在这个目录启动 Claude Code。用下面的问题检查 Skill 的回答，并在源码中核对对应行。

| 问题 | 预期证据 |
| --- | --- |
| `--output` 怎样传到写入报表的位置？ | `report.py:23` 设置命令行选项，`report.py:26` 将解析后的值赋给 `requested`。普通分支在 `report.py:30` 调用 `create_report`。`report.py:11` 调用 `prepare_path` 并接收返回值，`report.py:7` 返回传入的路径，`report.py:12` 把结果交给写入函数。`report_writer.py:2` 将同一个路径交给 `open`。 |
| 省略 `--output` 时会用什么路径？ | `report.py:23` 的参数默认值是 `report.csv`。普通分支沿相同的传递路径使用该值。 |
| 开启 `--force-default` 后原路径还会被使用吗？ | `report.py:28` 进入覆盖分支，原路径仍传入 `prepare_path`，随后 `report.py:17` 把 `destination` 改成 `default.csv`。`report.py:18` 将新值交给写入函数。 |

用 MCP 单独核对两个传递场景时，源位置为 `report.py:26` 的 `requested`。普通分支的使用点为 `report.py:12` 的 `destination`，覆盖分支为 `report.py:18` 的 `destination`。向 `report_writer.py:2` 提问时，同一个写入点对应两个调用上下文。
