#!/usr/bin/env python3

import builtins
from collections import deque
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
import multiprocessing
import os,sys
import pprint
import types
from ctypes import c_void_p, cdll
import tree_sitter
import importlib

if not hasattr(builtins, "profile"):
    builtins.profile = lambda func: func

from lian.events.event_manager import EventManager
from lian.util import util
from lian.config import lang_config
from lian.config import config
from lian.config.constants import EVENT_KIND

from lian.events.handler_template import EventData
from lian.util.loader import Loader
from lian.incremental.unit_level_incremental_checker import UnitLevelIncrementalChecker
from lian.lang.code_preprocessor import prepare_code

EXTENSIONS_LANG = lang_config.EXTENSIONS_LANG


OPTIONAL_CLAUSE_BODY_KEYS = {"else_body", "elsebody", "catch_body", "final_body", "finally_body", "composite_body"}

def determine_lang_by_path(file_path):
    ext = os.path.splitext(file_path)[1].lower()
    return EXTENSIONS_LANG.get(ext, None)


def is_empty_strict_version(node):
    """
    严格模式检查数据结构是否为空：
    1. 递归遍历列表/集合元素
    2. 检查字典键值对存在性
    3. 所有嵌套结构均为空时返回True
    """
    if not node:
        return True

    if isinstance(node, list) or isinstance(node, set):
        for child in node:
            if not is_empty_strict_version(child):
                return False
        return True

    elif isinstance(node, dict):
        for myvalue in node.values():
            if not is_empty_strict_version(myvalue):
                return False
        return True

    return False

def is_empty(node):
    """
    快速检查数据结构是否为空：
    1. 直接判断空值或空集合
    2. 对字典仅检查键数量
    """
    if not node:
        return True

    if isinstance(node, list) or isinstance(node, set):
        for child in node:
            if not is_empty(child):
                return False
        return True

    elif isinstance(node, dict):
        if len(node) > 0:
            return False
        return True

    return False


class GIRProcessing:
    def __init__(self, node_id):
        self.node_id = node_id

    def assign_id(self):
        """
        生成连续唯一ID：
        1. 递增维护内部计数器
        2. 返回前一个ID值
        """
        previous = self.node_id
        self.node_id += 1
        return previous

    def get_id_from_node(self, node):
        """
        从节点提取或分配语句ID：
        1. 检查节点是否包含stmt_id字段
        2. 不存在时调用assign_id生成新ID
        """
        if "stmt_id" not in node:
            node["stmt_id"] = self.assign_id()
        return node["stmt_id"]

    def init_stmt_id(self, stmt, parent_stmt_id):
        stmt["parent_stmt_id"] = parent_stmt_id
        stmt["stmt_id"] = self.assign_id()

    def is_gir_format(self, stmts):
        """
        验证GIR格式有效性：
        1. 检查是否为非空列表
        2. 验证首个元素为字典类型
        """
        if stmts and isinstance(stmts, list) and len(stmts) > 0 \
           and stmts[0] and isinstance(stmts[0], dict):
            return True

        return False

    def _flatten_stmts_iterative(self, stmts, dataframe, parent_stmt_id=0, initial_last_node=None):
        """
        Iterative GIR flattener preserving exact stmt_id assignment order,
        dataframe append order, block_start/block_end framing, and original_stmt links.
        """
        last_node = {} if initial_last_node is None else initial_last_node
        stack = [{
            "stmts": stmts,
            "index": 0,
            "last_node": last_node,
            "parent_stmt_id": parent_stmt_id,
            "block_id": None,
            "pending_items": None,
            "pending_idx": 0,
            "pending_node": None,
        }]
        assign_id = self.assign_id
        init_stmt_id = self.init_stmt_id
        is_gir_format = self.is_gir_format
        df_append = dataframe.append

        def _process_items(frame, items, idx, flattened_node):
            n_items = len(items)
            while idx < n_items:
                mykey, myvalue = items[idx]
                idx += 1
                if type(myvalue) is list or isinstance(myvalue, list):
                    if is_gir_format(myvalue) or ("body" in mykey and mykey not in OPTIONAL_CLAUSE_BODY_KEYS):
                        block_id = assign_id()
                        df_append({
                            "operation": "block_start",
                            "stmt_id": block_id,
                            "parent_stmt_id": flattened_node["stmt_id"],
                        })
                        flattened_node[mykey] = block_id
                        frame["pending_items"] = items
                        frame["pending_idx"] = idx
                        frame["pending_node"] = flattened_node
                        stack.append({
                            "stmts": myvalue,
                            "index": 0,
                            "last_node": {},
                            "parent_stmt_id": block_id,
                            "block_id": block_id,
                            "outer_parent_stmt_id": flattened_node["stmt_id"],
                            "pending_items": None,
                            "pending_idx": 0,
                            "pending_node": None,
                        })
                        return True
                    if len(myvalue) == 0:
                        flattened_node[mykey] = None
                    else:
                        flattened_node[mykey] = str(myvalue)
                elif type(myvalue) is dict or isinstance(myvalue, dict):
                    util.error_and_quit("[Input format error] Dictionary is not allowed: " + str(myvalue))
                else:
                    flattened_node[mykey] = myvalue
            frame["pending_items"] = None
            frame["pending_node"] = None
            return False

        while stack:
            frame = stack[-1]
            p_items = frame["pending_items"]
            if p_items is not None:
                if _process_items(frame, p_items, frame["pending_idx"], frame["pending_node"]):
                    continue

            block_stmts = frame["stmts"]
            idx = frame["index"]
            n_stmts = len(block_stmts)
            frame_parent_id = frame["parent_stmt_id"]
            paused = False
            while idx < n_stmts:
                stmt = block_stmts[idx]
                idx += 1
                if not isinstance(stmt, dict) or not stmt:
                    util.error("[Input format error] The input node should be a dictionary: " + str(stmt))
                    frame["last_node"] = None
                    continue

                flattened_node = {}
                df_append(flattened_node)
                op = next(iter(stmt))
                flattened_node["operation"] = op
                stmt_content = stmt[op]
                init_stmt_id(flattened_node, frame_parent_id)

                prev_node = frame["last_node"]
                if (
                    op in ("assign_stmt", "call_stmt", "object_call_stmt")
                    and isinstance(prev_node, dict)
                    and prev_node.get("operation") == "variable_decl"
                ):
                    prev_node["original_stmt"] = flattened_node["stmt_id"]

                if not isinstance(stmt_content, dict):
                    frame["last_node"] = None
                    continue

                frame["last_node"] = flattened_node
                if stmt_content:
                    if _process_items(frame, list(stmt_content.items()), 0, flattened_node):
                        frame["index"] = idx
                        paused = True
                        break

            if paused:
                continue

            if frame["block_id"] is not None:
                df_append({
                    "operation": "block_end",
                    "stmt_id": frame["block_id"],
                    "parent_stmt_id": frame["outer_parent_stmt_id"],
                })
            stack.pop()

    def flatten_stmt(self, stmt, last_node: dict, dataframe, parent_stmt_id = 0):
        """
        扁平化处理单个语句：
        1. 初始化扁平化节点结构
        2. 处理变量声明的from属性继承
        3. 迭代处理子节点内容
        4. 构建操作类型到内容 mapping
        """
        before_len = len(dataframe)
        self._flatten_stmts_iterative([stmt], dataframe, parent_stmt_id=parent_stmt_id, initial_last_node=last_node)
        if len(dataframe) > before_len and isinstance(stmt, dict):
            first = dataframe[before_len]
            if isinstance(stmt.get(first.get("operation")), dict):
                return first
        return None

    def flatten_block(self, block, parent_stmt_id, dataframe: list):
        """
        扁平化处理代码块：
        1. 创建块开始节点
        2. 迭代处理所有子节点
        3. 创建块结束节点
        4. 返回块ID标识
        """
        block_id = self.assign_id()
        dataframe.append({"operation": "block_start", "stmt_id": block_id, "parent_stmt_id": parent_stmt_id})
        self._flatten_stmts_iterative(block, dataframe, parent_stmt_id=block_id, initial_last_node={})
        dataframe.append({"operation": "block_end", "stmt_id": block_id, "parent_stmt_id": parent_stmt_id})
        return block_id

    def flatten_gir(self, stmts):
        """
        执行完整GIR扁平化流程：
        1. 遍历所有语句节点
        2. 维护最近处理节点状态
        3. 返回扁平化节点列表
        """
        flattened_nodes = []
        self._flatten_stmts_iterative(stmts, flattened_nodes, parent_stmt_id=0, initial_last_node={})
        return flattened_nodes

    def flatten(self, stmts):
        """
        GIR扁平化入口方法：
        1. 验证输入格式有效性
        2. 调用flatten_gir执行转换
        3. 返回最终节点ID和扁平结构
        """
        if not self.is_gir_format(stmts):
            util.error_and_quit("The input fromat of GLang IR is not correct.")
            return
        flattened_nodes = self.flatten_gir(stmts)
        return (self.node_id, flattened_nodes)

class GIRParser:
    def __init__(self, options, event_manager, loader, output_path):
        self.options = options
        self.event_manager = event_manager
        self.loader = loader

        self.accumulated_rows = []
        self.output_path = output_path
        self.max_rows = config.MAX_ROWS
        self.count = 0
        self.anonymous_func_to_scope = {}
        self._ast_parser_cache = {}

    def obtain_ast_parser(self, lang: lang_config.LangConfig):
        cache_key = (lang.name, lang.so_path)
        cached = self._ast_parser_cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            lib = cdll.LoadLibrary(lang.so_path)
            function_name = lang.name if lang.name != "csharp" else "c_sharp"
            lang_function = getattr(lib, f"tree_sitter_{function_name}")
            lang_function.restype = c_void_p
            lang_id = lang_function()
            lang_inter = tree_sitter.Language(lang_id)
            tree_sitter_parser = tree_sitter.Parser(lang_inter)
            self._ast_parser_cache[cache_key] = tree_sitter_parser
            return tree_sitter_parser
        except ValueError as e:
            if "Incompatible Language version" in str(e):
                util.error_and_quit(
                    f"Error: {e}\n"
                    f"❌ The dependency 'tree-sitter' is not corrent. Please upgrade the 'tree-sitter' Python package:\n"
                    f"      pip install -r requirements.txt\n"
                )
                sys.exit(-1)
            else:
                util.error_and_quit(f"ValueError when loading language '{lang.name}': {e}")
        except Exception as e:
            util.error_and_quit(f"Failed to load AST parser for language '{lang.name}': {e}")

    def parse(self, unit_info, file_path, lang_option, lang_table):
        """
        解析源代码生成GIR：
        1. 动态加载语言解析库
        2. 调用Tree-sitter生成AST
        3. 通过语言特定parser生成GIR语句
        """
        if lang_option is None:
            return

        lang = None
        for language in lang_table:
            if language.name == lang_option:
                lang = language
                break
        if not lang:
            util.error_and_quit("Unsupported language: " + str(lang_option))

        ast_parser = self.obtain_ast_parser(lang)
        if not ast_parser:
            util.error_and_quit("Failed to obtain AST parser for language: " + lang_option)

        code = None
        tree = None
        try:
            with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                code = f.read()
        except:
            util.error("Failed to read file:", file_path)
            return

        if util.is_empty(code):
            return

        if not self.options.strict_parse_mode:
            extern_dir = os.path.join(self.options.workspace, config.EXTERNS_DIR)
            if getattr(unit_info, "is_extern", False) or extern_dir in file_path:
                event = EventData(lang_option, EVENT_KIND.MOCK_SOURCE_CODE_READY, code)
                self.event_manager.notify(event)
                code = event.out_data

            event = EventData(lang_option, EVENT_KIND.ORIGINAL_SOURCE_CODE_READY, code)
            self.event_manager.notify(event)
            code = event.out_data

        try:
            tree = ast_parser.parse(bytes(code, 'utf8'))
        except:
            util.error("Failed to parse AST:", file_path)
            return

        gir_statements = []
        parser = lang.parser(self.options, unit_info)
        parser.ast_parser = ast_parser
        parser.parse_gir(tree.root_node, gir_statements)
        self.anonymous_func_to_scope = getattr(parser, "anonymous_func_to_scope", {})
        return gir_statements

    def parse_unit_to_unflattened_gir(self, unit_info, file_unit, lang_option, lang_table):
        gir_statements = self.parse(unit_info, file_unit, lang_option, lang_table = lang_table)
        if not gir_statements:
            return None
        if self.options.debug and self.options.print_stmts:
            pprint.pprint(gir_statements, compact=True, sort_dicts=False)

        event = EventData(lang_option, EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, gir_statements)
        self.event_manager.notify(event)
        if lang_option == "abc":
            event.out_data = prepare_code(self.anonymous_func_to_scope).run(event.out_data)
        return event.out_data

    def flatten_unit_gir(self, current_node_id, lang_option, unflattened_gir):
        if not unflattened_gir:
            return (current_node_id, None)
        current_node_id, flatten_nodes = GIRProcessing(current_node_id).flatten(unflattened_gir)
        if not flatten_nodes:
            return (current_node_id, flatten_nodes)

        event = EventData(lang_option, EVENT_KIND.GIR_LIST_GENERATED, flatten_nodes)
        self.event_manager.notify(event)
        if lang_option == "abc":
            event.out_data = prepare_code().find_lex_var(event.out_data)
        if self.options.debug and self.options.print_stmts:
            pprint.pprint(event.out_data, compact=True, sort_dicts=False)

        return (current_node_id, event.out_data)

    def deal_with_file_unit(self, current_node_id, unit_info, file_unit, lang_table):
        """
        处理单个文件单元：
        1. 确定文件语言类型
        2. 解析生成GIR语句
        3. 执行扁平化转换
        4. 发送事件通知处理结果
        """
        lang_option = determine_lang_by_path(file_unit)

        if not self.options.quiet:
            print("GIR-Parsing:", file_unit)

        unflattened_gir = self.parse_unit_to_unflattened_gir(
            unit_info, file_unit, lang_option, lang_table = lang_table
        )
        return self.flatten_unit_gir(current_node_id, lang_option, unflattened_gir)

    def add_unit_gir(self, unit_info, flatten_nodes):
        """
        存储处理后的GIR数据：
        1. 为节点添加单元ID标识
        2. 调用加载器持久化存储
        """
        if is_empty(flatten_nodes):
            return

        unit_id = unit_info.module_id
        for node in flatten_nodes:
            node["unit_id"] = unit_id
        self.loader.save_unit_gir(unit_id, flatten_nodes)


_WORKER_GIR_PARSER = None
_WORKER_LANG_TABLE = None


def _init_parse_worker(options, lang_table):
    global _WORKER_GIR_PARSER, _WORKER_LANG_TABLE
    config.DEBUG_FLAG = getattr(options, "debug", False)
    _WORKER_GIR_PARSER = GIRParser(options, EventManager(options), None, "")
    _WORKER_LANG_TABLE = lang_table


def _parse_unit_worker(file_unit, original_path, module_id, lang_option):
    unit_stub = types.SimpleNamespace(
        unit_path=file_unit,
        original_path=original_path,
        module_id=module_id,
    )
    return _WORKER_GIR_PARSER.parse_unit_to_unflattened_gir(
        unit_stub, file_unit, lang_option, _WORKER_LANG_TABLE
    )


class LangAnalysis:
    def __init__(self, lian):
        self.options = lian.options
        self.event_manager: EventManager = lian.event_manager
        self.loader: Loader = lian.loader
        self.lang_table = lian.lang_table

    def init_start_stmt_id(self):
        """
        初始化语句ID计数器：
        1. 根据符号表长度计算初始偏移
        2. 保证ID起始值对齐到10的倍数
        """
        symbol_table = self.loader.get_module_symbol_table()
        result = max(symbol_table.module_id)
        return self.adjust_node_id(result)

    def adjust_node_id(self, node_id):
        """
        调整节点ID间距：
        1. 按配置的最小ID间隔调整数值
        保证ID连续性和可读性
        """
        # remainder = node_id % 10
        # if remainder != 0:
        #     node_id += (10 - remainder)
        node_id += config.MIN_ID_INTERVAL
        remainder = node_id % 10
        if remainder != 0:
            node_id += (10 - remainder)
        return node_id

    def _resolve_parallel_workers(self, unit_count):
        raw_cores = getattr(self.options, "cores", 1)
        if isinstance(raw_cores, bool):
            requested = int(raw_cores)
        elif isinstance(raw_cores, int):
            requested = raw_cores
        elif isinstance(raw_cores, str) and raw_cores.strip().isdigit():
            requested = int(raw_cores.strip())
        else:
            return 1
        if (
            requested <= 1
            or unit_count < 4
            or (self.options.debug and self.options.print_stmts)
            or getattr(self.options, "event_handlers", None)
            or type(self.event_manager) is not EventManager
        ):
            return 1
        return min(requested, unit_count, os.cpu_count() or 1)

    def run(self):
        """
        语言分析主流程：
        1. 初始化GIR解析器
        2. 遍历所有代码单元
        3. 执行解析和扁平化处理
        4. 导出最终分析结果
        """
        if not self.options.quiet:
            print("\n###########  # Language Parsing #  ###########")

        gir_parser = GIRParser(
            self.options,
            self.event_manager,
            self.loader,
            os.path.join(self.options.workspace, config.FRONTEND_DIR)
        )
        all_units = self.loader.get_all_unit_info()
        if len(all_units) == 0:
            util.error_and_quit("No files found for analysis.")

        current_node_id = self.init_start_stmt_id()

        units_to_analyze = all_units
        if self.options.incremental:
            unit_level_checker = UnitLevelIncrementalChecker.unit_level_incremental_checker()
            units_to_analyze = []
            for unit_info in all_units:
                returned_id, previous_results = unit_level_checker.previous_lang_analysis_results(unit_info, current_node_id)
                current_node_id = max(current_node_id, returned_id)
                if previous_results:
                    gir_parser.add_unit_gir(unit_info, previous_results)
                    current_node_id = self.adjust_node_id(current_node_id)

                else:
                    units_to_analyze.append(unit_info)

        def _resolve_readable_unit_path(unit_info):
            orig = getattr(unit_info, "original_path", "")
            if self.options.strict_parse_mode:
                return orig
            if (
                not getattr(self.options, "enable_header_preprocess", False)
                and not getattr(self.options, "incremental", False)
                and not getattr(unit_info, "is_extern", False)
                and isinstance(orig, str)
                and orig
            ):
                return orig
            return unit_info.unit_path

        def _parse_sequential():
            nonlocal current_node_id
            for unit_info in units_to_analyze:
                unit_path = _resolve_readable_unit_path(unit_info)
                current_node_id, gir = gir_parser.deal_with_file_unit(
                    current_node_id, unit_info, unit_path, lang_table = self.lang_table
                )
                gir_parser.add_unit_gir(unit_info, gir)
                current_node_id = self.adjust_node_id(current_node_id)

        workers = self._resolve_parallel_workers(len(units_to_analyze))
        if workers <= 1:
            _parse_sequential()
        else:
            def _unit_file_size(unit_info):
                unit_path = _resolve_readable_unit_path(unit_info)
                try:
                    return os.path.getsize(unit_path)
                except OSError:
                    return 0

            # LPT: schedule largest files first on smaller repos; keep directory order on large repos for locality.
            if len(units_to_analyze) <= 256:
                units_to_analyze = sorted(units_to_analyze, key=_unit_file_size, reverse=True)
            max_in_flight = workers * 2
            pending = deque()
            ctx = multiprocessing.get_context("spawn")
            started_any = False

            def _drain_one():
                nonlocal current_node_id
                unit_info, unit_path, lang_option, future = pending.popleft()
                if not self.options.quiet:
                    print("GIR-Parsing:", unit_path)
                unflattened_gir = future.result() if future is not None else None
                current_node_id, gir = gir_parser.flatten_unit_gir(
                    current_node_id, lang_option, unflattened_gir
                )
                gir_parser.add_unit_gir(unit_info, gir)
                current_node_id = self.adjust_node_id(current_node_id)

            def _warm_file(path):
                try:
                    with open(path, "rb") as f:
                        f.read(1 << 20)
                except OSError:
                    pass

            prefetch_pool = None
            prefetch_window = 64
            prefetch_idx = 0
            n_units = len(units_to_analyze)
            try:
                if n_units > 256:
                    prefetch_pool = ThreadPoolExecutor(max_workers=16)
                    end_prefetch = min(n_units, prefetch_window)
                    while prefetch_idx < end_prefetch:
                        prefetch_pool.submit(_warm_file, _resolve_readable_unit_path(units_to_analyze[prefetch_idx]))
                        prefetch_idx += 1

                with ProcessPoolExecutor(
                    max_workers=workers,
                    mp_context=ctx,
                    initializer=_init_parse_worker,
                    initargs=(self.options, self.lang_table),
                ) as executor:
                    for unit_info in units_to_analyze:
                        if prefetch_pool is not None and prefetch_idx < n_units:
                            prefetch_pool.submit(_warm_file, _resolve_readable_unit_path(units_to_analyze[prefetch_idx]))
                            prefetch_idx += 1
                        unit_path = _resolve_readable_unit_path(unit_info)
                        lang_option = determine_lang_by_path(unit_path)
                        future = (
                            executor.submit(
                                _parse_unit_worker,
                                unit_path,
                                unit_info.original_path,
                                unit_info.module_id,
                                lang_option,
                            )
                            if lang_option is not None
                            else None
                        )
                        started_any = True
                        pending.append((unit_info, unit_path, lang_option, future))
                        if len(pending) >= max_in_flight:
                            _drain_one()
                    while pending:
                        _drain_one()
            except OSError:
                if started_any:
                    raise
                _parse_sequential()
            finally:
                if prefetch_pool is not None:
                    prefetch_pool.shutdown(wait=False, cancel_futures=True)

        self.loader.save_max_gir_id(current_node_id)
