#!/usr/bin/env python3

import math
import os
import pprint
import re

import numpy

from lian.taint.rule_manager import RuleManager
from lian.util import readable_gir, util
from lian.common_structs import SFGEdge, State, Symbol, SymbolDefNode, TypeNode


class LoaderQueryMixin:
    def get_caller_ids_by_id_in_p2(self, method_id):
        call_graph = self.get_call_graph_p2().graph
        return set(util.graph_predecessors(call_graph, method_id))

    def get_caller_names_by_name_in_p2(self, method_name):
        method_ids = self.convert_method_name_to_method_ids(method_name)
        caller_ids = set()
        caller_names = set()
        for method_id in method_ids:
            caller_ids = caller_ids | self.get_caller_ids_by_id_in_p2(method_id)
        for caller_id in caller_ids:
            caller_names.add(self.convert_method_id_to_method_name(caller_id))
        return caller_names

    def get_callee_ids_by_id_in_p2(self, method_id):
        call_graph = self.get_call_graph_p2().graph
        return set(util.graph_successors(call_graph, method_id))

    def get_callee_names_by_name_in_p2(self, method_name):
        method_ids = self.convert_method_name_to_method_ids(method_name)
        callee_ids = set()
        callee_names = set()
        for method_id in method_ids:
            callee_ids = callee_ids | self.get_callee_ids_by_id_in_p2(method_id)
        for caller_id in callee_ids:
            callee_names.add(self.convert_method_id_to_method_name(caller_id))
        return callee_names

    def get_caller_ids_by_id_in_p3(self, method_id, entry_point_id = -1):
        return self._global_call_path_loader.get_callers_by_method_id(method_id, entry_point_id)

    def get_caller_names_by_name_in_p3(self, method_name, entry_point_id = -1):
        method_ids = self.convert_method_name_to_method_ids(method_name)
        caller_ids = set()
        caller_names = set()
        for method_id in method_ids:
            callers = self.get_caller_ids_by_id_in_p3(method_id, entry_point_id)
            caller_ids = caller_ids | callers

        for caller_id in caller_ids:
            caller_names.add(self.convert_method_id_to_method_name(caller_id))

        return caller_names

    def get_callee_ids_by_id_in_p3(self, method_id, entry_point_id = -1):
        return self._global_call_path_loader.get_callees_by_method_id(method_id, entry_point_id)

    def get_callee_names_by_name_in_p3(self, method_name, entry_point_id = -1):
        method_ids = self.convert_method_name_to_method_ids(method_name)
        callee_ids = set()
        callee_names = set()
        for method_id in method_ids:
            callees = self.get_callee_ids_by_id_in_p3(method_id, entry_point_id)
            callee_ids = callee_ids | callees

        for callee_id in callee_ids:
            callee_names.add(self.convert_method_id_to_method_name(callee_id))

        return callee_names

    def get_lowest_common_ancestor_in_call_path_p3(self, method_id1, method_id2, entry_point_id):
        return self._global_call_path_loader.get_lowest_common_ancestor(method_id1, method_id2, entry_point_id)

    def get_call_path_between_two_methods_in_p3(self, src_method, dst_method = None):
        return self._global_call_path_loader.get_call_path_between_two_methods(src_method, dst_method)

    def get_call_path_by_entry_point(self, entry_point):
        return self._global_call_path_loader.get_call_path_by_entry_point(entry_point)

    def get_call_path_in_name_by_entry_point(self, entry_point):
        call_path = self._global_call_path_loader.get_call_path_by_entry_point(entry_point)
        all_path = []
        for path in call_path:
            path_in_name = []
            for call_site in path:
                caller_name = self.convert_method_id_to_method_name(call_site.caller_id)
                callee_name = self.convert_method_id_to_method_name(call_site.callee_id)
                if len(path_in_name) == 0 or path_in_name[-1] != caller_name:
                    path_in_name.append(caller_name)
                if len(path_in_name) == 0 or path_in_name[-1] != callee_name:
                    path_in_name.append(callee_name)

            all_path.append(path_in_name)
        return all_path

    def get_callers(self, method, phase="p3", match_by="name", entry_point_id=-1):
        if phase not in ("p2", "p3", "all"):
            raise ValueError("phase must be p2, p3, or all")
        if match_by not in ("name", "id"):
            raise ValueError("match must be name or id")

        if match_by == "name":
            if phase == "p2":
                return self.get_caller_names_by_name_in_p2(method)
            elif phase == "p3":
                return self.get_caller_names_by_name_in_p3(method, entry_point_id)
            else:
                result_in_p2 = self.get_caller_names_by_name_in_p2(method)
                result_in_p3 = self.get_caller_names_by_name_in_p3(method, entry_point_id)
                return result_in_p2 | result_in_p3
        else:
            if phase == "p2":
                return self.get_caller_ids_by_id_in_p2(method)
            elif phase == "p3":
                return self.get_caller_ids_by_id_in_p3(method, entry_point_id)
            else:
                result_in_p2 = self.get_caller_ids_by_id_in_p2(method)
                result_in_p3 = self.get_caller_ids_by_id_in_p3(method, entry_point_id)
                return result_in_p2 | result_in_p3

    def get_callees(self, method, phase="p3", match="name", entry_point_id=-1):
        if phase not in ("p2", "p3", "all"):
            raise ValueError("phase must be p2 or p3")
        if match not in ("name", "id"):
            raise ValueError("match must be name or id")

        if match == "name":
            if phase == "p2":
                return self.get_callee_names_by_name_in_p2(method)
            elif phase == "p3":
                return self.get_callee_names_by_name_in_p3(method, entry_point_id)
            else:
                result_in_p2 = self.get_callee_names_by_name_in_p2(method)
                result_in_p3 = self.get_callee_names_by_name_in_p3(method, entry_point_id)
                return result_in_p2 | result_in_p3
        else:
            if phase == "p2":
                return self.get_callee_ids_by_id_in_p2(method)
            elif phase == "p3":
                return self.get_callee_ids_by_id_in_p3(method, entry_point_id)
            else:
                result_in_p2 = self.get_callee_ids_by_id_in_p2(method)
                result_in_p3 = self.get_callee_ids_by_id_in_p3(method, entry_point_id)
                return result_in_p2 | result_in_p3

    def _get_symbol_query_method_ids(self, symbol_id):
        method_ids = set(self.get_all_method_ids())
        local_method_ids = {
            method_id
            for method_id in method_ids
            if symbol_id in self.get_method_def_use_summary(method_id).local_symbol_ids
        }
        return local_method_ids if len(local_method_ids) == 1 else method_ids

    def get_used_stmt_ids_by_symbol(self, symbol_id):
        used_stmt_ids = set()
        for method_id in self._get_symbol_query_method_ids(symbol_id):
            method_used_symbols = self.get_method_used_symbols(method_id)
            if isinstance(method_used_symbols, dict):
                used_stmt_ids.update(method_used_symbols.get(symbol_id, set()))
        return used_stmt_ids

    def get_defined_stmt_ids_by_symbol(self, symbol_id):
        defined_stmt_ids = set()
        for method_id in self._get_symbol_query_method_ids(symbol_id):
            method_defined_symbols = self.get_method_defined_symbols_p1(method_id)
            if not isinstance(method_defined_symbols, dict):
                continue
            for definition in method_defined_symbols.get(symbol_id, set()):
                if isinstance(definition, SymbolDefNode):
                    defined_stmt_ids.add(definition.stmt_id)
                elif isinstance(definition, (int, numpy.integer)):
                    defined_stmt_ids.add(int(definition))
        return defined_stmt_ids

    @staticmethod
    def _normalize_c_type_name(data_type):
        type_name = str(data_type or "")
        type_name = re.sub(r"\[[^\]]*\]", " ", type_name)
        type_name = type_name.replace("*", " ")
        type_name = re.sub(
            r"\b(?:const|volatile|restrict|_Atomic|struct|union)\b",
            " ",
            type_name,
        )
        parts = type_name.split()
        return parts[-1] if parts else ""

    def _build_struct_field_access_cache(self):
        cache = {}
        class_name_to_ids = {}
        class_scope_to_ids = {}
        class_id_to_scope = {}
        class_ids = {int(class_id) for class_id in self.get_all_class_ids()}

        for class_id in class_ids:
            class_name = self._normalize_c_type_name(
                self.convert_class_id_to_class_name(class_id)
            )
            if class_name:
                class_name_to_ids.setdefault(class_name, set()).add(class_id)
                unit_id = int(self.convert_class_id_to_unit_id(class_id))
                class_scope = (unit_id, class_name)
                class_scope_to_ids.setdefault(class_scope, set()).add(class_id)
                class_id_to_scope[class_id] = class_scope

            field_ids = self.convert_class_id_to_field_ids(class_id)
            for field_id in field_ids if field_ids is not None else []:
                field_stmt = self.get_stmt_gir(field_id)
                field_name = util.read_stmt_field(getattr(field_stmt, "name", ""))
                if not field_name:
                    continue
                cache[(class_id, str(field_name))] = {
                    "declarations": {int(field_id)},
                    "writes": set(),
                    "reads": set(),
                }

        for equivalent_class_ids in class_scope_to_ids.values():
            declarations_by_field = {}
            for class_id in equivalent_class_ids:
                for (cached_class_id, field_name), accesses in cache.items():
                    if cached_class_id == class_id:
                        declarations_by_field.setdefault(field_name, set()).update(
                            accesses["declarations"]
                        )
            for class_id in equivalent_class_ids:
                for field_name, declarations in declarations_by_field.items():
                    cache.setdefault(
                        (class_id, field_name),
                        {
                            "declarations": set(declarations),
                            "writes": set(),
                            "reads": set(),
                        },
                    )

        for method_id in self.get_all_method_ids():
            statuses = self.get_stmt_status_p2(method_id)
            space = self.get_symbol_state_space_p2(method_id)
            if not isinstance(statuses, dict) or space is None:
                continue

            for stmt_id, status in statuses.items():
                if not status.used_symbols or not status.field_name:
                    continue
                stmt = self.get_stmt_gir(stmt_id)
                operation = getattr(stmt, "operation", "")
                if operation not in ("field_read", "field_write"):
                    continue

                receiver = space[status.used_symbols[0]]
                if not isinstance(receiver, Symbol):
                    continue

                receiver_class_ids = set()
                receiver_unit_id = int(getattr(receiver, "source_unit_id", -1))
                if receiver_unit_id < 0:
                    receiver_unit_id = int(self.convert_method_id_to_unit_id(method_id))
                for state_index in receiver.states:
                    state = space[state_index]
                    if not isinstance(state, State):
                        continue
                    type_name = self._normalize_c_type_name(state.data_type)
                    scoped_class_ids = class_scope_to_ids.get(
                        (receiver_unit_id, type_name), set()
                    )
                    if scoped_class_ids:
                        receiver_class_ids.update(scoped_class_ids)
                    elif len(class_name_to_ids.get(type_name, set())) == 1:
                        receiver_class_ids.update(class_name_to_ids[type_name])
                    if isinstance(state.value, (int, numpy.integer)):
                        class_id = int(state.value)
                        if class_id in class_ids:
                            receiver_class_ids.add(class_id)

                access_kind = "reads" if operation == "field_read" else "writes"
                for class_id in receiver_class_ids:
                    key = (class_id, str(status.field_name))
                    if key in cache:
                        cache[key][access_kind].add(int(stmt_id))

        for entry_point in self.get_entry_points():
            graph = self.get_global_sfg_by_entry_point(entry_point)
            if graph is None:
                continue
            for source_node, dest_node, edge in graph.edges(data="weight"):
                if not isinstance(edge, SFGEdge) or edge.stmt_id <= 0:
                    continue
                stmt = self.get_stmt_gir(edge.stmt_id)
                operation = getattr(stmt, "operation", "")
                if operation not in ("field_read", "field_write"):
                    continue
                field_name = util.read_stmt_field(getattr(stmt, "field", ""))
                if not field_name:
                    continue

                receiver_class_ids = set()
                for node in (source_node, dest_node):
                    access_path = getattr(node, "access_path", [])
                    if not access_path:
                        continue
                    path_key = access_path[0].key
                    if isinstance(path_key, (int, numpy.integer)):
                        class_id = int(path_key)
                        if class_id in class_ids:
                            receiver_class_ids.add(class_id)
                    type_name = self._normalize_c_type_name(path_key)
                    named_class_ids = class_name_to_ids.get(type_name, set())
                    named_units = {
                        class_id_to_scope[class_id][0]
                        for class_id in named_class_ids
                        if class_id in class_id_to_scope
                    }
                    if len(named_units) <= 1:
                        receiver_class_ids.update(named_class_ids)

                access_kind = "reads" if operation == "field_read" else "writes"
                for class_id in receiver_class_ids:
                    key = (class_id, str(field_name))
                    if key in cache:
                        cache[key][access_kind].add(int(edge.stmt_id))

        self._struct_field_access_cache = cache

    def _invalidate_struct_field_access_cache(self):
        self._struct_field_access_cache = None

    def _get_struct_field_accesses(self, struct_symbol_id, field_name):
        if self._struct_field_access_cache is None:
            self._build_struct_field_access_cache()
        return self._struct_field_access_cache.get(
            (int(struct_symbol_id), str(field_name)),
            {"declarations": set(), "writes": set(), "reads": set()},
        )

    def get_defined_stmt_ids_by_struct_field(self, struct_symbol_id, field_name):
        accesses = self._get_struct_field_accesses(struct_symbol_id, field_name)
        return set(accesses["declarations"]) | set(accesses["writes"])

    def get_used_stmt_ids_by_struct_field(self, struct_symbol_id, field_name):
        accesses = self._get_struct_field_accesses(struct_symbol_id, field_name)
        return set(accesses["reads"])

    def get_class_method_name_by_method_id(self, method_id):
        method_name = self.convert_method_id_to_method_name(method_id)
        class_id = self.convert_method_id_to_class_id(method_id)
        class_name = self.convert_class_id_to_class_name(class_id) if class_id > 0 else ""
        if isinstance(class_name, str) and class_name:
            return f"{class_name}.{method_name}"
        return method_name

    def _get_source_code_from_start_to_end(self, lines, start, end):
        """获取给定行数区间的source_code"""
        start_line = max(0, int(start)) if not util.isna(start) else 0
        end_line = int(end) + 1 if not util.isna(end) else -1

        if end_line >= 0 and end_line <= len(lines):
            stmt_source_code = lines[start_line: end_line]
        else:
            stmt_source_code = lines[start_line:]
        return stmt_source_code

    def get_unit_source_code_by_stmt_id(self, stmt_id):
        """给定一个stmt_id，获取其所在unit的源代码"""
        unit_id = self.convert_stmt_id_to_unit_id(stmt_id)
        if unit_id == -1:
            return []

        unit_info = self.convert_module_id_to_module_info(unit_id)
        if not unit_info or not getattr(unit_info, "original_path", None):
            return []

        unit_path = unit_info.original_path
        cached = self._unit_source_code_cache.get(unit_path)
        if cached is not None:
            return cached
        try:
            with open(unit_path, "r", encoding="utf-8", errors="replace") as f:
                result = [line.rstrip("\n") for line in f]
            self._unit_source_code_cache.put(unit_path, result)
            return result
        except Exception as e:
            # 可选：只在 debug 时输出，避免污染正常输出
            util.debug(f"get_unit_source_code_by_stmt_id failed: stmt_id={stmt_id}, unit_id={unit_id}, path={unit_path}, err={e}")
            return []

    def get_stmt_source_code_with_comment(self, stmt_id):
        """
            获取stmt的source_code(包含注释)
            对于method_decl语句，会获得整个方法体的源代码
        """
        if stmt_id <= 0:
            return []
        unit_source_code = self.get_unit_source_code_by_stmt_id(stmt_id)
        stmt = self.get_stmt_gir(stmt_id)
        if stmt is None or util.isna(stmt.start_row):
            return []
        if stmt.operation == 'method_decl':
            start = stmt.start_row
            if stmt.start_row <= 0:
                start = 0
            return self._get_source_code_from_start_to_end(unit_source_code, start = start, end = stmt.end_row)
        return self._get_source_code_from_start_to_end(unit_source_code, start = stmt.start_row, end = stmt.end_row)

    def get_method_decl_source_code(self, method_id):
        """
            给定method_id，获取method_decl源代码(仅函数声明部分)
        """
        method_decl_stmt = self.get_stmt_gir(method_id)
        if method_decl_stmt is None:
            return []
        parameters_decl_id = None
        if util.is_available(method_decl_stmt.parameters):
            parameters_decl_id = int(method_decl_stmt.parameters) + 1 # +1才是第一个parameter_decl的位置，不+1是block_start
        unit_source_code = self.get_unit_source_code_by_stmt_id(method_id)
        if util.is_available(parameters_decl_id):
            parameters_decl = self.get_stmt_gir(parameters_decl_id)
            if parameters_decl is not None and not util.isna(parameters_decl.start_row):
                return self._get_source_code_from_start_to_end(unit_source_code, parameters_decl.start_row, parameters_decl.end_row)
        if util.isna(method_decl_stmt.start_row):
            return []
        method_decl_line_id = int(method_decl_stmt.start_row)
        if 0 <= method_decl_line_id < len(unit_source_code):
            return [unit_source_code[method_decl_line_id]]
        return []

    def get_stmt_parent_method_source_code(self, stmt_id):
        # python文件行号从一开始，tree-sitter从0开始
        unit_id = self.convert_stmt_id_to_unit_id(stmt_id)
        unit_gir = self.get_unit_gir(unit_id)
        if unit_gir is None:
            return []
        stmt_id_to_stmt = {}
        for row in unit_gir:
            stmt_id_to_stmt[row.stmt_id] = row

        current_stmt = stmt_id_to_stmt.get(stmt_id)
        while current_stmt and current_stmt.operation != 'method_decl':
            parent_stmt_id = current_stmt.parent_stmt_id
            current_stmt = stmt_id_to_stmt.get(parent_stmt_id)

        unit_info = self.convert_module_id_to_module_info(unit_id)
        if unit_info is None or not getattr(unit_info, "original_path", None):
            return []
        lang_name = unit_info.lang
        unit_path = unit_info.original_path

        try:
            with open(unit_path, 'r', encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            return []
        lines = [line.rstrip() for line in lines]

        if current_stmt and (current_stmt.name == "%unit_init" or current_stmt.name == "%class_sinit"):
            block_start_stmt_id = current_stmt.stmt_id + 1
            stmts = []
            for id, stmt in stmt_id_to_stmt.items():
                if stmt.parent_stmt_id == block_start_stmt_id:
                    stmts.append(stmt)
            code_with_comment = []
            for stmt in stmts:
                code_with_comment.extend(self._get_source_code_from_start_to_end(lines, stmt.start_row, stmt.end_row))
            return code_with_comment

        method_start_line = 0
        method_end_line = -1
        if current_stmt and not util.isna(current_stmt.start_row):
            method_start_line = int(current_stmt.start_row)
            method_end_line = int(current_stmt.end_row) + 1 if not util.isna(current_stmt.end_row) else -1
        method_start_line = method_start_line - 1
        if method_start_line > 0:
            method_start_line = util.determine_comment_line(lang_name, method_start_line, lines)
        else:
            method_start_line = 0
        if current_stmt and not util.isna(current_stmt.decorators):
            dec_line = util.str_to_int(current_stmt.decorators)
            if dec_line is not None and method_start_line > dec_line:
                method_start_line = dec_line
        code_with_comment = []
        if method_end_line > 0 and method_end_line < len(lines):
            code_with_comment = lines[method_start_line: method_end_line]
        else:
            code_with_comment = lines[method_start_line:]
        return code_with_comment

    def print_context_info_for_debug(self, stmt_id, method_id):
        unit_id = self.convert_stmt_id_to_unit_id(stmt_id)
        unit_path = self.convert_unit_id_to_unit_path(unit_id)
        method_name = self.convert_method_id_to_method_name(method_id)
        class_id = self.convert_method_id_to_class_id(method_id)
        class_name = self.convert_class_id_to_class_name(class_id) if class_id > 0 else "None"
        if util.is_empty(class_name):
            class_name = "None"

        context = {
            'unit_path': unit_path,
            'class_name': class_name,
            'method_name': method_name,
        }
        pprint.pprint(context, indent=2, width=80)

    def get_method_of_class_with_name(self, class_name:str, method_name:str) -> set[int]:
        """
            给定method_name和class_name。如果class中有同名方法，返回method_id
            ** of_class，指必须是定义在该class中的方法，不包含继承方法
        """
        res = set()

        class_ids = self.convert_class_name_to_class_ids(class_name)
        for class_id in class_ids:
            method_ids_of_class = self.convert_class_id_to_method_ids(class_id)
            for method_id in method_ids_of_class:
                curr_method_name = self.convert_method_id_to_method_name(method_id)
                if curr_method_name == method_name:
                    res.add(method_id)
        return res

    def get_target_paths_to_be_analyzed(self):
        """返回扫描的根路径"""
        return getattr(self.options, "in_path", "")

    def get_workspace_path(self):
        workspace_root = getattr(self.options, "workspace", "")
        return workspace_root + "/src" if workspace_root != "" else ""

    def convert_unit_name_to_method_ids(self, unit_name):
        method_ids = set()
        module_symbol_table = self.get_module_symbol_table()

        for module_symbol in module_symbol_table:
            if (
                self.is_unit_id(module_symbol.module_id)
                and util.is_available(module_symbol.unit_path)
                and module_symbol.unit_path.endswith(unit_name)
            ):
                method_ids.update(self.convert_unit_id_to_method_ids(module_symbol.module_id))

        return method_ids

    def get_parent_class_by_class_name(self, class_name):
        type_graph = self.get_type_graph()
        if type_graph is None or getattr(type_graph, "graph", None) is None:
            return []
        type_graph = type_graph.graph
        class_relevant_info = []
        for u, v, wt in type_graph.edges(data="weight"):
            if wt.name == class_name:
                if wt.parent_name.startswith("%vv"):
                    # TODO 还原这里的%vv的AccessPath
                    pass
                class_relevant_info.append(TypeNode(
                    name = class_name,
                    class_stmt_id = u,
                    parent_id = v,
                    parent_name = wt.parent_name,
                    parent_index = wt.parent_pos
                ))
        return class_relevant_info

    def get_son_class_by_class_name(self, class_name):
        type_graph = self.get_type_graph()
        if type_graph is None or getattr(type_graph, "graph", None) is None:
            return []
        type_graph = type_graph.graph
        class_relevant_info = []
        for u, v, wt in type_graph.edges(data="weight"):
            if wt.parent_name == class_name:
                class_relevant_info.append(TypeNode(
                    name=wt.name,
                    class_stmt_id=u,
                    parent_id=v,
                    parent_name=class_name,
                    parent_index=wt.parent_pos
                ))
        return class_relevant_info

    def get_yaml_info(self, unit_path: str, line_num: int):
        unit_id = self.convert_unit_path_to_unit_id(unit_path)
        if unit_id == -1:
            return -1

        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        if unit_gir is None:
            return -1

        for stmt in unit_gir:
            if util.isna(stmt.start_row):
                continue
            start_row = int(stmt.start_row) + 1
            if start_row == line_num:
                return self.convert_stmt_id_to_method_id(stmt.stmt_id)
        return -1

    def get_rule_method(self, rule):
        method_ids = set()
        module_symbol_table = self.get_module_symbol_table()

        if not rule.line_num :
            return -1
        if not rule.unit_path and not rule.unit_name:
            return -1
        if rule.unit_path:
            for module_symbol in module_symbol_table:
                if module_symbol.original_path == rule.unit_path:
                    unit_id = module_symbol.module_id
                    method_ids.update(self.convert_unit_id_to_method_ids(unit_id))
        elif rule.unit_name:
            for module_symbol in module_symbol_table:
                if not isinstance(module_symbol.original_path, str) or not module_symbol.original_path:
                    continue
                if not os.path.isfile(module_symbol.original_path):
                    continue
                if os.path.basename(module_symbol.original_path) == rule.unit_name:
                    unit_id = module_symbol.module_id
                    method_ids.update(self.convert_unit_id_to_method_ids(unit_id))
        for method_id in method_ids:
            method_stmt = self.get_stmt_gir(method_id)
            if method_stmt is None or util.isna(method_stmt.start_row) or util.isna(method_stmt.end_row):
                continue
            start_row = int(method_stmt.start_row) + 1
            end_row = int(method_stmt.end_row) + 1
            if start_row <= rule.line_num <= end_row:
                return method_id
        return -1

    def get_call_path_from_sources_to_sinks(self, source_rules, sink_rules):
        call_paths = []
        for source in source_rules:
            source_method_id = self.get_rule_method(source)
            for sink in sink_rules:
                sink_method_id = self.get_rule_method(sink)
                result = self.get_call_path_between_two_methods_in_p3(source_method_id, sink_method_id)
                if len(result) > 0:
                    call_paths.append(self.get_call_path_between_two_methods_in_p3(source_method_id, sink_method_id))

        return call_paths

    def _is_stmt_source_or_sink(self, stmt, unit_path, rules):
        gir_str = readable_gir.get_gir_str(stmt)
        if not gir_str:
            return False
        for rule in rules:
            if rule.line_num:
                if util.is_empty(stmt.start_row):
                    continue
                if rule.line_num < stmt.start_row + 1 or stmt.end_row + 1 < rule.line_num:
                    continue
            
            # 快速检查：符号名是否在字符串中
            if rule.symbol_name in gir_str:
                # 如果在，再进行精确的单词边界匹配
                pattern = r'\b' + re.escape(rule.symbol_name) + r'\b'
                if re.search(pattern, gir_str):
                    return True
        return False

    def _filter_rules_by_unit_path(self, unit_path, rules):
        new_rules = []
        for each_rule in rules:
            if each_rule.unit_path:
                if each_rule.unit_path in unit_path:
                    new_rules.append(each_rule)
            else:
                new_rules.append(each_rule)
        return new_rules

    def get_source_sink_stmt_ids_by_rules(self):
        rule_manager = RuleManager()
        source_stmt_ids = set()
        sink_stmt_ids = set()

        for unit_info in self.get_all_unit_info():
            unit_id = unit_info.module_id
            unit_gir = self.get_unit_gir(unit_id)
            unit_path = unit_info.original_path

            source_rules = self._filter_rules_by_unit_path(unit_path, rule_manager.all_sources_from_code)
            sink_rules = self._filter_rules_by_unit_path(unit_path, rule_manager.all_sinks_from_code)
            if not unit_gir:
                continue
            for stmt in unit_gir:
                if self._is_stmt_source_or_sink(stmt, unit_path, source_rules):
                    source_stmt_ids.add(stmt.stmt_id)
                if self._is_stmt_source_or_sink(stmt, unit_path, sink_rules):
                    sink_stmt_ids.add(stmt.stmt_id)

        return source_stmt_ids, sink_stmt_ids
