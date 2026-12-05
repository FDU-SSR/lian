#!/usr/bin/env python3

from lian.config.constants import (
    IMPORT_GRAPH_EDGE_KIND,
    IMPORT_OPERATION,
    LIAN_INTERNAL,
    LIAN_SYMBOL_KIND,
)
from lian.util import util
from lian.common_structs import (
    ComputeFrame,
    ComputeFrameStack,
    SourceSymbolScopeInfo,
    State,
    Symbol,
    SymbolDefNode,
    UnitSymbolDeclSummary,
)


class SymbolLookupMixin:
    def find_unit_id_by_path(self, path):
        if path in self.file_path_to_unit_ids:
            return self.file_path_to_unit_ids[path]

        # TODO: given a path, find it and return its unit id
        unit_ids = []

        self.file_path_to_unit_ids[path] = unit_ids
        return unit_ids

    def resolve_class_name_to_ids(self, unit_id, scope_id, class_name):

        result = []

        summary: UnitSymbolDeclSummary = self.loader.get_unit_symbol_decl_summary(unit_id)
        if util.is_empty(summary):
            return result

        if class_name not in summary.symbol_name_to_scope_ids:
            return result

        scope_ids = summary.symbol_name_to_scope_ids[class_name]
        available_scope_ids = summary.scope_id_to_available_scope_ids.get(scope_id, set([0]))
        target_scope_ids = available_scope_ids & scope_ids

        if len(target_scope_ids) == 0:
            return result

        for scope_id in target_scope_ids:
            symbol_id = summary.scope_id_to_symbol_info[scope_id][class_name]
            if not self.loader.is_import_stmt(symbol_id):
                # if it is a class decl, found it
                if self.loader.is_class_decl(symbol_id):
                    result.append(symbol_id)
                continue

            # if it is an import stmt, check the target unit's import information
            export_edge_node_list = self.loader.get_edges_and_nodes_with_edge_attrs_in_import_graph(
                unit_id, {"weight": IMPORT_GRAPH_EDGE_KIND.INTERNAL_SYMBOL, "site" : symbol_id}
            )
            for edge_node_pair in export_edge_node_list:
                for node in (edge_node_pair.node or ()):
                    import_symbol_id = node.symbol_id
                    if self.loader.is_class_decl(import_symbol_id):
                        result.append(import_symbol_id)

            # export_symbols = self.loader.load_unit_export_symbols(unit_id)
            # if export_symbols:
            #     import_info = export_symbols.query_index_column_value("import_stmt", symbol_id)
            #     for each_import in import_info:
            #         if self.loader.is_class_decl(each_import.symbol_id):
            #             result.append(each_import.symbol_id)
            import_node = self.loader.get_import_node_with_name(unit_id, class_name)
            if import_node and import_node.symbol_id > 0 and import_node.symbol_type != LIAN_SYMBOL_KIND.UNKNOWN_KIND:
                imported_unit_id = import_node.unit_id
                if imported_unit_id != -1 and imported_unit_id != unit_id:
                    result.append(import_node.symbol_id)

        return result

    def organize_return_value(self, unit_id, scope_id, symbol_name, summary, default_return):
        # 找到scope中该symbol_name的decl_stmt_id
        symbol_id = summary.scope_id_to_symbol_info[scope_id][symbol_name]
        if not self.loader.is_import_stmt(symbol_id):
            return SourceSymbolScopeInfo(unit_id, symbol_id, scope_id)

        # since this is an import stmt, we need to read import information to find the real symbol_id
        import_node = self.loader.get_import_node_with_name(unit_id, symbol_name)
        if util.is_empty(import_node):
            return default_return
        if import_node.symbol_id > 0 and import_node.symbol_type != LIAN_SYMBOL_KIND.UNKNOWN_KIND:
            imported_unit_id = import_node.unit_id
            if imported_unit_id != -1 and imported_unit_id != unit_id:
                # 明确解析出了导入的symbol来源是什么
                return SourceSymbolScopeInfo(
                    imported_unit_id,
                    import_node.symbol_id,
                    self.loader.convert_stmt_id_to_scope_id(import_node.symbol_id),
                    symbol_id
                )
        # 否则，返回import语句
        return SourceSymbolScopeInfo(-1, symbol_id, scope_id)

    def resolve_implicit_root_scopes(self, unit_id):
        if self.implicit_root_scopes_cache.contain(unit_id):
            return self.implicit_root_scopes_cache.get(unit_id)

        unit_scope_space_dm = self.loader.get_unit_scope_hierarchy(unit_id)
        if util.is_empty(unit_scope_space_dm):
            self.implicit_root_scopes_cache.put(unit_id, set())
            return set()
        raw_df = unit_scope_space_dm.get_data()
        if raw_df is None or "scope_id" not in raw_df or "scope_kind" not in raw_df:
            self.implicit_root_scopes_cache.put(unit_id, set())
            return set()
        query_implicit_root_scope_condition =(
            (raw_df["scope_id"] == 0) &
            (raw_df["scope_kind"] == LIAN_SYMBOL_KIND.BLOCK_KIND)
        )
        implicit_root_scopes = set(unit_scope_space_dm.slow_query(
            condition_or_index = query_implicit_root_scope_condition,
            column_name = "stmt_id"
        ).tolist())

        self.implicit_root_scopes_cache.put(unit_id, implicit_root_scopes)
        return implicit_root_scopes

    def resolve_global_c_function_by_name(self, symbol_name):
        method_ids = self.loader.convert_method_name_to_method_ids(symbol_name)
        if not method_ids:
            return None

        for method_id in method_ids:
            target_unit_id = self.loader.convert_method_id_to_unit_id(method_id)
            if target_unit_id is None or target_unit_id < 0:
                continue
            scope_id = self.loader.convert_stmt_id_to_scope_id(method_id)
            return SourceSymbolScopeInfo(target_unit_id, method_id, scope_id)

        return None

    def resolve_symbol_source_decl(self, unit_id, stmt_id, symbol_name:str, unit_symbol_decl_summary, source_symbol_must_be_global = False):
        # if symbol_name == LIAN_INTERNAL.THIS:
        #     return SourceSymbolScopeInfo(unit_id, config.BUILTIN_THIS_SYMBOL_ID, -1)
        # default return value
        default_return = SourceSymbolScopeInfo(unit_id, -1, -1)
        if util.is_empty(symbol_name):
            return default_return

        if source_symbol_must_be_global:
            global_scope_id = 0
            if symbol_name in unit_symbol_decl_summary.symbol_name_to_scope_ids:
                symbol_decl_scopes = unit_symbol_decl_summary.symbol_name_to_scope_ids[symbol_name]
                if global_scope_id in symbol_decl_scopes:
                    return self.organize_return_value(unit_id, global_scope_id, symbol_name, unit_symbol_decl_summary, default_return)
        else:
            # 获取当前语句所在scope_id
            current_scope = self.loader.convert_stmt_id_to_scope_id(stmt_id)
            # if stmt.parent_stmt_id in unit_symbol_decl_summary.scope_id_to_available_scope_ids:
            #     scope_id = stmt.parent_stmt_id
            if current_scope == -1:
                return default_return

            if symbol_name in unit_symbol_decl_summary.symbol_name_to_scope_ids:
                # symbol声明所在的scopes
                symbol_decl_scope_ids = unit_symbol_decl_summary.symbol_name_to_scope_ids[symbol_name]
                # 当前scope可见的scopes
                available_scope_ids = unit_symbol_decl_summary.scope_id_to_available_scope_ids.get(current_scope, set())
                implicit_root_scope_ids = self.resolve_implicit_root_scopes(unit_id)
                # 可用的、声明symbol的scopes
                target_scope_ids = (implicit_root_scope_ids | available_scope_ids) & symbol_decl_scope_ids
                if len(target_scope_ids) != 0:
                    # scope_id越大越近，我们要找最近的decl
                    # sorted_scopes_list = sorted(target_scope_ids, reverse=True)
                    # nearest_scope_id = sorted_scopes_list[0]
                    nearest_scope_id = max(target_scope_ids)
                    return self.organize_return_value(unit_id, nearest_scope_id, symbol_name, unit_symbol_decl_summary, default_return)

        if self.loader.convert_unit_id_to_lang_name(unit_id) == "c":
            global_result = self.resolve_global_c_function_by_name(symbol_name)
            if global_result is not None:
                return global_result

        return default_return

    def resolve_symbol_name_to_def_stmt_in_method(
        self, frame:ComputeFrame, unit_id, stmt_id, symbol_name, ignore_field_read_def = True
    ) -> dict[str,set[int]]:

        def find_symbol_def_above_stmt(_stmt_id, _symbol_ids, visited=None):
            if visited is None:
                visited = set()
            if _stmt_id in visited or _stmt_id not in frame.stmt_id_to_status:
                return set()
            visited.add(_stmt_id)
            result = set()
            status = frame.stmt_id_to_status[_stmt_id]

            available_defs: list[SymbolDefNode] = frame.symbol_bit_vector_manager.explain(status.in_symbol_bits)
            for symbol_def_node in available_defs:
                if symbol_def_node.symbol_id not in _symbol_ids:
                    continue

                if ignore_field_read_def:
                    def_stmt = self.loader.get_stmt_gir(symbol_def_node.stmt_id)
                    if def_stmt is not None and def_stmt.operation != "field_read":
                        result.add(symbol_def_node.stmt_id)
                    elif def_stmt is not None:
                        # 仍是field_read，递归继续找它的上一层定义
                        result.update(find_symbol_def_above_stmt(def_stmt.stmt_id, _symbol_ids, visited))
                else:
                    result.add(symbol_def_node.stmt_id)
            return result

        NEAREST = "nearest_def_stmt_ids"
        ALL = "all_def_stmt_ids"

        # 收集symbol_name对应的symbol_ids
        symbol_ids = set()
        # insight: symbol_id就是该symbol的decl_stmt_id
        decl_map = self.loader.get_unit_symbol_name_to_decl_ids(unit_id) or {}
        symbol_decl_stmt_ids = set(decl_map.get(symbol_name, set())) & frame.stmt_id_to_status.keys()
        symbol_ids.update(symbol_decl_stmt_ids)
        # import等语句(见def-use阶段)会修改defined_symbol的symbol_id，需要采集到修改后的symbol_id
        for decl_stmt_id in symbol_decl_stmt_ids:
            decl_stmt = self.loader.get_stmt_gir(decl_stmt_id)
            if decl_stmt is not None and decl_stmt.operation in IMPORT_OPERATION:
                decl_stmt_status = frame.stmt_id_to_status[decl_stmt_id]
                def_sym = frame.symbol_state_space[decl_stmt_status.defined_symbol]
                if isinstance(def_sym, Symbol):
                    symbol_ids.add(def_sym.symbol_id)

        def_stmt_ids = {NEAREST:set(), ALL:set()}

        # 当前方法中最近的对该symbol_name的def
        def_stmt_ids[NEAREST].update(find_symbol_def_above_stmt(stmt_id, symbol_ids))

        # 当前方法中所有该symbol_name的def
        for symbol_id in symbol_ids:
            frame_symbol_to_def:set[SymbolDefNode] = frame.defined_symbols.get(symbol_id, set())
            all_def_stmt_ids_of_symbol_id = {def_node.stmt_id for def_node in frame_symbol_to_def}
            def_stmt_ids[ALL].update(all_def_stmt_ids_of_symbol_id)
        return def_stmt_ids

    def find_symbol_global_def_in_unit(self, unit_id, symbol_name)->dict:
        unit_symbol_decl_summary: UnitSymbolDeclSummary = self.loader.get_unit_symbol_decl_summary(unit_id)
        global_defs = {
            LIAN_SYMBOL_KIND.CLASS_KIND  : set(),
            LIAN_SYMBOL_KIND.METHOD_KIND : set(),
            LIAN_SYMBOL_KIND.IMPORT_STMT : set()
        }
        if util.is_empty(unit_symbol_decl_summary) or unit_symbol_decl_summary.scope_id_to_symbol_info is None:
            return global_defs
        root_scope_symbol_info = unit_symbol_decl_summary.scope_id_to_symbol_info.get(LIAN_INTERNAL.ROOT_SCOPE, {})
        # TODO：加上implicit_root_scope(比如if name=="main"下的scope定义)
        if symbol_name not in root_scope_symbol_info: return global_defs  # 只要定义在顶层scope中的
        symbol_row_id = root_scope_symbol_info[symbol_name]
        unit_class_ids: list[int] = self.loader.convert_unit_id_to_class_ids(unit_id)
        unit_methods_ids: list[int] = self.loader.convert_unit_id_to_method_ids(unit_id)
        unit_import_stmt_ids: list[int] = self.loader.convert_unit_id_to_import_stmt_ids(unit_id)
        if symbol_row_id in unit_class_ids:
            global_defs[LIAN_SYMBOL_KIND.CLASS_KIND].add(symbol_row_id)
        if symbol_row_id in unit_methods_ids:
            global_defs[LIAN_SYMBOL_KIND.METHOD_KIND].add(symbol_row_id)
        if symbol_row_id in unit_import_stmt_ids:
            global_defs[LIAN_SYMBOL_KIND.IMPORT_STMT].add(symbol_row_id)
        return global_defs

    def get_file_symbol_import_by_name(self, unit_id, symbol_name: str) -> list[str]:
        import_stmts = []
        # 获取当前文件中该symbol_name的import信息
        edge_node_list = self.loader.get_edges_and_nodes_with_edge_attrs_in_import_graph(unit_id, {"real_name": symbol_name})
        for edge_node_pair in edge_node_list:
            import_stmt_id = edge_node_pair.edge.get("site")
            if import_stmt_id is not None and import_stmt_id > 0:
                import_stmt = self.loader.get_stmt_gir(import_stmt_id)
                if import_stmt is not None:
                    import_stmts.append(import_stmt)
        return import_stmts

    def get_previous_call_site(self, frame:ComputeFrame, index:int):
        call_stack:ComputeFrameStack = frame.frame_stack
        if not isinstance(call_stack,ComputeFrameStack):
            return None
        previous_frame_index = index + 1

        if len(call_stack) > previous_frame_index:
            previous_frame:ComputeFrame = call_stack[-previous_frame_index]
            if not isinstance(previous_frame, ComputeFrame):
                return None
            caller_method_id = previous_frame.call_site.caller_id
            call_stmt_id = previous_frame.call_site.call_stmt_id
            callee_method_id = previous_frame.call_site.callee_id
            if caller_method_id == call_stmt_id == -1:
                return None
            caller_method_decl = self.loader.get_method_decl_source_code(caller_method_id)
            caller_method_unit_id = self.loader.convert_method_id_to_unit_id(caller_method_id)
            caller_method_unit_path = self.loader.convert_unit_id_to_unit_path(caller_method_unit_id)
            caller_method_unit_path = caller_method_unit_path if caller_method_unit_path else ""
            caller_method_class_id = self.loader.convert_method_id_to_class_id(caller_method_id)
            caller_method_class_name = self.loader.convert_class_id_to_class_name(caller_method_class_id)
            call_stmt_src_code = self.loader.get_stmt_source_code_with_comment(call_stmt_id)
            callee_method_decl = self.loader.get_method_decl_source_code(callee_method_id)
            caller_frame = None
            if len(call_stack) > previous_frame_index + 1:
                caller_frame:ComputeFrame = call_stack[-(previous_frame_index + 1)]
                if not isinstance(caller_frame, ComputeFrame):
                    caller_frame = None

            return {
                "caller_method_decl"      :  caller_method_decl,
                "caller_method_id"        :  caller_method_id,
                "caller_method_unit_id"   :  caller_method_unit_id,
                "caller_method_unit_path" :  caller_method_unit_path,
                "caller_method_class_id"  :  caller_method_class_id,
                "caller_method_class_name":  caller_method_class_name,
                "call_stmt_source_code"   :  call_stmt_src_code,
                "call_stmt_id"            :  call_stmt_id,
                "callee_method_decl"      :  callee_method_decl,
                "callee_method_id"        :  callee_method_id,
                "caller_frame"            :  caller_frame
            }

    def recover_callee_name(self, stmt, status, s2space):
        if stmt.operation == "object_call_stmt":
            field = str(util.read_stmt_field(stmt.field, "None"))
            recv = stmt.receiver_object
            if isinstance(recv, str) and recv and not recv.startswith("%vv"):
                return recv + '.' + field
            return field
        if not status.used_symbols:
            return "None"

        name_index = status.used_symbols[0]
        name_symbol = s2space[name_index]
        if isinstance(name_symbol, State):
            if name_symbol.access_path:
                return util.access_path_formatter(name_symbol.access_path, skip_temp_call=True)
            if name_symbol.value not in (None, ""):
                return str(name_symbol.value)
            return "None"
        if not isinstance(name_symbol, Symbol) or not isinstance(name_symbol.name, str):
            return "None"

        if name_symbol.name.startswith("%vv"):
            access_path = "None"

            for index in name_symbol.states:
                name_state = s2space[index]

                if isinstance(name_state, State) and len(name_state.access_path) > 0:
                    access_path = util.access_path_formatter(name_state.access_path, skip_temp_call=True)
                    break

            return access_path

        return name_symbol.name

    def get_class_method(self, class_id):
        methods_in_class = self.loader.get_methods_in_class(class_id)
        class_id_to_methods = {}
        for method in methods_in_class:
            method_class_id = method.class_id
            class_name = self.loader.convert_class_id_to_class_name(method_class_id)
            class_tuple = (method_class_id, class_name)
            if class_tuple not in class_id_to_methods:
                class_id_to_methods[class_tuple] = [method]
            else:
                class_id_to_methods[class_tuple].append(method)

        return class_id_to_methods
