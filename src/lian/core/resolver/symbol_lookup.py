#!/usr/bin/env python3

from lian.config.constants import (
    EVENT_KIND,
    IMPORT_GRAPH_EDGE_KIND,
    LIAN_SYMBOL_KIND,
)
from lian.events import event_return as er
from lian.events.handler_template import EventData
from lian.util import util
from lian.common_structs import (
    SourceSymbolScopeInfo,
    State,
    Symbol,
    UnitSymbolDeclSummary,
)


class SymbolLookupMixin:
    def resolve_class_name_to_ids(self, unit_id, scope_id, class_name):

        result = []
        if not class_name:
            return result
        candidate_names = [class_name]
        simple_name = class_name.split("::")[-1] if "::" in class_name else class_name
        if simple_name != class_name:
            candidate_names.append(simple_name)

        summary: UnitSymbolDeclSummary = self.loader.get_unit_symbol_decl_summary(unit_id)
        if not util.is_empty(summary):
            for lookup_name in candidate_names:
                if lookup_name not in summary.symbol_name_to_scope_ids:
                    continue
                scope_ids = summary.symbol_name_to_scope_ids[lookup_name]
                available_scope_ids = summary.scope_id_to_available_scope_ids.get(scope_id, set([0]))
                target_scope_ids = available_scope_ids & scope_ids
                for target_scope_id in target_scope_ids:
                    symbol_id = summary.scope_id_to_symbol_info[target_scope_id][lookup_name]
                    if not self.loader.is_import_stmt(symbol_id):
                        if self.loader.is_class_decl(symbol_id):
                            result.append(symbol_id)
                        continue
                    export_edge_node_list = self.loader.get_edges_and_nodes_with_edge_attrs_in_import_graph(
                        unit_id, {"weight": IMPORT_GRAPH_EDGE_KIND.INTERNAL_SYMBOL, "site": symbol_id}
                    )
                    for edge_node_pair in export_edge_node_list:
                        for node in (edge_node_pair.node or ()):
                            import_symbol_id = node.symbol_id
                            if self.loader.is_class_decl(import_symbol_id):
                                result.append(import_symbol_id)
                    import_node = self.loader.get_import_node_with_name(unit_id, lookup_name)
                    if import_node and import_node.symbol_id > 0 and import_node.symbol_type != LIAN_SYMBOL_KIND.UNKNOWN_KIND:
                        imported_unit_id = import_node.unit_id
                        if imported_unit_id != -1 and imported_unit_id != unit_id:
                            result.append(import_node.symbol_id)
                if result:
                    return result

        for lookup_name in candidate_names:
            import_node = self.loader.get_import_node_with_name(unit_id, lookup_name)
            if (
                import_node
                and import_node.symbol_id > 0
                and import_node.symbol_type != LIAN_SYMBOL_KIND.UNKNOWN_KIND
                and self.loader.is_class_decl(import_node.symbol_id)
            ):
                result.append(import_node.symbol_id)
        if result:
            return result

        if self.event_manager is not None:
            unit_lang = self.loader.convert_unit_id_to_lang_name(unit_id)
            if unit_lang and self.event_manager.has_handlers(EVENT_KIND.RESOLVER_CLASS_NAME_FALLBACK, unit_lang):
                event = EventData(
                    unit_lang,
                    EVENT_KIND.RESOLVER_CLASS_NAME_FALLBACK,
                    {
                        "resolver": self,
                        "loader": self.loader,
                        "unit_id": unit_id,
                        "scope_id": scope_id,
                        "class_name": class_name,
                        "simple_name": simple_name,
                        "result": result,
                    },
                )
                self.event_manager.notify(event)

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

            symbol_decl_scope_ids = unit_symbol_decl_summary.symbol_name_to_scope_ids.get(symbol_name)
            if symbol_decl_scope_ids:
                # 当前scope可见的scopes
                available_scope_ids = unit_symbol_decl_summary.scope_id_to_available_scope_ids.get(current_scope)
                implicit_root_scope_ids = self.resolve_implicit_root_scopes(unit_id)
                if len(symbol_decl_scope_ids) == 1:
                    only_scope = next(iter(symbol_decl_scope_ids))
                    if (
                        (available_scope_ids is not None and only_scope in available_scope_ids)
                        or (implicit_root_scope_ids and only_scope in implicit_root_scope_ids)
                    ):
                        return self.organize_return_value(unit_id, only_scope, symbol_name, unit_symbol_decl_summary, default_return)
                else:
                    if not implicit_root_scope_ids:
                        target_scope_ids = available_scope_ids & symbol_decl_scope_ids if available_scope_ids else ()
                    elif not available_scope_ids:
                        target_scope_ids = implicit_root_scope_ids & symbol_decl_scope_ids
                    else:
                        target_scope_ids = (implicit_root_scope_ids | available_scope_ids) & symbol_decl_scope_ids
                    if target_scope_ids:
                        nearest_scope_id = max(target_scope_ids)
                        return self.organize_return_value(unit_id, nearest_scope_id, symbol_name, unit_symbol_decl_summary, default_return)

        lookup_names = [symbol_name]
        if "::" in symbol_name:
            lookup_names.append(symbol_name.split("::")[-1])
        for candidate_name in lookup_names:
            import_node = self.loader.get_import_node_with_name(unit_id, candidate_name)
            if (
                import_node is not None
                and import_node.symbol_id > 0
                and import_node.symbol_type != LIAN_SYMBOL_KIND.UNKNOWN_KIND
                and import_node.unit_id != -1
            ):
                return SourceSymbolScopeInfo(
                    import_node.unit_id,
                    import_node.symbol_id,
                    self.loader.convert_stmt_id_to_scope_id(import_node.symbol_id),
                )

        if self.event_manager is not None:
            unit_lang = self.loader.convert_unit_id_to_lang_name(unit_id)
            if unit_lang and self.event_manager.has_handlers(EVENT_KIND.RESOLVER_SYMBOL_DECL_FALLBACK, unit_lang):
                event = EventData(
                    unit_lang,
                    EVENT_KIND.RESOLVER_SYMBOL_DECL_FALLBACK,
                    {
                        "resolver": self,
                        "loader": self.loader,
                        "unit_id": unit_id,
                        "stmt_id": stmt_id,
                        "symbol_name": symbol_name,
                        "unit_symbol_decl_summary": unit_symbol_decl_summary,
                        "source_symbol_must_be_global": source_symbol_must_be_global,
                        "result": None,
                    },
                )
                app_return = self.event_manager.notify(event)
                if er.is_event_successfully_processed(app_return):
                    resolved = getattr(event.out_data, "result", None)
                    if resolved is not None:
                        return resolved

        return default_return

    def recover_callee_name(self, stmt, status, s2space):
        if stmt.operation == "object_call_stmt":
            field = str(util.read_stmt_field(stmt.name, "None"))
            recv = stmt.receiver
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
