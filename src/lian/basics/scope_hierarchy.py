#!/usr/bin/env python3

from lian.config.constants import (
    CASE_AS_OPERATION,
    CLASS_DECL_OPERATION,
    NAMESPACE_DECL_OPERATION,
    IMPORT_OPERATION,
    METHOD_DECL_OPERATION,
    VARIABLE_DECL_OPERATION,
    PARAMETER_DECL_OPERATION,
    EXPORT_STMT_OPERATION,
    FOR_STMT_OPERATION,
    WITH_STMT_OPERATION,
    LIAN_SYMBOL_KIND,
)

from lian.common_structs import (
    Scope,
    ScopeSpace,
    UnitSymbolDeclSummary,
    SimpleWorkList,
)
from lian.util import util
from lian.util.data_model import Row
from lian.util.loader import Loader
from lian.util.gir_block import GIRBlockViewer

_DISCOVER_SCOPE_OPS = frozenset((
    "package_stmt",
    "block_start",
    *IMPORT_OPERATION,
    *VARIABLE_DECL_OPERATION,
    *CASE_AS_OPERATION,
    *PARAMETER_DECL_OPERATION,
    *EXPORT_STMT_OPERATION,
    *METHOD_DECL_OPERATION,
    *FOR_STMT_OPERATION,
    *WITH_STMT_OPERATION,
    *CLASS_DECL_OPERATION,
    *NAMESPACE_DECL_OPERATION,
))

_DECL_SYMBOL_KINDS = frozenset((
    LIAN_SYMBOL_KIND.IMPORT_STMT,
    LIAN_SYMBOL_KIND.VARIABLE_DECL,
    LIAN_SYMBOL_KIND.PARAMETER_DECL,
    LIAN_SYMBOL_KIND.CLASS_KIND,
    LIAN_SYMBOL_KIND.METHOD_KIND,
    LIAN_SYMBOL_KIND.NAMESPACE_KIND,
))

_AVAILABLE_SCOPE_KINDS = frozenset((
    LIAN_SYMBOL_KIND.CLASS_KIND,
    LIAN_SYMBOL_KIND.METHOD_KIND,
    LIAN_SYMBOL_KIND.BLOCK_KIND,
    LIAN_SYMBOL_KIND.NAMESPACE_KIND,
    LIAN_SYMBOL_KIND.FOR_KIND,
    LIAN_SYMBOL_KIND.WITH_KIND,
))

class UnitScopeHierarchyAnalysis:
    def __init__(self, lian, loader, unit_id, unit_info, unit_gir):
        self.lian = lian
        self.options = lian.options
        self.loader:Loader = loader
        self.unit_id = unit_id
        self.unit_info = unit_info
        self.unit_gir = GIRBlockViewer(unit_gir)

        self.scope_space = ScopeSpace()

        self.stmt_id_to_scope_id_cache = {}
        self.class_stmt_ids = set()
        self.namespace_stmt_ids = set()
        self.method_stmt_ids = set()
        self.for_stmt_ids = set()
        self.with_stmt_ids = set()
        self.method_id_to_parameter_ids = {}
        self.class_id_to_class_name = {}
        self.method_id_to_method_name = {}
        self.variable_ids = set()
        self.import_stmt_ids = set()
        self.all_scope_ids = set()
        self.class_id_to_class_field_ids = {}
        self.class_id_to_class_method_ids = {}
        self.class_id_to_members = {}

        self.method_id_to_stmt_ids = {}

    @profile
    def analyze(self):
        if util.is_empty(self.unit_gir):
            # util.error("UnitScopeHierarchyAnalysis.unit_gir is empty")
            return
            
        self.discover_scopes()
        self.correct_scopes()
        self.summarize_symbol_decls()
        self.scan_classes_and_methods()
        return self.save_necessary_info()

    def determine_scope(self, stmt_id):
        if stmt_id == 0:
            return 0

        if stmt_id in self.stmt_id_to_scope_id_cache:
            return self.stmt_id_to_scope_id_cache[stmt_id]

        stmt = self.unit_gir.get_stmt_by_id(stmt_id)
        if util.is_empty(stmt):
            return 0

        result = stmt.stmt_id
        if stmt.stmt_id not in self.all_scope_ids:
            result = self.determine_scope(stmt.parent_stmt_id)

        self.stmt_id_to_scope_id_cache[stmt_id] = result
        return result

    def discover_scopes(self):
        root_scope = Scope(
            unit_id = self.unit_id,
            stmt_id = 0,
            scope_id = -1,
            parent_stmt_id = -1,
            scope_kind = LIAN_SYMBOL_KIND.UNIT_KIND
        )
        root_scope_id = 0
        self.scope_space.add(root_scope)
        self.all_scope_ids.add(root_scope_id)

        get_stmt = self.unit_gir.get_stmt_by_id
        scope_cache = self.stmt_id_to_scope_id_cache
        all_scope_ids = self.all_scope_ids
        determine_scope = self.determine_scope
        discover_ops = _DISCOVER_SCOPE_OPS
        row_cls = Row
        last_schema = None
        op_pos = -1
        parent_pos = -1

        for stmt_id in self.unit_gir.get_all_stmt_ids():
            scope_id = -1
            row = get_stmt(stmt_id)
            if type(row) is row_cls:
                schema = row._schema
                if schema is not last_schema:
                    last_schema = schema
                    op_pos = schema.get("operation", -1)
                    parent_pos = schema.get("parent_stmt_id", -1)
                raw = row._row
                op = raw[op_pos] if op_pos != -1 else None
                parent_stmt_id = raw[parent_pos] if parent_pos != -1 else None
            else:
                op = row.operation
                parent_stmt_id = row.parent_stmt_id

            if op not in discover_ops:
                if parent_stmt_id == 0:
                    scope_id = 0
                elif parent_stmt_id in scope_cache:
                    scope_id = scope_cache[parent_stmt_id]
                else:
                    scope_id = determine_scope(parent_stmt_id)
                scope_cache[stmt_id] = scope_id
                continue

            if op == "package_stmt":
                scope_id = determine_scope(parent_stmt_id)
                package_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.PACKAGE_STMT,
                    name = util.read_stmt_field(row.name)
                )
                self.scope_space.add(package_scope)

            elif op in IMPORT_OPERATION:
                scope_id = determine_scope(parent_stmt_id)
                alias = util.read_stmt_field(row.alias)
                name = util.read_stmt_field(row.name)
                if self.options.strict_parse_mode:
                    if util.is_empty(alias):
                        alias = name.split(".")[-1]

                import_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.IMPORT_STMT,
                    source = util.read_stmt_field(row.source),
                    name = name,
                    alias = alias,
                    attrs = util.read_stmt_field(row.attrs, "public")
                )
                self.scope_space.add(import_scope)
                self.import_stmt_ids.add(stmt_id)

            elif op in VARIABLE_DECL_OPERATION:
                scope_id = determine_scope(parent_stmt_id)
                variable_decl_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id = parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.VARIABLE_DECL,
                    name = util.read_stmt_field(row.name),
                    attrs = util.read_stmt_field(row.attrs)
                )
                self.scope_space.add(variable_decl_scope)
                self.variable_ids.add(stmt_id)

            elif op in CASE_AS_OPERATION:
                scope_id = determine_scope(parent_stmt_id)
                scope_cache[stmt_id] = scope_id
                if util.is_available(row.name):
                    variable_decl_scope = Scope(
                        unit_id = self.unit_id,
                        stmt_id = stmt_id,
                        scope_id = row.body if not util.isna(row.body) else scope_id,
                        parent_stmt_id = stmt_id,
                        scope_kind = LIAN_SYMBOL_KIND.VARIABLE_DECL,
                        name = util.read_stmt_field(row.name)
                    )
                    self.scope_space.add(variable_decl_scope)
                    self.variable_ids.add(stmt_id)

            elif op in PARAMETER_DECL_OPERATION:
                scope_id = determine_scope(parent_stmt_id)
                parameter_decl_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.PARAMETER_DECL,
                    name = util.read_stmt_field(row.name),
                    attrs = util.read_stmt_field(row.attrs)
                )
                self.scope_space.add(parameter_decl_scope)
                # self.variable_ids.add(stmt_id)

            elif op in EXPORT_STMT_OPERATION:
                scope_id = determine_scope(parent_stmt_id)
                export_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.EXPORT_STMT,
                    source = util.read_stmt_field(row.source),
                    name = util.read_stmt_field(row.name),
                    alias = util.read_stmt_field(row.alias)
                )
                self.scope_space.add(export_scope)

            elif op in METHOD_DECL_OPERATION:
                self.method_stmt_ids.add(stmt_id)
                scope_id = determine_scope(parent_stmt_id)
                method_decl_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.METHOD_KIND,
                    name = util.read_stmt_field(row.name),
                    attrs = util.read_stmt_field(row.attrs)
                )
                self.scope_space.add(method_decl_scope)
                all_scope_ids.add(stmt_id)
                self.method_id_to_method_name[stmt_id] = util.read_stmt_field(row.name)

            elif op in FOR_STMT_OPERATION:
                self.for_stmt_ids.add(stmt_id)
                scope_id = determine_scope(parent_stmt_id)
                for_stmt_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.FOR_KIND
                )
                self.scope_space.add(for_stmt_scope)
                all_scope_ids.add(stmt_id)

            elif op in WITH_STMT_OPERATION:
                self.with_stmt_ids.add(stmt_id)
                scope_id = determine_scope(parent_stmt_id)
                with_stmt_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.WITH_KIND
                )
                self.scope_space.add(with_stmt_scope)
                all_scope_ids.add(stmt_id)

            elif op in CLASS_DECL_OPERATION:
                self.class_stmt_ids.add(stmt_id)
                scope_id = determine_scope(parent_stmt_id)
                name = row.name
                class_decl_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.CLASS_KIND,
                    name = util.read_stmt_field(name),
                    attrs = util.read_stmt_field(row.attrs),
                    supers = util.read_stmt_field(row.supers)
                )
                self.scope_space.add(class_decl_scope)
                all_scope_ids.add(stmt_id)
                self.class_id_to_class_name[stmt_id] = util.read_stmt_field(row.name)
                self.class_id_to_members[stmt_id] = {}

            elif op in NAMESPACE_DECL_OPERATION:
                self.namespace_stmt_ids.add(stmt_id)
                scope_id = determine_scope(parent_stmt_id)
                namespace_decl_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.NAMESPACE_KIND,
                    name = util.read_stmt_field(row.name),
                )
                self.scope_space.add(namespace_decl_scope)
                all_scope_ids.add(stmt_id)

            elif op == "block_start":
                scope_id = determine_scope(parent_stmt_id)
                block_scope = Scope(
                    unit_id = self.unit_id,
                    stmt_id = stmt_id,
                    scope_id = scope_id,
                    parent_stmt_id= parent_stmt_id,
                    scope_kind = LIAN_SYMBOL_KIND.BLOCK_KIND,
                )
                self.scope_space.add(block_scope)
                all_scope_ids.add(stmt_id)

            if stmt_id not in all_scope_ids and stmt_id not in scope_cache and scope_id != -1:
                scope_cache[stmt_id] = scope_id

    def correct_scopes(self):
        for stmt_id in self.class_stmt_ids:
            stmt = self.unit_gir.get_stmt_by_id(stmt_id)
            fields_id = stmt.fields
            if util.is_available(fields_id):
                fields_block = self.unit_gir.read_block(fields_id)
                if fields_block:
                    variable_decl_stmts = fields_block.query_operation("variable_decl")
                    for variable_decl in variable_decl_stmts:
                        item = self.scope_space.find_first_by_id(variable_decl.stmt_id)
                        if item is not None:
                            item.scope_id = stmt_id
                        self.stmt_id_to_scope_id_cache[variable_decl.stmt_id] = stmt_id

                        util.add_to_dict_with_default_set(
                            self.class_id_to_class_field_ids, stmt_id, variable_decl.stmt_id
                        )

            methods_id = stmt.methods
            if util.is_available(methods_id):
                methods_block = self.unit_gir.read_block(methods_id)
                if methods_block:
                    method_decl_stmts = methods_block.query_operation("method_decl")
                    for method_decl in method_decl_stmts:
                        if method_decl.parent_stmt_id == methods_id:
                            # 只处理直接属于class的methods，不处理嵌套在其他method内部的闭包methods
                            item = self.scope_space.find_first_by_id(method_decl.stmt_id)
                            if item is not None:
                                item.scope_id = stmt_id
                            self.stmt_id_to_scope_id_cache[method_decl.stmt_id] = stmt_id

                            util.add_to_dict_with_default_set(
                                self.class_id_to_class_method_ids, stmt_id, method_decl.stmt_id
                            )

            nested_id = stmt.nested
            if util.is_available(nested_id):
                nested_block = self.unit_gir.read_block(nested_id)
                if nested_block:
                    for nested_decl in nested_block:
                        if nested_decl.operation in CLASS_DECL_OPERATION and nested_decl.parent_stmt_id == nested_id:
                            item = self.scope_space.find_first_by_id(nested_decl.stmt_id)
                            if item is not None:
                                item.scope_id = stmt_id
                            self.stmt_id_to_scope_id_cache[nested_decl.stmt_id] = stmt_id

        for stmt_id in self.namespace_stmt_ids:
            stmt = self.unit_gir.get_stmt_by_id(stmt_id)
            body_id = stmt.body
            if util.is_available(body_id):
                body_block = self.unit_gir.read_block(body_id)
                if body_block:
                    for child_stmt in body_block:
                        if child_stmt.parent_stmt_id == body_id:
                            item = self.scope_space.find_first_by_id(child_stmt.stmt_id)
                            if item is not None:
                                item.scope_id = stmt_id
                            self.stmt_id_to_scope_id_cache[child_stmt.stmt_id] = stmt_id


        for stmt_id in self.method_stmt_ids:
            parameter_ids = set()
            stmt = self.unit_gir.get_stmt_by_id(stmt_id)
            method_parameters = stmt.parameters
            if util.is_available(method_parameters):
                method_parameters_block = self.unit_gir.read_block(method_parameters)
                if method_parameters_block:
                    parameter_decl_stmts = method_parameters_block.query_operation("parameter_decl")
                    for parameter_decl in parameter_decl_stmts:
                        parameter_ids.add(parameter_decl.stmt_id)
                        item = self.scope_space.find_first_by_id(parameter_decl.stmt_id)
                        if item is not None:
                            item.scope_id = stmt_id
                        self.stmt_id_to_scope_id_cache[parameter_decl.stmt_id] = stmt_id

            self.method_id_to_parameter_ids[stmt_id] = parameter_ids

        for stmt_id in self.for_stmt_ids:
            stmt = self.unit_gir.get_stmt_by_id(stmt_id)
            init_body = stmt.init_body
            if util.is_available(init_body):
                init_body_block = self.unit_gir.read_block(init_body)
                if init_body_block:
                    variable_decl_stmts = init_body_block.query_operation("variable_decl")
                    for variable_decl in variable_decl_stmts:
                        item = self.scope_space.find_first_by_id(variable_decl.stmt_id)
                        if item is not None:
                            item.scope_id = stmt_id
                        self.stmt_id_to_scope_id_cache[variable_decl.stmt_id] = stmt_id

        for stmt_id in self.with_stmt_ids:
            stmt = self.unit_gir.get_stmt_by_id(stmt_id)
            init_body = stmt.init_body
            if util.is_available(init_body):
                init_body_block = self.unit_gir.read_block(init_body)
                if init_body_block:
                    variable_decl_stmts = init_body_block.query_operation("variable_decl")
                    for variable_decl in variable_decl_stmts:
                        item = self.scope_space.find_first_by_id(variable_decl.stmt_id)
                        if item is not None:
                            item.scope_id = stmt_id
                        self.stmt_id_to_scope_id_cache[variable_decl.stmt_id] = stmt_id

    def summarize_symbol_decls(self):
        symbol_name_to_scope_ids = {}
        scope_id_to_symbol_info = {}
        scope_id_to_available_scope_ids = {}
        for row in self.scope_space:
            kind = row.scope_kind
            if kind in _DECL_SYMBOL_KINDS:
                symbol_name = row.name
                if kind == LIAN_SYMBOL_KIND.IMPORT_STMT:
                    if util.is_available(row.alias):
                        symbol_name = row.alias
                    else:
                        symbol_name = row.name.split(".")[-1]

                if util.is_available(symbol_name):
                    if symbol_name not in symbol_name_to_scope_ids:
                        symbol_name_to_scope_ids[symbol_name] = set()
                    symbol_name_to_scope_ids[symbol_name].add(row.scope_id)

                    if self.options.strict_parse_mode:
                        if row.scope_id in scope_id_to_symbol_info:
                            if symbol_name in scope_id_to_symbol_info[row.scope_id]:
                                previous_decl_id = scope_id_to_symbol_info[row.scope_id][symbol_name]
                                previous_stmt = self.unit_gir.get_stmt_by_id(previous_decl_id)
                                current_stmt = self.unit_gir.get_stmt_by_id(row.stmt_id)
                                util.error_and_quit_with_stmt_info(
                                    self.unit_info.original_path,
                                    current_stmt,
                                    f"Duplicate Definition Error: {symbol_name} already declared in {self.unit_info.original_path}:{int(previous_stmt.start_row+1)}"
                                )

                    if row.scope_id not in scope_id_to_symbol_info:
                        scope_id_to_symbol_info[row.scope_id] = {}
                    scope_id_to_symbol_info[row.scope_id][symbol_name] = row.stmt_id

            if kind in _AVAILABLE_SCOPE_KINDS:
                if row.stmt_id not in scope_id_to_available_scope_ids:
                    scope_id_to_available_scope_ids[row.stmt_id] = set()
                scope_id_to_available_scope_ids[row.stmt_id].add(row.scope_id)

        # 递归处理所有可访问的scope：如果A可以访问B，B可以访问C，那么A也可以访问C
        visited_set = set()
        for scope_id in scope_id_to_available_scope_ids:
            wl = SimpleWorkList().add(scope_id_to_available_scope_ids[scope_id])
            seen = {scope_id}
            while len(wl) != 0:
                tmp_id = wl.pop()
                if tmp_id <= 0 or tmp_id in seen:
                    continue
                seen.add(tmp_id)
                if tmp_id in scope_id_to_available_scope_ids:
                    child_scopes = scope_id_to_available_scope_ids[tmp_id]
                    scope_id_to_available_scope_ids[scope_id] |= child_scopes
                    if tmp_id not in visited_set:
                        for _id in child_scopes:
                            if _id not in seen:
                                wl.add(_id)

            visited_set.add(scope_id)

        for scope_id in scope_id_to_available_scope_ids:
            scope_id_to_available_scope_ids[scope_id].add(scope_id)
        scope_id_to_available_scope_ids[0] = {0}
        self.loader.save_unit_symbol_decl_summary(
            self.unit_id,
            UnitSymbolDeclSummary(
                self.unit_id, symbol_name_to_scope_ids, scope_id_to_symbol_info, scope_id_to_available_scope_ids
            )
        )

    def scan_classes_and_methods(self):
        for method_id in sorted(self.method_stmt_ids):
            stmt_list = []
            stmt = self.unit_gir.get_stmt_by_id(method_id)
            stmt_list.extend(self.unit_gir.get_block_stmt_ids(stmt.parameters))
            stmt_list.extend(self.unit_gir.get_block_stmt_ids(stmt.body))
            self.method_id_to_stmt_ids[method_id] = stmt_list

    def reuse_analysis(self, previous_scope_analysis_results_pack):
        pack = previous_scope_analysis_results_pack # alias
        for key, value in pack.items():
            if hasattr(self, key):
                setattr(self, key, value)
            else:
                if key == "unit_symbol_decl_summary":
                    if value is not None and hasattr(value, "unit_id"):
                        value.unit_id = self.unit_id
                    self.loader.save_unit_symbol_decl_summary(self.unit_id, value)
        if self.scope_space is not None:
            for scope in self.scope_space:
                scope.unit_id = self.unit_id
        return self.save_necessary_info()

    def save_necessary_info(self):
        self.loader.save_unit_id_to_stmt_ids(self.unit_id, self.unit_gir.get_all_stmt_ids())
        self.loader.save_unit_id_to_method_ids(self.unit_id, self.method_stmt_ids)
        self.loader.save_unit_id_to_class_ids(self.unit_id, self.class_stmt_ids)
        self.loader.save_unit_id_to_namespace_ids(self.unit_id, self.namespace_stmt_ids)
        self.loader.save_unit_id_to_variable_ids(self.unit_id, self.variable_ids)
        self.loader.save_unit_id_to_import_stmt_ids(self.unit_id, self.import_stmt_ids)
        self.loader.save_all_class_id_to_members(self.class_id_to_members)
        self.loader.save_stmt_id_to_scope_id(self.stmt_id_to_scope_id_cache)

        for stmt_id in sorted(self.method_id_to_stmt_ids.keys()):
            self.loader.save_method_id_to_stmt_ids(stmt_id, self.method_id_to_stmt_ids[stmt_id])

        for stmt_id in self.method_id_to_method_name:
            self.loader.save_method_id_to_method_name(stmt_id, self.method_id_to_method_name[stmt_id])
        for stmt_id in self.class_id_to_class_name:
            self.loader.save_class_id_to_class_name(stmt_id, self.class_id_to_class_name[stmt_id])
        for stmt_id in self.method_id_to_parameter_ids:
            self.loader.save_method_id_to_parameter_ids(stmt_id, self.method_id_to_parameter_ids[stmt_id])
        for stmt_id in self.class_id_to_class_field_ids:
            self.loader.save_class_id_to_field_ids(stmt_id, self.class_id_to_class_field_ids[stmt_id])
        for stmt_id in self.class_id_to_class_method_ids:
            self.loader.save_class_id_to_method_ids(stmt_id, self.class_id_to_class_method_ids[stmt_id])

        self.loader.save_unit_scope_hierarchy(self.unit_id, self.scope_space)

        return self.loader.get_unit_scope_hierarchy(self.unit_id)
