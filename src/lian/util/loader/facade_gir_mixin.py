#!/usr/bin/env python3

from lian.config.constants import GIR_COLUMNS_TO_BE_ADDED, LIAN_INTERNAL
from lian.util import util
from lian.util.data_model import DataModel
from lian.util.gir_block import GIRBlockViewer
from lian.common_structs import MethodDeclParameters, Parameter, UnitSymbolDeclSummary


class LoaderGIRAndIndexMixin:
    def get_method_header(self, method_id):
        if method_id <= 0:
            return (None, None)

        if self.method_header_cache.contain(method_id):
            return self.method_header_cache.get(method_id)

        unit_id = self._unit_id_to_method_id_loader.convert_many_to_one(method_id)
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        if util.is_empty(unit_gir):
            return (None, None)
        method_decl_stmt = unit_gir.query_index_column_value_first("stmt_id", method_id)
        method_parameters = unit_gir.read_block(method_decl_stmt.parameters)
        result = (method_decl_stmt, method_parameters)
        self.method_header_cache.put(method_id, result)
        return result

    def get_method_decl_parameters(self, method_id):
        _, parameters_block = self.get_method_header(method_id)
        if not parameters_block:
            return MethodDeclParameters()

        cached_item = self._method_decl_parameters_cache.get(method_id)
        if cached_item is not None and cached_item[0] is parameters_block:
            return cached_item[1].copy()

        result = MethodDeclParameters()
        counter = 0
        for row in parameters_block:
            if row.operation != "parameter_decl":
                continue

            parameter = Parameter(
                method_id=method_id,
                position=counter,
                name=row.name,
                symbol_id=row.stmt_id,
            )
            is_attr = not util.isna(row.attrs)
            result.all_parameters.add(parameter)
            if is_attr and LIAN_INTERNAL.PACKED_NAMED_PARAMETER in row.attrs:
                result.packed_named_parameter = parameter
            elif is_attr and LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER in row.attrs:
                result.packed_positional_parameter = parameter
            else:
                result.positional_parameters.append(parameter)

            counter += 1

        self._method_decl_parameters_cache.put(
            method_id, (parameters_block, result)
        )
        return result.copy()

    def _load_method_body_by_header(self, method_id, method_decl_stmt):
        if util.is_empty(method_decl_stmt):
            return None

        if self.method_body_cache.contain(method_id):
            return self.method_body_cache.get(method_id)

        unit_id = self.convert_method_id_to_unit_id(method_id)
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        method_body = unit_gir.read_block(method_decl_stmt.body)
        self.method_body_cache.put(method_id, method_body)
        return method_body

    def get_method_body(self, method_id):
        method_decl_stmt, _ = self.get_method_header(method_id)
        return self._load_method_body_by_header(method_id, method_decl_stmt)

    def get_splitted_method_gir(self, method_id):
        method_decl_stmt, method_parameters = self.get_method_header(method_id)
        method_body = self._load_method_body_by_header(method_id, method_decl_stmt)
        return (method_decl_stmt, method_parameters, method_body)

    def get_method_gir_viewer(self, method_id):
        if self._method_gir_viewer_cache.contain(method_id):
            return self._method_gir_viewer_cache.get(method_id)
        _, parameter_decls, method_body = self.get_splitted_method_gir(method_id)
        viewer = GIRBlockViewer.from_parts(parameter_decls, method_body)
        self._method_gir_viewer_cache.put(method_id, viewer)
        return viewer

    def _get_whole_method_gir(self, method_id):
        if method_id <= 0:
            return None

        unit_id = self._unit_id_to_method_id_loader.convert_many_to_one(method_id)
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        if util.is_empty(unit_gir):
            return None
        method_decl_stmt = unit_gir.query_index_column_value_first("stmt_id", method_id)
        max_id = unit_gir.boundary_of_multi_blocks([method_decl_stmt.parameters, method_decl_stmt.body])
        if max_id <= 0:
            return None
        method_whole_gir = unit_gir.slice(method_decl_stmt.get_index(), max_id + 1)
        return method_whole_gir

    def _clone_method_gir(self, unit_id, method_id, method_gir, new_name):
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        unit_gir_to_dict = unit_gir.convert_to_dict_list()
        start_stmt_id = self.get_max_gir_id()
        interval = start_stmt_id - method_id

        new_method_gir = []
        for stmt in method_gir:
            stmt_to_dict = stmt.copy().to_dict()
            for column in GIR_COLUMNS_TO_BE_ADDED:
                if column in stmt_to_dict:
                    if isinstance(stmt_to_dict[column], (int, float)) and (stmt_to_dict[column] > 0):
                        stmt_to_dict[column] += interval
            new_method_gir.append(stmt_to_dict)

        self._gir_loader.remove_unit_id(unit_id)
        new_method_gir[0]["name"] = new_name
        unit_gir_to_dict.extend(new_method_gir)

        self.save_max_gir_id(start_stmt_id + len(new_method_gir))
        self._gir_loader.save(unit_id, unit_gir_to_dict)
        self._method_gir_viewer_cache.clean()

        return start_stmt_id

    def clone_method_in_strict_mode(self, method_id, new_name):
        unit_id = self.convert_method_id_to_unit_id(method_id)
        method_gir = self._get_whole_method_gir(method_id)
        if len(method_gir) == 0:
            return -1
        new_method_id = self._clone_method_gir(unit_id, method_id, method_gir, new_name)
        self.add_method_id_to_unit_id(new_method_id, unit_id)
        #self._clone_method_symbol_state_space_p1(method_id, stmt_ids, new_method_id)
        return new_method_id

    def get_stmt_gir(self, stmt_id):
        if stmt_id <= 0:
            return None

        if self.stmt_gir_cache.contain(stmt_id):
            return self.stmt_gir_cache.get(stmt_id)

        unit_id = self.convert_stmt_id_to_unit_id(stmt_id)
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        stmt_gir = unit_gir.query_index_column_value_first("stmt_id", stmt_id)
        self.stmt_gir_cache.put(stmt_id, stmt_gir)
        return stmt_gir

    def get_module_symbol_table(self):
        return self._module_symbols_loader.get_module_symbol_table()

    def save_module_symbols(self, module_symbol_results):
        return self._module_symbols_loader.save(module_symbol_results)

    def get_all_module_ids(self):
        return self._module_symbols_loader.get_all_module_ids()

    def get_all_unit_info(self):
        return self._module_symbols_loader.get_all_unit_info()

    def get_all_unit_ids(self):
        return self._module_symbols_loader.get_all_unit_ids()

    def convert_module_id_to_module_info(self, module_id):
        return self._module_symbols_loader.convert_module_id_to_module_info(module_id)

    def convert_unit_id_to_unit_path(self, unit_id):
        return self._module_symbols_loader.convert_unit_id_to_unit_path(unit_id)

    def convert_unit_path_to_unit_id(self, unit_path):
        return self._module_symbols_loader.convert_unit_path_to_unit_id(unit_path)

    def is_module_id(self, module_id):
        return self._module_symbols_loader.is_module_id(module_id)

    def is_unit_id(self, unit_id):
        return self._module_symbols_loader.is_unit_id(unit_id)

    def is_module_dir_id(self, module_dir_id):
        return self._module_symbols_loader.is_module_dir_id(module_dir_id)

    def convert_unit_id_to_lang_name(self, unit_id):
        return self._module_symbols_loader.convert_unit_id_to_unit_lang_name(unit_id)

    def convert_module_id_to_child_ids(self, module_id):
        return self._module_symbols_loader.convert_module_id_to_child_ids(module_id)

    def get_unit_gir(self, unit_id):
        return self._gir_loader.get_item_by_id(unit_id)

    def save_unit_gir(self, unit_id, unit_gir):
        self._gir_loader.save(unit_id, unit_gir)

    def export_gir(self):
        return self._gir_loader.export()

    def get_unit_scope_hierarchy(self, unit_id) -> DataModel:
        return self._scope_hierarchy_loader.get_item_by_id(unit_id)

    def save_unit_scope_hierarchy(self, unit_id, scope_hierarchy):
        return self._scope_hierarchy_loader.save(unit_id, scope_hierarchy)

    def get_all_scope_hierarchy(self):
        return self._scope_hierarchy_loader.get_all()

    def export_scope_hierarchy(self):
        return self._scope_hierarchy_loader.export()

    def get_unit_export_symbols(self, unit_id) -> DataModel:
        return self._unit_id_to_export_symbols_loader.get_item_by_id(unit_id)

    def save_unit_export_symbols(self, unit_id, export_symbols):
        return self._unit_id_to_export_symbols_loader.save(unit_id, export_symbols)

    def get_methods_in_class(self, class_id):
        return self._class_id_to_methods_loader.convert_one_to_many(class_id)

    def save_methods_in_class(self, class_id, methods):
        return self._class_id_to_methods_loader.save(class_id, methods)

    def convert_stmt_id_to_call_stmt_format(self, stmt_id):
        return self._call_stmt_id_to_call_format_info_loader.get(stmt_id)

    def save_stmt_id_to_call_stmt_format(self, stmt_id, call_format_info):
        return self._call_stmt_id_to_call_format_info_loader.save(stmt_id, call_format_info)

    def get_map_call_stmt_id_to_call_format_info(self):
        return self._call_stmt_id_to_call_format_info_loader.get_map_call_stmt_id_to_call_format_info()

    def convert_method_id_to_method_decl_format(self, method_id):
        return self._method_id_to_method_decl_format_loader.get(method_id)

    def save_method_id_to_method_decl_format(self, method_id, method_decl_format):
        return self._method_id_to_method_decl_format_loader.save(method_id, method_decl_format)

    def convert_unit_id_to_stmt_ids(self, unit_id):
        return self._unit_id_to_stmt_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_stmt_ids(self, unit_id, stmt_ids):
        return self._unit_id_to_stmt_id_loader.save(unit_id, stmt_ids)

    def convert_stmt_id_to_unit_id(self, stmt_id):
        return self._unit_id_to_stmt_id_loader.get(stmt_id)

    def get_all_stmt_ids(self):
        return self._unit_id_to_stmt_id_loader.get_all_stmt_ids()

    def save_method_external_symbol_id_collection(self, method_id, external_symbol_id_collection):
        self._external_symbol_id_collection_loader.save_external_symbol_id_collection(method_id, external_symbol_id_collection)

    def get_method_external_symbol_id_collection(self, method_id):
        return self._external_symbol_id_collection_loader.get_external_symbol_id_collection(method_id)

    def convert_unit_id_to_variable_ids(self, unit_id):
        return self._unit_id_to_variable_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_variable_ids(self, unit_id, variable_ids):
        return self._unit_id_to_variable_id_loader.save(unit_id, variable_ids)

    def convert_variable_id_to_unit_id(self, variable_id):
        return self._unit_id_to_variable_id_loader.convert_many_to_one(variable_id)

    def get_all_variable_ids(self):
        return self._unit_id_to_variable_id_loader.get_all_items_in_many()

    def is_variable_decl(self, variable_id):
        return self._unit_id_to_variable_id_loader.is_variable_decl(variable_id)

    def convert_unit_id_to_import_stmt_ids(self, unit_id):
        return self._unit_id_to_import_stmt_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_import_stmt_ids(self, unit_id, import_stmt_ids):
        return self._unit_id_to_import_stmt_id_loader.save(unit_id, import_stmt_ids)

    def convert_import_stmt_id_to_unit_id(self, import_stmt_id):
        return self._unit_id_to_import_stmt_id_loader.convert_many_to_one(import_stmt_id)

    def get_all_import_stmt_ids(self):
        return self._unit_id_to_import_stmt_id_loader.get_all_items_in_many()

    def is_import_stmt(self, import_stmt_id):
        return self._unit_id_to_import_stmt_id_loader.is_import_stmt(import_stmt_id)

    def convert_method_id_to_parameter_ids(self, method_id):
        return self._method_id_to_parameter_id_loader.convert_one_to_many(method_id)

    def convert_parameter_id_to_method_id(self, parameter_id):
        return self._method_id_to_parameter_id_loader.convert_many_to_one(parameter_id)

    def save_method_id_to_parameter_ids(self, method_id, parameter_ids):
        return self._method_id_to_parameter_id_loader.save(method_id, parameter_ids)

    def is_parameter_decl(self, parameter_id):
        return self._method_id_to_parameter_id_loader.is_parameter_decl(parameter_id)

    def is_parameter_decl_of_method(self, method_id, parameter_id):
        return self._method_id_to_parameter_id_loader.is_parameter_decl_of_method(method_id, parameter_id)

    def convert_class_id_to_method_ids(self, class_id):
        return self._class_id_to_method_id_loader.convert_one_to_many(class_id)

    def save_class_id_to_method_ids(self, class_id, method_ids):
        return self._class_id_to_method_id_loader.save(class_id, method_ids)

    def convert_method_id_to_class_id(self, method_id):
        return self._class_id_to_method_id_loader.convert_many_to_one(method_id)

    def is_method_decl_of_class(self, class_id, method_id):
        return self._class_id_to_method_id_loader.is_method_decl_of_class(class_id, method_id)

    def save_class_id_to_members(self, class_id, class_members):
        return self._class_id_to_members_loader.save(class_id, class_members)

    def save_all_class_id_to_members(self, class_id_to_members):
        return self._class_id_to_members_loader.save_all(class_id_to_members)

    def convert_class_id_to_members(self, class_id, create_if_not_exists = False):
        class_members: DataModel = self._class_id_to_members_loader.get_item_by_id(class_id)
        nil_members = {}
        if util.is_empty(class_members):
            if create_if_not_exists:
                self.save_class_id_to_members(class_id, nil_members)
            return nil_members

        # class_members_df = class_members.get_data()
        if util.is_available(class_members):
            return class_members
        return nil_members

    def get_map_class_id_to_members(self):
        return self._class_id_to_members_loader.get_all()

    def convert_class_id_to_field_ids(self, class_id):
        return self._class_id_to_field_id_loader.convert_one_to_many(class_id)

    def save_class_id_to_field_ids(self, class_id, field_ids):
        return self._class_id_to_field_id_loader.save(class_id, field_ids)

    def convert_field_id_to_class_id(self, field_id):
        return self._class_id_to_field_id_loader.convert_many_to_one(field_id)

    def is_field_decl(self, field_id):
        return self._class_id_to_field_id_loader.is_field_decl(field_id)

    def is_field_decl_of_class(self, field_id, class_id):
        return self._class_id_to_field_id_loader.is_field_decl_of_class(field_id, class_id)

    def convert_unit_id_to_method_ids(self, unit_id):
        return self._unit_id_to_method_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_method_ids(self, unit_id, method_ids):
        return self._unit_id_to_method_id_loader.save(unit_id, method_ids)

    def convert_method_id_to_unit_id(self, method_id):
        return self._unit_id_to_method_id_loader.convert_many_to_one(method_id)

    def add_method_id_to_unit_id(self, method_id, unit_id):
        return self._unit_id_to_method_id_loader.add_method_id_to_unit_id(method_id, unit_id)

    def get_all_method_ids(self):
        return self._unit_id_to_method_id_loader.get_all_items_in_many()

    def is_method_decl(self, method_id):
        return self._unit_id_to_method_id_loader.is_method_decl(method_id)

    def convert_unit_id_to_class_ids(self, unit_id):
        return self._unit_id_to_class_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_class_ids(self, unit_id, class_ids):
        return self._unit_id_to_class_id_loader.save(unit_id, class_ids)

    def convert_class_id_to_unit_id(self, class_id):
        return self._unit_id_to_class_id_loader.convert_many_to_one(class_id)

    def get_all_class_ids(self):
        return self._unit_id_to_class_id_loader.get_all_items_in_many()

    def is_class_decl(self, class_id):
        return self._unit_id_to_class_id_loader.is_class_decl(class_id)

    def save_class_id_to_stmt_ids(self, class_id, stmt_ids):
        return self._class_id_to_stmt_id_loader.save(class_id, stmt_ids)

    def convert_class_id_to_stmt_ids(self, class_id):
        return self._class_id_to_stmt_id_loader.convert_one_to_many(class_id)

    def convert_stmt_id_to_class_id(self, stmt_id):
        return self._class_id_to_stmt_id_loader.convert_many_to_one(stmt_id)

    def save_method_id_to_stmt_ids(self, method_id, stmt_ids):
        return self._method_id_to_stmt_id_loader.save(method_id, stmt_ids)

    def convert_method_id_to_stmt_ids(self, method_id):
        return self._method_id_to_stmt_id_loader.convert_one_to_many(method_id)

    def convert_stmt_id_to_method_id(self, stmt_id):
        return self._method_id_to_stmt_id_loader.convert_many_to_one(stmt_id)

    def convert_unit_id_to_namespace_ids(self, unit_id):
        return self._unit_id_to_namespace_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_namespace_ids(self, unit_id, namespace_ids):
        return self._unit_id_to_namespace_id_loader.save(unit_id, namespace_ids)

    def convert_namespace_id_to_unit_id(self, namespace_id):
        return self._unit_id_to_namespace_id_loader.convert_many_to_one(namespace_id)

    def get_all_namespace_ids(self):
        return self._unit_id_to_namespace_id_loader.get_all_items_in_many()

    def is_namespace_decl(self, namespace_id):
        return self._unit_id_to_namespace_id_loader.is_namespace_decl(namespace_id)

    def convert_class_id_to_class_name(self, class_id):
        return self._class_id_to_class_name_loader.convert_many_to_one(class_id)

    def convert_class_name_to_class_ids(self, class_name):
        return self._class_id_to_class_name_loader.convert_one_to_many(class_name)

    def save_class_id_to_class_name(self, class_id, class_name):
        return self._class_id_to_class_name_loader.save(class_name, class_id)

    def convert_method_id_to_method_name(self, method_id):
        return self._method_id_to_method_name_loader.convert_many_to_one(method_id)

    def convert_method_name_to_method_ids(self, method_name):
        return self._method_id_to_method_name_loader.convert_one_to_many(method_name)

    def save_method_id_to_method_name(self, method_id, method_name):
        return self._method_id_to_method_name_loader.save(method_name, method_id)

    def save_unit_symbol_decl_summary(self, unit_id, summary):
        return self._unit_symbol_decl_summary_loader.save(unit_id, summary)

    def get_unit_symbol_decl_summary(self, unit_id) -> UnitSymbolDeclSummary:
        return self._unit_symbol_decl_summary_loader.get(unit_id)

    def save_max_gir_id(self, max_gir_id):
        return self._unique_symbol_id_assigner_loader.save_max_gir_id(max_gir_id)

    def get_max_gir_id(self):
        return self._unique_symbol_id_assigner_loader.get_max_gir_id()

    def is_greater_than_max_gir_id(self, symbol_id):
        return self._unique_symbol_id_assigner_loader.is_greater_than_max_gir_id(symbol_id)

    def assign_new_unique_positive_id(self):
        return self._unique_symbol_id_assigner_loader.assign_new_unique_positive_id()

    def assign_new_unique_negative_id(self):
        return self._unique_symbol_id_assigner_loader.assign_new_unique_negative_id()

    def save_stmt_id_to_scope_id(self, stmt_id_to_scope_id_cache):
        return self._stmt_id_to_scope_id_loader.save(stmt_id_to_scope_id_cache)

    def _convert_id_to_scope(self, scope_id):
        """返回指定id对应的scope"""
        if scope_id <= 0:
            return None
        if self.stmt_scope_cache.contain(scope_id):
            return self.stmt_scope_cache.get(scope_id)
        unit_id = self.convert_stmt_id_to_unit_id(scope_id)
        if unit_id < 0: return None # 可能的，比如import的fake节点的symbol_id是虚构的
        scope_data = self.get_unit_scope_hierarchy(unit_id)
        stmt_scope = scope_data.query_index_column_value_first("stmt_id", scope_id)
        self.stmt_scope_cache.put(scope_id, stmt_scope)
        return stmt_scope

    def convert_stmt_id_to_scope_id(self, stmt_id):
        scope_id = self._stmt_id_to_scope_id_loader.get(stmt_id)
        if scope_id == -1:
            # 可能自己就是scope
            self_scope = self._convert_id_to_scope(stmt_id)
            if self_scope:
                scope_id = self_scope.scope_id
        return scope_id

    def save_unit_symbol_name_to_decl_ids(self, unit_id, symbol_name_to_decl_ids):
        return self._symbol_name_to_decl_ids_loader.save(unit_id, symbol_name_to_decl_ids)

    def get_unit_symbol_name_to_decl_ids(self, unit_id):
        return self._symbol_name_to_decl_ids_loader.get_item_by_id(unit_id)

    def save_entry_points(self, entry_points):
        return self._entry_points_loader.save(entry_points)

    def get_entry_points(self):
        return self._entry_points_loader.get_entry_points()

    def export_entry_points(self):
        return self._entry_points_loader.export()

    def get_method_cfg(self, method_id):
        return self._cfg_loader.get_item_by_id(method_id)

    def save_method_cfg(self, method_id, cfg):
        return self._cfg_loader.save(method_id, cfg)
