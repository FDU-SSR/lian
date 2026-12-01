#!/usr/bin/env python3

from lian.config import schema
from lian.util import util
from lian.util.data_model import DataModel
from lian.common_structs import (
    MethodInClass,
    SimplyGroupedMethodTypes,
    SymbolNodeInImportGraph,
    UnitSymbolDeclSummary,
)
from lian.util.loader.base import GeneralLoader, OneToManyMapLoader, UnitLevelLoader


class ScopeHierarchyLoader(UnitLevelLoader):
    pass


class UnitIDToExportSymbolsLoader(UnitLevelLoader):
    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        unit_export_symbol = {}
        for row in item_df:
            node = SymbolNodeInImportGraph(
                scope_id=row.scope_id,
                symbol_type=row.symbol_type,
                symbol_id=row.symbol_id,
                symbol_name=row.symbol_name,
                unit_id=row.unit_id,
            )
            unit_export_symbol[row.symbol_name] = node
        return unit_export_symbol


class ClassIDToMethodInfoLoader(UnitLevelLoader):
    pass


class ClassIDToMembersLoader(UnitLevelLoader):
    def save_all(self, class_id_to_members:dict):
        for class_id in class_id_to_members:
            self.save(class_id, class_id_to_members[class_id])

    def flatten_item_when_saving(self, class_id, item_content):
        results = []
        for field_name in item_content:
            results.append({
                "class_id": class_id,
                "field_name": field_name,
                "field_states": list(item_content[field_name])
            })
        return results

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        field_name_to_states = {}
        for row in item_df:
            field_name_to_states[row.field_name] = set(row.field_states)
        return field_name_to_states


class SymbolNameToScopeIDsLoader(GeneralLoader):
    def query_flattened_item_when_loading(self, unit_id, bundle_data):
        flattened_item = bundle_data.query_index_column_value("unit_id", unit_id)
        return flattened_item

    def flatten_item_when_saving(self, unit_id, symbol_name_to_scope_ids):
        results = []
        for symbol_name in symbol_name_to_scope_ids:
            results.append({
                "unit_id": unit_id,
                "symbol_name": symbol_name,
                "scope_ids": list(symbol_name_to_scope_ids[symbol_name])
            })
        return results

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        symbol_name_to_scope_ids = {}
        for row in item_df:
            symbol_name_to_scope_ids[row.symbol_name] = set(row.scope_ids)
        return symbol_name_to_scope_ids


class ScopeIDToSymbolInfoLoader(GeneralLoader):
    def query_flattened_item_when_loading(self, unit_id, bundle_data):
        flattened_item = bundle_data.query_index_column_value("unit_id", unit_id)
        return flattened_item

    def flatten_item_when_saving(self, unit_id, scope_id_to_symbol_info):
        results = []
        for scope_id in scope_id_to_symbol_info:
            symbol_names = []
            symbol_stmt_ids = []
            value = scope_id_to_symbol_info[scope_id]
            for name in sorted(value.keys()):
                symbol_names.append(name)
                symbol_stmt_ids.append(value[name])

            results.append({
                "unit_id": unit_id,
                "scope_id": scope_id,
                "symbol_names": symbol_names,
                "symbol_stmt_ids": symbol_stmt_ids
            })

        return results

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        scope_id_to_symbol_info = {}
        for row in item_df:
            results = {}
            for index, name in enumerate(row.symbol_names):
                results[name] = row.symbol_stmt_ids[index]
            scope_id_to_symbol_info[row.scope_id] = results
        return scope_id_to_symbol_info


class ScopeIDToAvailableScopeIDsLoader(GeneralLoader):
    def query_flattened_item_when_loading(self, unit_id, bundle_data):
        flattened_item = bundle_data.query_index_column_value("unit_id", unit_id)
        return flattened_item

    def flatten_item_when_saving(self, unit_id, scope_id_to_available_scope_ids):
        results = []
        for scope_id in scope_id_to_available_scope_ids:
            results.append({
                "unit_id": unit_id,
                "scope_id": scope_id,
                "available_scope_ids": list(scope_id_to_available_scope_ids[scope_id])
            })
        return results

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        scope_id_to_available_scope_ids = {}
        for row in item_df:
            scope_id_to_available_scope_ids[row.scope_id] = set(row.available_scope_ids)
        return scope_id_to_available_scope_ids


class UnitSymbolDeclSummaryLoader:
    def __init__(self, symbol_name_to_scope_ids_loader, scope_id_to_symbol_info_loader, scope_id_to_available_scope_ids_loader):
        self.symbol_name_to_scope_ids_loader = symbol_name_to_scope_ids_loader
        self.scope_id_to_symbol_info_loader = scope_id_to_symbol_info_loader
        self.scope_id_to_available_scope_ids_loader = scope_id_to_available_scope_ids_loader

    def get(self, unit_id):
        return UnitSymbolDeclSummary(
            unit_id,
            self.symbol_name_to_scope_ids_loader.get_item_by_id(unit_id),
            self.scope_id_to_symbol_info_loader.get_item_by_id(unit_id),
            self.scope_id_to_available_scope_ids_loader.get_item_by_id(unit_id)
        )

    def save(self, unit_id, summary: UnitSymbolDeclSummary):
        self.symbol_name_to_scope_ids_loader.save(unit_id, summary.symbol_name_to_scope_ids)
        self.scope_id_to_symbol_info_loader.save(unit_id, summary.scope_id_to_symbol_info)
        self.scope_id_to_available_scope_ids_loader.save(unit_id, summary.scope_id_to_available_scope_ids)

    def export(self):
        self.symbol_name_to_scope_ids_loader.export()
        self.scope_id_to_symbol_info_loader.export()
        self.scope_id_to_available_scope_ids_loader.export()


class StmtIDToScopeIDLoader:
    def __init__(self, path):
        self.stmt_id_to_scope_id = {}
        self.path = path
        self._dirty = False

    def save(self, stmt_id_to_scope_id):
        if len(stmt_id_to_scope_id) == 0:
            return
        self.stmt_id_to_scope_id.update(stmt_id_to_scope_id)
        self._dirty = True

    def get(self, stmt_id):
        return self.stmt_id_to_scope_id.get(stmt_id, -1)

    def export(self):
        if not self._dirty or len(self.stmt_id_to_scope_id) == 0:
            return
        DataModel({
            schema.stmt_id_to_scope_id_schema[0]: list(self.stmt_id_to_scope_id.keys()),
            schema.stmt_id_to_scope_id_schema[1]: list(self.stmt_id_to_scope_id.values()),
        }).save(self.path)
        self._dirty = False

    def restore(self):
        df = DataModel().load(self.path)
        for row in df:
            stmt_id = row.stmt_id
            scope_id = row.scope_id
            self.stmt_id_to_scope_id[stmt_id] = scope_id
        self._dirty = False


class SymbolNameToDeclIDsLoader(GeneralLoader):
    def query_flattened_item_when_loading(self, unit_id, bundle_data):
        flattened_item = bundle_data.query_index_column_value("unit_id", unit_id)
        return flattened_item

    def flatten_item_when_saving(self, unit_id, symbol_name_to_decl_ids):
        results = []
        for symbol_name in symbol_name_to_decl_ids:
            results.append({
                "unit_id": unit_id,
                "symbol_name": symbol_name,
                "decl_ids": list(symbol_name_to_decl_ids[symbol_name])
            })
        return results

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        symbol_name_to_scope_ids = {}
        for row in item_df:
            symbol_name_to_scope_ids[row.symbol_name] = set(row.decl_ids)
        return symbol_name_to_scope_ids


class CallStmtIDToCallFormatInfoLoader:
    def __init__(self, path):
        self.call_stmt_id_to_call_format_info = {}
        self.path = path
        self._dirty = False

    def get_map_call_stmt_id_to_call_format_info(self):
        return self.call_stmt_id_to_call_format_info

    def save(self, call_stmt_id, call_format_info):
        self.call_stmt_id_to_call_format_info[call_stmt_id] = call_format_info
        self._dirty = True

    def get(self, call_stmt_id):
        return self.call_stmt_id_to_call_format_info.get(call_stmt_id, None)

    def export(self):
        if not self._dirty or len(self.call_stmt_id_to_call_format_info) == 0:
            return

        results = []
        for (stmt_id, call_format_info) in self.call_stmt_id_to_call_format_info.items():
            results.append(call_format_info)
        DataModel(results).save(self.path)
        self._dirty = False

    def restore(self):
        df = DataModel().load(self.path)
        for row in df:
            self.call_stmt_id_to_call_format_info[row.stmt_id] = row
        self._dirty = False


class MethodIDToMethodDeclFormatLoader:
    def __init__(self, path):
        self.method_id_to_method_decl_format = {}
        self.path = path
        self._dirty = False

    def save(self, method_id, method_decl_format):
        self.method_id_to_method_decl_format[method_id] = method_decl_format
        self._dirty = True

    def get(self, method_id):
        return self.method_id_to_method_decl_format.get(method_id, None)

    def export(self):
        if not self._dirty or len(self.method_id_to_method_decl_format) == 0:
            return

        results = []
        for (method_id, method_decl_format) in self.method_id_to_method_decl_format.items():
            results.append(method_decl_format)
        DataModel(results).save(self.path)
        self._dirty = False

    def restore(self):
        df = DataModel().load(self.path)
        for row in df:
            self.method_id_to_method_decl_format[row.method_id] = row
        self._dirty = False


class UnitIDToStmtIDLoader:
    def __init__(self, path):
        self.unit_id_to_stmt_ids = {}
        self.stmt_id_to_unit_id = {}
        self.path = path
        self._dirty = False

    def save(self, unit_id, all_ids):
        if len(all_ids) == 0:
            return

        self.unit_id_to_stmt_ids[unit_id] = all_ids
        for stmt_id in all_ids:
            self.stmt_id_to_unit_id[stmt_id] = unit_id
        self._dirty = True

    def get(self, stmt_id):
        return self.stmt_id_to_unit_id.get(stmt_id, -1)

    def convert_one_to_many(self, unit_id):
        return self.unit_id_to_stmt_ids.get(unit_id, [])

    def get_all_stmt_ids(self):
        return self.stmt_id_to_unit_id.keys()

    def get_all_unit_ids(self):
        return self.unit_id_to_stmt_ids.keys()

    def export(self):
        if not self._dirty or len(self.unit_id_to_stmt_ids) == 0:
            return

        results = []
        for (unit_id, stmt_ids) in self.unit_id_to_stmt_ids.items():
            results.append([unit_id, min(stmt_ids), max(stmt_ids)])
        DataModel(results, columns = schema.unit_id_to_stmt_id_schema).save(self.path)
        self._dirty = False

    def restore(self):
        df = DataModel().load(self.path)
        for row in df:
            unit_id = row.unit_id
            min_stmt_id = row.min_stmt_id
            max_stmt_id = row.max_stmt_id
            stmt_ids = range(min_stmt_id, max_stmt_id + 1)
            self.unit_id_to_stmt_ids[unit_id] = stmt_ids
            for stmt_id in stmt_ids:
                self.stmt_id_to_unit_id[stmt_id] = unit_id
        self._dirty = False


class UnitIDToMethodIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.unit_id_to_method_id_schema)

    def is_method_decl(self, stmt_id):
        return stmt_id in self.many_to_one

    def add_method_id_to_unit_id(self, method_id, unit_id):
        if unit_id in self.one_to_many:
            self.one_to_many[unit_id].append(method_id)
        else:
            self.one_to_many[unit_id] = [method_id]

        self.many_to_one[method_id] = unit_id
        self._dirty = True


class ClassIdToNameLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.class_id_to_class_name_schema)

    def save(self, class_name, class_id):
        if class_name not in self.one_to_many:
            self.one_to_many[class_name] = set()
        self.one_to_many[class_name].add(class_id)
        self.many_to_one[class_id] = class_name
        self._dirty = True


class MethodIDToMethodNameLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.method_id_to_method_name_schema)

    def save(self, method_name, method_id):
        if method_name not in self.one_to_many:
            self.one_to_many[method_name] = set()
        self.one_to_many[method_name].add(method_id)
        self.many_to_one[method_id] = method_name
        self._dirty = True


class UnitIDToClassIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.unit_id_to_class_id_schema)

    def is_class_decl(self, stmt_id):
        return stmt_id in self.many_to_one


class ClassIDToStmtIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.class_id_to_stmt_id_schema)


class MethodIDToStmtIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.method_id_to_stmt_id_schema)


class UnitIDToNamespaceIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.unit_id_to_namespace_id_schema)

    def is_namespace_decl(self, stmt_id):
        return stmt_id in self.many_to_one


class UnitIDToVariableIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.unit_id_to_variable_ids_schema)

    def is_variable_decl(self, stmt_id):
        return stmt_id in self.many_to_one


class UnitIDToImportStmtIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.unit_id_to_import_stmt_id_schema)

    def is_import_stmt(self, stmt_id):
        return stmt_id in self.many_to_one


class MethodIDToParameterIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.method_id_to_parameter_id_schema)

    def is_parameter_decl(self, stmt_id):
        return stmt_id in self.many_to_one

    def is_parameter_decl_of_method(self, stmt_id, method_id):
        parameters = self.convert_one_to_many(method_id)
        return stmt_id in parameters


class ClassIDToMethodIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.class_id_to_method_id_schema)

    def is_method_decl(self, stmt_id):
        return stmt_id in self.many_to_one

    def is_method_decl_of_class(self, stmt_id, class_id):
        methods = self.convert_one_to_many(class_id)
        return stmt_id in methods


class ClassIDToFieldIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.class_id_to_field_id_schema)

    def is_field_decl(self, stmt_id):
        return stmt_id in self.many_to_one

    def is_field_decl_of_class(self, stmt_id, class_id):
        fields = self.convert_one_to_many(class_id)
        return stmt_id in fields


class ClassIDToMethodsLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.class_id_to_methods_schema)

    def save(self, class_id, methods):
        if len(methods) == 0:
            return

        if not isinstance(methods, list):
            return

        self.one_to_many[class_id] = methods
        for each_method in methods:
            self.many_to_one[each_method.stmt_id] = class_id
        self._dirty = True

    def is_method_decl_of_class(self, method_stmt_id, class_id):
        if method_stmt_id in self.many_to_one:
            return self.many_to_one[method_stmt_id] == class_id
        return False

    def export(self):
        if not self._dirty or len(self.one_to_many) == 0:
            return

        results = []
        for (class_id, methods) in self.one_to_many.items():
            for each_method in methods:
                results.append([
                    each_method.unit_id, each_method.class_id, each_method.name, each_method.stmt_id
                ])
        DataModel(results, columns = schema.class_id_to_methods_schema).save(self.path)
        self._dirty = False

    def restore(self):
        df = DataModel().load(self.path)
        for row in df:
            unit_id, class_id, method_name, method_stmt_id = row.raw_data()
            method = MethodInClass(
                unit_id, class_id, method_name, method_stmt_id
            )
            self.many_to_one[method_stmt_id] = class_id
            if class_id not in self.one_to_many:
                self.one_to_many[class_id] = []
            self.one_to_many[class_id].append(method)
        self._dirty = False


class ExternalSymbolIDCollectionLoader:
    def __init__(self, path):
        self.path = path
        self.method_id_to_external_symbol_id_collection = {}

    def save_external_symbol_id_collection(self, method_id, external_symbol_id_collection):
        results = set()
        if isinstance(external_symbol_id_collection, dict):
            for symbol_name, symbol_id in external_symbol_id_collection.items():
                results.add(symbol_id)
        elif isinstance(external_symbol_id_collection, list):
            results = set(external_symbol_id_collection)
        else:
            results = external_symbol_id_collection
        self.method_id_to_external_symbol_id_collection[method_id] = results

    def get_external_symbol_id_collection(self, method_id):
        return self.method_id_to_external_symbol_id_collection.get(method_id, {})

    def export(self):
        if len(self.method_id_to_external_symbol_id_collection) == 0:
            return
        results = []
        for (method_id, external_symbol_id_collection) in self.method_id_to_external_symbol_id_collection.items():
            results.append({
                'method_id': method_id,
                'external_symbol_id_collection': external_symbol_id_collection
            })
        DataModel(results).save(self.path)

    def restore(self):
        df = DataModel().load(self.path)
        for row in df:
            self.method_id_to_external_symbol_id_collection[row.method_id] = row.external_symbol_id_collection


class EntryPointsLoader:
    def __init__(self, path):
        self.path = path
        self.entry_points = set()

    def save(self, entry_points):
        self.entry_points |= set(entry_points)

    def get_entry_points(self):
        return self.entry_points

    def export(self):
        if len(self.entry_points) == 0:
            return
        DataModel([{
            'entry_points': list(self.entry_points)
        }]).save(self.path)

    def restore(self):
        df = DataModel().load(self.path)
        row = df.access(0)
        data = row.raw_data()
        self.entry_points = set(data[0])


class GroupedMethodsLoader:
    def __init__(self, path):
        self.path = path
        self.grouped_methods = None

    def save(self, grouped_methods):
        self.grouped_methods = grouped_methods

    def get(self):
        return self.grouped_methods

    def export(self):
        if util.is_empty(self.grouped_methods):
            return
        DataModel([self.grouped_methods.to_dict()]).save(self.path)

    def restore(self):
        df = DataModel().load(self.path)
        if len(df) == 0:
            return
        data = df.access(0)
        self.grouped_methods = SimplyGroupedMethodTypes(
            data.no_callees,
            data.only_direct_callees,
            data.mixed_direct_callees,
            data.only_dynamic_callees,
            data.containing_dynamic_callees,
            data.containing_error_callees
        )
