#!/usr/bin/env python3

import json
import os

from lian.config import config, schema
from lian.config.constants import LIAN_SYMBOL_KIND
from lian.util import util
from lian.util.data_model import DataModel
from lian.common_structs import (
    MethodInClass,
    SimplyGroupedMethodTypes,
    SymbolNodeInImportGraph,
    UnitSymbolDeclSummary,
)
from lian.util.loader.base import GeneralLoader, OneToManyMapLoader, UnitLevelLoader, _iter_loader_columns


class ModuleSymbolsLoader:
    """
    This loader is used to manage module information, including directories and files.
    """
    def __init__(self, options, path):
        self.options = options
        self.path = path
        self.module_symbol_table = None
        self._dirty = False
        #self.cache = util.LRUCache(capacity = config.TMP_UNIT_INFO_CACHE_CAPABILITY)
        self.init_self()

    def init_self(self):
        self.module_id_to_module_info = {}
        self.unit_id_to_lang = {}
        self.module_name_to_module_ids = {}
        self.module_id_to_children_ids = {}
        self.module_unit_ids = set()
        self.all_module_ids = set()
        self.module_dir_ids = set()
        self.unit_path_to_id = {}
        self.unit_id_to_path = {}

    def save(self, module_symbol_results):
        self.module_symbol_table = DataModel(module_symbol_results)
        self._dirty = True
        self._do_cache()

    def restore(self):
        self.module_symbol_table = DataModel().load(self.path)
        self._dirty = False
        self._do_cache()

    def _do_cache(self):
        assert self.module_symbol_table is not None

        self.init_self()

        for row in self.module_symbol_table:
            module_id = row.module_id

            if row.symbol_type == LIAN_SYMBOL_KIND.UNIT_SYMBOL:
                self.module_unit_ids.add(module_id)

            # cache all module ids
            self.all_module_ids.add(module_id)

            # cache all lines
            self.module_id_to_module_info[module_id] = row

            # cache module_name_to_module_ids
            if row.symbol_name not in self.module_name_to_module_ids:
                self.module_name_to_module_ids[row.symbol_name] = set()
            self.module_name_to_module_ids[row.symbol_name].add(module_id)

            # cache unit_id_to_lang
            if util.is_available(row.lang):
                self.unit_id_to_lang[module_id] = row.lang

            # cache module_id_to_children_ids
            if row.parent_module_id not in self.module_id_to_children_ids:
                self.module_id_to_children_ids[row.parent_module_id] = set()
            self.module_id_to_children_ids[row.parent_module_id].add(module_id)

            # cache unit_path_to_id and unit_id_to_path
            if util.is_available(row.unit_path) and row.symbol_type == LIAN_SYMBOL_KIND.UNIT_SYMBOL:
                self.unit_path_to_id[row.unit_path] = module_id
                self.unit_id_to_path[module_id] = row.unit_path

        self.module_dir_ids = self.all_module_ids - self.module_unit_ids

    def export(self):
        if self._dirty and util.is_available(self.module_symbol_table):
            self.module_symbol_table.save(self.path)
            self._dirty = False

    def is_module_id(self, module_id):
        return module_id in self.all_module_ids

    def is_unit_id(self, unit_id):
        return unit_id in self.module_unit_ids

    def is_module_dir_id(self, module_dir_id):
        return module_dir_id in self.module_dir_ids

    def get_all_module_ids(self):
        return self.all_module_ids

    def get_module_symbol_table(self):
        return self.module_symbol_table

    def convert_unit_id_to_unit_lang_name(self, unit_id):
        return self.unit_id_to_lang.get(unit_id, "unknown")

    def convert_module_id_to_module_info(self, module_id):
        return self.module_id_to_module_info.get(module_id, None)

    def convert_module_id_to_child_ids(self, module_id):
        return self.module_id_to_children_ids.get(module_id, set())

    def get_all_unit_info(self):
        assert self.module_symbol_table is not None
        if len(self.module_symbol_table) == 0:
            return []

        all_units = self.module_symbol_table.query_index_column_value("symbol_type", LIAN_SYMBOL_KIND.UNIT_SYMBOL)
        if len(all_units) == 0:
            return []

        all_units = all_units.slow_query(all_units.unit_ext.isin(self.options.lang_extensions))
        if len(all_units) == 0:
            return []
        
        if hasattr(self.options, "benchmark") and self.options.benchmark:
            all_units = all_units.slice(0, config.MAX_BENCHMARK_FILES)

        return all_units
    
    def get_all_unit_ids(self):
        unit_ids = set()
        for each_unit in self.get_all_unit_info():
            unit_ids.add(each_unit.module_id)
        return unit_ids

    def convert_unit_path_to_unit_id(self, unit_path):
        if not unit_path:
            return -1
        for path in  self.unit_path_to_id:
            if path and path.endswith(unit_path):
                return self.unit_path_to_id[path]
        return -1

    def convert_unit_id_to_unit_path(self, unit_id):
        return self.unit_id_to_path.get(unit_id, None)


class UnitGIRLoader(UnitLevelLoader):
    def __init__(self, *args, cache_on_export=False, **kwargs):
        super().__init__(*args, cache_on_export=cache_on_export, **kwargs)


class UniqueSymbolIDAssignerLoader:
    def __init__(self, path):
        self.path = path
        self.negative_symbol_id = config.BUILTIN_SYMBOL_START_ID
        self.negative_symbol_id_step = 1
        self._base_negative_id = self.negative_symbol_id
        self._assigned_negative = False
        self.max_gir_id = config.DEFAULT_MAX_GIR_ID
        self.positive_symbol_id = self.max_gir_id + config.POSITIVE_GIR_INTERVAL

    def save_max_gir_id(self, max_gir_id):
        self.max_gir_id = max_gir_id
        # 计算基础值（原逻辑）
        base_value = self.max_gir_id + config.POSITIVE_GIR_INTERVAL
        # 向上取整到 POSITIVE_GIR_INTERVAL 的整数倍（抹掉后面几位）
        self.positive_symbol_id = (base_value + config.POSITIVE_GIR_INTERVAL - 1) // config.POSITIVE_GIR_INTERVAL * config.POSITIVE_GIR_INTERVAL

    def get_max_gir_id(self):
        return self.max_gir_id

    def is_greater_than_max_gir_id(self, symbol_id):
        return symbol_id > self.max_gir_id

    def assign_new_unique_negative_id(self):
        self.negative_symbol_id -= self.negative_symbol_id_step
        self._assigned_negative = True
        return self.negative_symbol_id

    def configure_worker_stride(self, worker_idx, num_workers):
        self._base_negative_id = self.negative_symbol_id
        self._assigned_negative = False
        self.negative_symbol_id = self._base_negative_id - 1 - worker_idx + num_workers
        self.negative_symbol_id_step = num_workers

    def finish_worker_stride(self):
        min_neg = self.negative_symbol_id if self._assigned_negative else self._base_negative_id
        self.negative_symbol_id_step = 1
        return min_neg

    def merge_worker_negative_id(self, min_negative_id):
        if min_negative_id < self.negative_symbol_id:
            self.negative_symbol_id = min_negative_id

    def assign_new_unique_positive_id(self):
        self.positive_symbol_id += 1
        return self.positive_symbol_id

    def restore(self):
        df = DataModel().load(self.path)
        for row in df:
            self.negative_symbol_id = row.negative_symbol_id
            self.positive_symbol_id = row.positive_symbol_id
            self.max_gir_id = row.max_gir_id
            break

    def export(self):
        results = [{
            "negative_symbol_id": self.negative_symbol_id,
            "positive_symbol_id": self.positive_symbol_id,
            "max_gir_id": self.max_gir_id
        }]
        DataModel(results).save(self.path)


class ScopeHierarchyLoader(UnitLevelLoader):
    pass


class UnitIDToExportSymbolsLoader(UnitLevelLoader):
    supports_active_unflatten = True

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        unit_export_symbol = {}
        cols = ("scope_id", "symbol_type", "symbol_id", "symbol_name", "unit_id")
        for scope_id, symbol_type, symbol_id, symbol_name, unit_id in _iter_loader_columns(item_df, cols):
            node = SymbolNodeInImportGraph(
                scope_id=scope_id,
                symbol_type=symbol_type,
                symbol_id=symbol_id,
                symbol_name=symbol_name,
                unit_id=unit_id,
            )
            unit_export_symbol[symbol_name] = node
        return unit_export_symbol


class ClassIDToMethodInfoLoader(UnitLevelLoader):
    pass


class ClassIDToMembersLoader(GeneralLoader):
    supports_active_unflatten = True

    def query_flattened_item_when_loading(self, class_id, bundle_data):
        return bundle_data.query_index_column_value("class_id", class_id)

    def save_all(self, class_id_to_members:dict):
        for class_id in class_id_to_members:
            self.save(class_id, class_id_to_members[class_id])

    def flatten_item_when_saving(self, class_id, item_content):
        results = []
        for field_name, val in item_content.items():
            encoded = json.dumps(
                val,
                default=lambda x: list(x) if isinstance(x, (set, frozenset)) else (
                    x.item() if hasattr(x, "item") else str(x)
                ),
            )
            results.append({
                "class_id": class_id,
                "field_name": field_name,
                "field_states": encoded,
            })
        return results

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        field_name_to_states = {}
        for field_name, field_states in _iter_loader_columns(item_df, ("field_name", "field_states")):
            if isinstance(field_states, str):
                decoded = json.loads(field_states)
                field_name_to_states[field_name] = decoded if isinstance(decoded, dict) else set(decoded)
            else:
                field_name_to_states[field_name] = set(field_states)
        return field_name_to_states


class SymbolNameToScopeIDsLoader(GeneralLoader):
    supports_active_unflatten = True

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
        for symbol_name, scope_ids in _iter_loader_columns(item_df, ("symbol_name", "scope_ids")):
            symbol_name_to_scope_ids[symbol_name] = set(scope_ids)
        return symbol_name_to_scope_ids


class ScopeIDToSymbolInfoLoader(GeneralLoader):
    supports_active_unflatten = True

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
        cols = ("scope_id", "symbol_names", "symbol_stmt_ids")
        for scope_id, symbol_names, symbol_stmt_ids in _iter_loader_columns(item_df, cols):
            scope_id_to_symbol_info[scope_id] = dict(zip(symbol_names, symbol_stmt_ids))
        return scope_id_to_symbol_info


class ScopeIDToAvailableScopeIDsLoader(GeneralLoader):
    supports_active_unflatten = True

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
        for scope_id, available_scope_ids in _iter_loader_columns(item_df, ("scope_id", "available_scope_ids")):
            scope_id_to_available_scope_ids[scope_id] = set(available_scope_ids)
        return scope_id_to_available_scope_ids


class UnitSymbolDeclSummaryLoader:
    def __init__(self, symbol_name_to_scope_ids_loader, scope_id_to_symbol_info_loader, scope_id_to_available_scope_ids_loader):
        self.symbol_name_to_scope_ids_loader = symbol_name_to_scope_ids_loader
        self.scope_id_to_symbol_info_loader = scope_id_to_symbol_info_loader
        self.scope_id_to_available_scope_ids_loader = scope_id_to_available_scope_ids_loader

    def get(self, unit_id):
        return UnitSymbolDeclSummary(
            unit_id,
            self.symbol_name_to_scope_ids_loader.get_item_by_id(unit_id) or {},
            self.scope_id_to_symbol_info_loader.get_item_by_id(unit_id) or {},
            self.scope_id_to_available_scope_ids_loader.get_item_by_id(unit_id) or {}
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
    supports_active_unflatten = True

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
        for symbol_name, decl_ids in _iter_loader_columns(item_df, ("symbol_name", "decl_ids")):
            symbol_name_to_scope_ids[symbol_name] = set(decl_ids)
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
            self.call_stmt_id_to_call_format_info[row.stmt_id] = row.to_dict()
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
            self.method_id_to_method_decl_format[row.method_id] = row.to_dict()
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
            existing = self.one_to_many[unit_id]
            if not isinstance(existing, list):
                existing = list(existing)
                self.one_to_many[unit_id] = existing
            existing.append(method_id)
        else:
            self.one_to_many[unit_id] = [method_id]

        self.many_to_one[method_id] = unit_id
        self._dirty = True


class ClassIDToNameLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.class_id_to_class_name_schema)

    def convert_many_to_one(self, item_in_many):
        return self.many_to_one.get(item_in_many, "")

    def save(self, class_name, class_id):
        if class_name not in self.one_to_many:
            self.one_to_many[class_name] = set()
        elif not isinstance(self.one_to_many[class_name], set):
            self.one_to_many[class_name] = set(self.one_to_many[class_name])
        self.one_to_many[class_name].add(class_id)
        self.many_to_one[class_id] = class_name
        self._dirty = True


ClassIdToNameLoader = ClassIDToNameLoader


class MethodIDToMethodNameLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.method_id_to_method_name_schema)

    def convert_many_to_one(self, item_in_many):
        return self.many_to_one.get(item_in_many, "")

    def save(self, method_name, method_id):
        if method_name not in self.one_to_many:
            self.one_to_many[method_name] = set()
        elif not isinstance(self.one_to_many[method_name], set):
            self.one_to_many[method_name] = set(self.one_to_many[method_name])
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
        return self.many_to_one.get(stmt_id) == method_id


class ClassIDToMethodIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.class_id_to_method_id_schema)

    def is_method_decl(self, stmt_id):
        return stmt_id in self.many_to_one

    def is_method_decl_of_class(self, stmt_id, class_id):
        return self.many_to_one.get(stmt_id) == class_id


class ClassIDToFieldIDLoader(OneToManyMapLoader):
    def __init__(self, path):
        super().__init__(path, schema.class_id_to_field_id_schema)

    def is_field_decl(self, stmt_id):
        return stmt_id in self.many_to_one

    def is_field_decl_of_class(self, stmt_id, class_id):
        return self.many_to_one.get(stmt_id) == class_id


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
        return self.method_id_to_external_symbol_id_collection.get(method_id, set())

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
            vals = row.external_symbol_id_collection
            self.method_id_to_external_symbol_id_collection[row.method_id] = set(vals) if vals is not None else set()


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
