#!/usr/bin/env python3

import bisect
import json
import math
import os
import numpy
import pandas as pd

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
from lian.util.loader.metadata_store import clean_val, to_int


_MODULE_SYMBOL_COLS = (
    "module_id",
    "unit_id",
    "symbol_name",
    "unit_ext",
    "lang",
    "parent_module_id",
    "symbol_type",
    "unit_path",
    "original_path",
    "is_extern",
    "exported_name",
    "hash",
)


class ModuleSymbolsLoader:
    """
    This loader is used to manage module information, including directories and files.
    """
    def __init__(self, options, path, metadata_store=None):
        self.options = options
        self.path = path
        self.metadata_store = metadata_store
        self.module_symbol_table = None
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False
        #self.cache = util.LRUCache(capacity = config.TMP_UNIT_INFO_CACHE_CAPABILITY)
        self.init_self()

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False
        self._dirty = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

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
        self._lazy_db = False
        self._fully_restored = True
        self._do_cache()

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute(
                        f"SELECT {', '.join(_MODULE_SYMBOL_COLS)} FROM module_symbols ORDER BY module_id"
                    ).fetchall()
                    if not rows:
                        self.module_symbol_table = None
                        self._dirty = False
                        self._lazy_db = False
                        self._fully_restored = True
                        self.init_self()
                        return
                    cols_map = {col: [] for col in _MODULE_SYMBOL_COLS}
                    for row in rows:
                        for col, val in zip(_MODULE_SYMBOL_COLS, row):
                            if col == "is_extern" and val is not None:
                                val = bool(val)
                            cols_map[col].append(val)
                    self.module_symbol_table = DataModel(pd.DataFrame(cols_map))
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    self._do_cache()
                    return
        self.module_symbol_table = DataModel().load(self.path)
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True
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
            if self.metadata_store is not None:
                rows = []
                for tup in _iter_loader_columns(self.module_symbol_table, _MODULE_SYMBOL_COLS):
                    norm = []
                    for col, val in zip(_MODULE_SYMBOL_COLS, tup):
                        cv = clean_val(val)
                        if col == "is_extern" and cv is not None:
                            cv = int(bool(cv))
                        norm.append(cv)
                    rows.append(tuple(norm))
                placeholders = ", ".join("?" for _ in _MODULE_SYMBOL_COLS)
                with self.metadata_store.write_session() as sess:
                    conn = sess.conn()
                    conn.execute("DELETE FROM module_symbols")
                    if rows:
                        conn.executemany(
                            f"INSERT OR REPLACE INTO module_symbols({', '.join(_MODULE_SYMBOL_COLS)}) VALUES ({placeholders})",
                            rows,
                        )
                self._dirty = False
                return
            self.module_symbol_table.save(self.path)
            self._dirty = False

    def is_module_id(self, module_id):
        self._ensure_restored()
        return module_id in self.all_module_ids

    def is_unit_id(self, unit_id):
        self._ensure_restored()
        return unit_id in self.module_unit_ids

    def is_module_dir_id(self, module_dir_id):
        self._ensure_restored()
        return module_dir_id in self.module_dir_ids

    def get_all_module_ids(self):
        self._ensure_restored()
        return self.all_module_ids

    def get_module_symbol_table(self):
        self._ensure_restored()
        return self.module_symbol_table

    def convert_unit_id_to_unit_lang_name(self, unit_id):
        self._ensure_restored()
        return self.unit_id_to_lang.get(unit_id, "unknown")

    def convert_module_id_to_module_info(self, module_id):
        self._ensure_restored()
        return self.module_id_to_module_info.get(module_id, None)

    def convert_module_id_to_child_ids(self, module_id):
        self._ensure_restored()
        return self.module_id_to_children_ids.get(module_id, set())

    def get_all_unit_info(self):
        self._ensure_restored()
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
        self._ensure_restored()
        unit_ids = set()
        for each_unit in self.get_all_unit_info():
            unit_ids.add(each_unit.module_id)
        return unit_ids

    def convert_unit_path_to_unit_id(self, unit_path):
        self._ensure_restored()
        if not unit_path:
            return -1
        for path in  self.unit_path_to_id:
            if path and path.endswith(unit_path):
                return self.unit_path_to_id[path]
        return -1

    def convert_unit_id_to_unit_path(self, unit_id):
        self._ensure_restored()
        return self.unit_id_to_path.get(unit_id, None)


class UnitGIRLoader(UnitLevelLoader):
    def __init__(self, *args, cache_on_export=False, **kwargs):
        super().__init__(*args, cache_on_export=cache_on_export, **kwargs)


class UniqueSymbolIDAssignerLoader:
    def __init__(self, path, metadata_store=None):
        self.path = path
        self.metadata_store = metadata_store
        self.negative_symbol_id = config.BUILTIN_SYMBOL_START_ID
        self.negative_symbol_id_step = 1
        self._base_negative_id = self.negative_symbol_id
        self._assigned_negative = False
        self.max_gir_id = config.DEFAULT_MAX_GIR_ID
        self.positive_symbol_id = self.max_gir_id + config.POSITIVE_GIR_INTERVAL
        self._lazy_db = False
        self._fully_restored = False
        self._dirty = True

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False
        self._dirty = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def save_max_gir_id(self, max_gir_id):
        self._ensure_restored()
        self.max_gir_id = max_gir_id
        # 计算基础值（原逻辑）
        base_value = self.max_gir_id + config.POSITIVE_GIR_INTERVAL
        # 向上取整到 POSITIVE_GIR_INTERVAL 的整数倍（抹掉后面几位）
        self.positive_symbol_id = (base_value + config.POSITIVE_GIR_INTERVAL - 1) // config.POSITIVE_GIR_INTERVAL * config.POSITIVE_GIR_INTERVAL
        self._dirty = True

    def assign_new_unique_negative_id(self):
        self._ensure_restored()
        self.negative_symbol_id -= self.negative_symbol_id_step
        self._assigned_negative = True
        self._dirty = True
        return self.negative_symbol_id

    def configure_worker_stride(self, worker_idx, num_workers):
        self._ensure_restored()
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
            self._dirty = True

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            data = self.metadata_store.get_kv("unique_symbol_ids")
            self._lazy_db = False
            self._fully_restored = True
            self._dirty = False
            if data is not None:
                self.negative_symbol_id = int(data["negative_symbol_id"])
                self.positive_symbol_id = int(data["positive_symbol_id"])
                self.max_gir_id = int(data["max_gir_id"])
            return
        df = DataModel().load(self.path)
        for row in df:
            self.negative_symbol_id = row.negative_symbol_id
            self.positive_symbol_id = row.positive_symbol_id
            self.max_gir_id = row.max_gir_id
            break
        self._lazy_db = False
        self._fully_restored = True
        self._dirty = False

    def export(self):
        if not self._dirty and self.metadata_store is not None:
            return
        payload = {
            "negative_symbol_id": int(self.negative_symbol_id),
            "positive_symbol_id": int(self.positive_symbol_id),
            "max_gir_id": int(self.max_gir_id),
        }
        if self.metadata_store is not None:
            self.metadata_store.set_kv("unique_symbol_ids", payload)
            self._dirty = False
            return
        DataModel([payload]).save(self.path)
        self._dirty = False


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

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._live_members = {}
        self._dirty_ids = set()
        self._member_snap_keys = {}

    def _clear_live_state(self, item_ids=None):
        if item_ids is None:
            self._live_members.clear()
            self._dirty_ids.clear()
            self._member_snap_keys.clear()
            return
        ids = set(item_ids)
        for cid in ids:
            self._live_members.pop(cid, None)
            self._dirty_ids.discard(cid)
        if self._member_snap_keys:
            for k in [k for k in self._member_snap_keys if k[0] in ids]:
                del self._member_snap_keys[k]

    def get_item_by_id(self, _id, copy_on_hit=None):
        if _id in self._live_members:
            return self._live_members[_id]
        val = super().get_item_by_id(_id, copy_on_hit=False)
        resolved = val if isinstance(val, dict) else {}
        self._live_members[_id] = resolved
        return resolved

    def save(self, _id, item_content):
        resolved = item_content if isinstance(item_content, dict) else {}
        self._live_members[_id] = resolved
        self._dirty_ids.add(_id)
        if self._member_snap_keys:
            for k in [k for k in self._member_snap_keys if k[0] == _id]:
                del self._member_snap_keys[k]
        return resolved

    def _flush_live_members(self):
        if not self._dirty_ids:
            return
        for cid in sorted(self._dirty_ids):
            super().save(cid, self._live_members.get(cid, {}))
            self._dirty_ids.discard(cid)

    def export(self):
        self._flush_live_members()
        super().export()

    def begin_worker_shard(self, worker_idx, num_workers):
        self._clear_live_state()
        return super().begin_worker_shard(worker_idx, num_workers)

    def finish_worker_shard(self):
        self._flush_live_members()
        return super().finish_worker_shard()

    def merge_worker_shard(self, written, next_bundle_id):
        if written:
            self._clear_live_state(written.keys())
        return super().merge_worker_shard(written, next_bundle_id)

    def remove_unit_id(self, _id):
        self._clear_live_state((_id,))
        return super().remove_unit_id(_id)

    def mark_lazy_restore_indexing(self):
        self._clear_live_state()
        return super().mark_lazy_restore_indexing()

    def restore_indexing(self):
        self._clear_live_state()
        return super().restore_indexing()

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
    def __init__(self, path, metadata_store=None):
        self.stmt_id_to_scope_id = {}
        self._missing_stmt_ids = set()
        self.path = path
        self.metadata_store = metadata_store
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False
        self._stmt_map_complete = True

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False
        self._dirty = False
        self._stmt_map_complete = False
        self._missing_stmt_ids.clear()

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def save(self, stmt_id_to_scope_id):
        self._ensure_restored()
        if len(stmt_id_to_scope_id) == 0:
            return
        self.stmt_id_to_scope_id.update(stmt_id_to_scope_id)
        for sid in stmt_id_to_scope_id:
            self._missing_stmt_ids.discard(sid)
        self._dirty = True

    def get(self, stmt_id):
        if stmt_id in self.stmt_id_to_scope_id:
            return self.stmt_id_to_scope_id[stmt_id]
        if stmt_id in self._missing_stmt_ids:
            return -1
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if isinstance(stmt_id, bool) or not isinstance(stmt_id, (int, numpy.integer)):
                return -1
            conn = self.metadata_store.query_conn()
            if conn is None:
                return -1
            row = conn.execute(
                "SELECT scope_id FROM stmt_to_scope WHERE stmt_id = ?",
                (int(stmt_id),),
            ).fetchone()
            if row is not None:
                val = int(row[0])
                self.stmt_id_to_scope_id[stmt_id] = val
                return val
            if len(self._missing_stmt_ids) < 8192:
                self._missing_stmt_ids.add(stmt_id)
            return -1
        return -1

    def export(self):
        if not self._dirty or len(self.stmt_id_to_scope_id) == 0:
            return
        if self.metadata_store is not None:
            rows = [(int(k), int(v)) for k, v in self.stmt_id_to_scope_id.items()]
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM stmt_to_scope")
                conn.executemany(
                    "INSERT OR REPLACE INTO stmt_to_scope(stmt_id, scope_id) VALUES (?, ?)",
                    rows,
                )
            self._dirty = False
            return
        DataModel({
            schema.stmt_id_to_scope_id_schema[0]: list(self.stmt_id_to_scope_id.keys()),
            schema.stmt_id_to_scope_id_schema[1]: list(self.stmt_id_to_scope_id.values()),
        }).save(self.path)
        self._dirty = False

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute("SELECT stmt_id, scope_id FROM stmt_to_scope").fetchall()
                    for stmt_id, scope_id in rows:
                        self.stmt_id_to_scope_id[stmt_id] = scope_id
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    self._missing_stmt_ids.clear()
                    return
        df = DataModel().load(self.path)
        for row in df:
            stmt_id = row.stmt_id
            scope_id = row.scope_id
            self.stmt_id_to_scope_id[stmt_id] = scope_id
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True
        self._missing_stmt_ids.clear()


class UnitIDToStmtIDLoader:
    def __init__(self, path, metadata_store=None):
        self.unit_id_to_stmt_ids = {}
        self.stmt_id_to_unit_id = {}
        self._intervals = []
        self._interval_starts = []
        self.path = path
        self.metadata_store = metadata_store
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False
        self._stmt_map_complete = True

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False
        self._dirty = False
        self._stmt_map_complete = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def _rebuild_intervals(self, ranges):
        sorted_ranges = sorted(ranges, key=lambda item: item[0])
        self._intervals = sorted_ranges
        self._interval_starts = [item[0] for item in sorted_ranges]

    def save(self, unit_id, all_ids):
        self._ensure_restored()
        if len(all_ids) == 0:
            return

        if unit_id in self.unit_id_to_stmt_ids:
            self._stmt_map_complete = False
        self.unit_id_to_stmt_ids[unit_id] = all_ids
        for stmt_id in all_ids:
            self.stmt_id_to_unit_id[stmt_id] = unit_id
        if self._intervals:
            kept = [item for item in self._intervals if item[2] != unit_id]
            kept.append((min(all_ids), max(all_ids), unit_id))
            self._rebuild_intervals(kept)
        self._dirty = True

    def get(self, stmt_id):
        if stmt_id is None or isinstance(stmt_id, bool):
            return -1
        if isinstance(stmt_id, (int, numpy.integer)):
            stmt_id = int(stmt_id)
        elif isinstance(stmt_id, (float, numpy.floating)):
            fval = float(stmt_id)
            if not math.isfinite(fval) or not fval.is_integer():
                return -1
            stmt_id = int(fval)
        else:
            return -1
        self._ensure_restored()
        hit = self.stmt_id_to_unit_id.get(stmt_id)
        if hit is not None:
            return hit
        if self._interval_starts:
            idx = bisect.bisect_right(self._interval_starts, stmt_id) - 1
            if idx >= 0:
                min_s, max_s, unit_id = self._intervals[idx]
                if min_s <= stmt_id <= max_s:
                    return unit_id
        return -1

    def convert_one_to_many(self, unit_id):
        self._ensure_restored()
        return self.unit_id_to_stmt_ids.get(unit_id, [])

    def get_all_stmt_ids(self):
        self._ensure_restored()
        if not self._stmt_map_complete:
            rebuilt = {}
            for unit_id, stmt_ids in self.unit_id_to_stmt_ids.items():
                for stmt_id in stmt_ids:
                    rebuilt[stmt_id] = unit_id
            self.stmt_id_to_unit_id = rebuilt
            self._stmt_map_complete = True
        return self.stmt_id_to_unit_id.keys()

    def get_all_unit_ids(self):
        self._ensure_restored()
        return self.unit_id_to_stmt_ids.keys()

    def export(self):
        if not self._dirty or len(self.unit_id_to_stmt_ids) == 0:
            return

        if self.metadata_store is not None:
            rows = [
                (int(unit_id), int(min(stmt_ids)), int(max(stmt_ids)))
                for unit_id, stmt_ids in self.unit_id_to_stmt_ids.items()
            ]
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM unit_stmt_ranges")
                conn.executemany(
                    "INSERT OR REPLACE INTO unit_stmt_ranges(unit_id, min_stmt_id, max_stmt_id) VALUES (?, ?, ?)",
                    rows,
                )
            self._dirty = False
            return

        results = []
        for (unit_id, stmt_ids) in self.unit_id_to_stmt_ids.items():
            results.append([unit_id, min(stmt_ids), max(stmt_ids)])
        DataModel(results, columns = schema.unit_id_to_stmt_id_schema).save(self.path)
        self._dirty = False

    def restore(self):
        ranges = []
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute(
                        "SELECT unit_id, min_stmt_id, max_stmt_id FROM unit_stmt_ranges"
                    ).fetchall()
                    self.unit_id_to_stmt_ids = {}
                    self.stmt_id_to_unit_id = {}
                    for unit_id, min_stmt_id, max_stmt_id in rows:
                        self.unit_id_to_stmt_ids[unit_id] = range(min_stmt_id, max_stmt_id + 1)
                        ranges.append((min_stmt_id, max_stmt_id, unit_id))
                    self._rebuild_intervals(ranges)
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    self._stmt_map_complete = False
                    return
        df = DataModel().load(self.path)
        self.unit_id_to_stmt_ids = {}
        self.stmt_id_to_unit_id = {}
        for row in df:
            unit_id = row.unit_id
            min_stmt_id = row.min_stmt_id
            max_stmt_id = row.max_stmt_id
            self.unit_id_to_stmt_ids[unit_id] = range(min_stmt_id, max_stmt_id + 1)
            ranges.append((min_stmt_id, max_stmt_id, unit_id))
        self._rebuild_intervals(ranges)
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True
        self._stmt_map_complete = False


class UnitIDToMethodIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.unit_id_to_method_id_schema, metadata_store=metadata_store, map_name=map_name)

    def is_method_decl(self, stmt_id):
        return self.convert_many_to_one(stmt_id) != -1

    def add_method_id_to_unit_id(self, method_id, unit_id):
        self._ensure_restored()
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
    _missing_many_default = ""

    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.class_id_to_class_name_schema, metadata_store=metadata_store, map_name=map_name, key_is_str=True)

    def save(self, class_name, class_id):
        self._ensure_restored()
        if class_name not in self.one_to_many:
            self.one_to_many[class_name] = set()
        elif not isinstance(self.one_to_many[class_name], set):
            self.one_to_many[class_name] = set(self.one_to_many[class_name])
        self.one_to_many[class_name].add(class_id)
        self.many_to_one[class_id] = class_name
        self._dirty = True


class MethodIDToMethodNameLoader(OneToManyMapLoader):
    _missing_many_default = ""

    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.method_id_to_method_name_schema, metadata_store=metadata_store, map_name=map_name, key_is_str=True)

    def save(self, method_name, method_id):
        self._ensure_restored()
        if method_name not in self.one_to_many:
            self.one_to_many[method_name] = set()
        elif not isinstance(self.one_to_many[method_name], set):
            self.one_to_many[method_name] = set(self.one_to_many[method_name])
        self.one_to_many[method_name].add(method_id)
        self.many_to_one[method_id] = method_name
        self._dirty = True


class UnitIDToClassIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.unit_id_to_class_id_schema, metadata_store=metadata_store, map_name=map_name)

    def is_class_decl(self, stmt_id):
        return self.convert_many_to_one(stmt_id) != -1


class MethodIDToStmtIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.method_id_to_stmt_id_schema, metadata_store=metadata_store, map_name=map_name)


class UnitIDToNamespaceIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.unit_id_to_namespace_id_schema, metadata_store=metadata_store, map_name=map_name)

    def is_namespace_decl(self, stmt_id):
        return self.convert_many_to_one(stmt_id) != -1


class UnitIDToVariableIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.unit_id_to_variable_ids_schema, metadata_store=metadata_store, map_name=map_name)

    def is_variable_decl(self, stmt_id):
        return self.convert_many_to_one(stmt_id) != -1


class UnitIDToImportStmtIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.unit_id_to_import_stmt_id_schema, metadata_store=metadata_store, map_name=map_name)

    def is_import_stmt(self, stmt_id):
        return self.convert_many_to_one(stmt_id) != -1


class MethodIDToParameterIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.method_id_to_parameter_id_schema, metadata_store=metadata_store, map_name=map_name)

    def is_parameter_decl(self, stmt_id):
        return self.convert_many_to_one(stmt_id) != -1

    def is_parameter_decl_of_method(self, stmt_id, method_id):
        return self.convert_many_to_one(stmt_id) == method_id


class ClassIDToMethodIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.class_id_to_method_id_schema, metadata_store=metadata_store, map_name=map_name)

    def is_method_decl(self, stmt_id):
        return self.convert_many_to_one(stmt_id) != -1

    def is_method_decl_of_class(self, stmt_id, class_id):
        return self.convert_many_to_one(stmt_id) == class_id


class ClassIDToFieldIDLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None, map_name=None):
        super().__init__(path, schema.class_id_to_field_id_schema, metadata_store=metadata_store, map_name=map_name)

    def is_field_decl(self, stmt_id):
        return self.convert_many_to_one(stmt_id) != -1

    def is_field_decl_of_class(self, stmt_id, class_id):
        return self.convert_many_to_one(stmt_id) == class_id


class ClassIDToMethodsLoader(OneToManyMapLoader):
    def __init__(self, path, metadata_store=None):
        super().__init__(path, schema.class_id_to_methods_schema, metadata_store=metadata_store)

    def save(self, class_id, methods):
        self._ensure_restored()
        if len(methods) == 0:
            return

        if not isinstance(methods, list):
            return

        self.one_to_many[class_id] = methods
        for each_method in methods:
            self.many_to_one[each_method.stmt_id] = class_id
        self._dirty = True

    def convert_one_to_many(self, class_id):
        if class_id in self.one_to_many:
            return self.one_to_many[class_id]
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if class_id in self._missing_ones or isinstance(class_id, bool) or not isinstance(class_id, (int, numpy.integer)):
                return []
            conn = self.metadata_store.query_conn()
            if conn is None:
                return []
            rows = conn.execute(
                "SELECT unit_id, class_id, name, stmt_id FROM class_methods WHERE class_id = ? ORDER BY rowid",
                (int(class_id),),
            ).fetchall()
            if rows:
                methods = [MethodInClass(u, c, n, s) for u, c, n, s in rows]
                self.one_to_many[class_id] = methods
                for m in methods:
                    self.many_to_one[m.stmt_id] = class_id
                return methods
            self._missing_ones.add(class_id)
        return []

    def convert_many_to_one(self, method_stmt_id):
        if method_stmt_id in self.many_to_one:
            return self.many_to_one[method_stmt_id]
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if method_stmt_id in self._missing_manys or isinstance(method_stmt_id, bool) or not isinstance(method_stmt_id, (int, numpy.integer)):
                return -1
            conn = self.metadata_store.query_conn()
            if conn is None:
                return -1
            row = conn.execute(
                "SELECT class_id FROM class_methods WHERE stmt_id = ? LIMIT 1",
                (int(method_stmt_id),),
            ).fetchone()
            if row is not None:
                self.many_to_one[method_stmt_id] = row[0]
                return row[0]
            self._missing_manys.add(method_stmt_id)
        return -1

    def is_method_decl_of_class(self, method_stmt_id, class_id):
        return self.convert_many_to_one(method_stmt_id) == class_id

    def export(self):
        if not self._dirty or len(self.one_to_many) == 0:
            return

        seen_pairs = set()
        if self.metadata_store is not None:
            rows = []
            for owner_class_id, methods in self.one_to_many.items():
                owner_cid = to_int(owner_class_id)
                for m in methods:
                    m_sid = to_int(m.stmt_id)
                    pair = (owner_cid, m_sid)
                    if pair in seen_pairs:
                        continue
                    seen_pairs.add(pair)
                    rows.append((to_int(m.unit_id), owner_cid, str(m.name), m_sid))
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM class_methods")
                if rows:
                    conn.executemany(
                        "INSERT INTO class_methods(unit_id, class_id, name, stmt_id) VALUES (?, ?, ?, ?)",
                        rows,
                    )
            self._dirty = False
            return

        results = []
        for owner_class_id, methods in self.one_to_many.items():
            for each_method in methods:
                pair = (owner_class_id, each_method.stmt_id)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                results.append([
                    each_method.unit_id, owner_class_id, each_method.name, each_method.stmt_id
                ])
        DataModel(results, columns = schema.class_id_to_methods_schema).save(self.path)
        self._dirty = False

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute(
                        "SELECT unit_id, class_id, name, stmt_id FROM class_methods ORDER BY rowid"
                    ).fetchall()
                    self.one_to_many = {}
                    self.many_to_one = {}
                    for unit_id, class_id, method_name, method_stmt_id in rows:
                        method = MethodInClass(unit_id, class_id, method_name, method_stmt_id)
                        self.many_to_one[method_stmt_id] = class_id
                        self.one_to_many.setdefault(class_id, []).append(method)
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    self._missing_ones.clear()
                    self._missing_manys.clear()
                    return
        df = DataModel().load(self.path)
        self.one_to_many = {}
        self.many_to_one = {}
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
        self._lazy_db = False
        self._fully_restored = True
        self._missing_ones.clear()
        self._missing_manys.clear()


class EntryPointsLoader:
    def __init__(self, path, metadata_store=None):
        self.path = path
        self.metadata_store = metadata_store
        self.entry_points = set()
        self._lazy_db = False
        self._fully_restored = False

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def save(self, entry_points, *, replace=False):
        self._ensure_restored()
        if replace:
            self.entry_points = set(entry_points)
            self._replaced = True
        else:
            self.entry_points |= set(entry_points)

    def get_entry_points(self):
        self._ensure_restored()
        return self.entry_points

    def export(self):
        replaced = getattr(self, "_replaced", False)
        if len(self.entry_points) == 0 and not replaced:
            return
        if self.metadata_store is not None:
            rows = [(int(ep),) for ep in sorted(self.entry_points)]
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM entry_points")
                if rows:
                    conn.executemany("INSERT OR REPLACE INTO entry_points(method_id) VALUES (?)", rows)
            self._replaced = False
            return
        DataModel([{
            'entry_points': list(self.entry_points)
        }]).save(self.path)
        self._replaced = False

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute("SELECT method_id FROM entry_points").fetchall()
                    self.entry_points = {row[0] for row in rows}
                    self._lazy_db = False
                    self._fully_restored = True
                    return
        df = DataModel().load(self.path)
        row = df.access(0)
        data = row.raw_data()
        self.entry_points = set(data[0])
        self._lazy_db = False
        self._fully_restored = True


class GroupedMethodsLoader:
    def __init__(self, path, metadata_store=None):
        self.path = path
        self.metadata_store = metadata_store
        self.grouped_methods = None
        self._lazy_db = False
        self._fully_restored = False

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def save(self, grouped_methods):
        self.grouped_methods = grouped_methods
        self._lazy_db = False
        self._fully_restored = True

    def get(self):
        self._ensure_restored()
        return self.grouped_methods

    def export(self):
        if util.is_empty(self.grouped_methods):
            return
        if self.metadata_store is not None:
            self.metadata_store.set_kv("grouped_methods", self.grouped_methods.to_dict())
            return
        DataModel([self.grouped_methods.to_dict()]).save(self.path)

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            data = self.metadata_store.get_kv("grouped_methods")
            self._lazy_db = False
            self._fully_restored = True
            if data is None:
                return
            self.grouped_methods = SimplyGroupedMethodTypes(
                {int(x) for x in data.get("no_callees", ())},
                {int(x) for x in data.get("only_direct_callees", ())},
                {int(x) for x in data.get("mixed_direct_callees", ())},
                {int(x) for x in data.get("only_dynamic_callees", ())},
                {int(x) for x in data.get("containing_dynamic_callees", ())},
                {int(x) for x in data.get("containing_error_callees", ())},
            )
            return
        df = DataModel().load(self.path)
        self._lazy_db = False
        self._fully_restored = True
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
