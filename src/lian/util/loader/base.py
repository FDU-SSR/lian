#!/usr/bin/env python3

import json
import operator
import os
import numpy
from dataclasses import dataclass

from lian.config import config, schema
from lian.util import util
from lian.util.data_model import DataModel
from lian.common_structs import CallSite


def _encode_index_key(key, coerce_callsite=False):
    if isinstance(key, bool):
        return (0, str(int(key)))
    if isinstance(key, (int, numpy.integer)):
        return (0, str(int(key)))
    if isinstance(key, CallSite):
        return (1, f"{int(key.caller_id)},{int(key.call_stmt_id)},{int(key.callee_id)}")
    if isinstance(key, (tuple, list, numpy.ndarray)):
        items = key.tolist() if isinstance(key, numpy.ndarray) else list(key)
        if (
            coerce_callsite
            and len(items) == 3
            and all(isinstance(x, (int, numpy.integer)) and not isinstance(x, bool) for x in items)
        ):
            return (1, f"{int(items[0])},{int(items[1])},{int(items[2])}")
        norm = [int(x) if isinstance(x, numpy.integer) else x for x in items]
        return (2, json.dumps(norm, separators=(",", ":")))
    return (3, str(key))


def _decode_index_key(key_kind, item_key, coerce_callsite=False):
    if key_kind == 0:
        return int(item_key)
    if key_kind == 1:
        a, b, c = item_key.split(",")
        tup = (int(a), int(b), int(c))
        if coerce_callsite:
            try:
                return CallSite(tup[0], tup[1], tup[2])
            except (TypeError, IndexError):
                return tup
        return tup
    if key_kind == 2:
        return tuple(json.loads(item_key))
    return item_key


def json_dict_value_list_to_set_hook(d):
    # 遍历字典的每个 value
    for key, value in d.items():
        if isinstance(value, list):
            d[key] = set(value)
    return d


def _iter_loader_columns(flattened_item, col_names):
    if isinstance(flattened_item, DataModel):
        if flattened_item._raw_data is None and flattened_item._lazy_slice is None:
            return ()
        n = len(flattened_item)
        if n == 0:
            return ()
        schema = flattened_item._schema
        col_arrays = flattened_item._ensure_col_arrays()
        return zip(*(
            col_arrays[pos].tolist() if (pos := schema.get(name, -1)) != -1 else [None] * n
            for name in col_names
        ))
    if isinstance(flattened_item, list):
        if not flattened_item:
            return ()
        if isinstance(flattened_item[0], dict):
            return (
                tuple(row.get(name) for name in col_names)
                for row in flattened_item
            )
    return (
        tuple(getattr(row, name, None) for name in col_names)
        for row in flattened_item
    )


@dataclass
class ActiveItem:
    flattened_item: DataModel
    data_model: dict


class GeneralLoader:
    """
    This loader is a general loader template. For child classes, they should implement the following methods:
    1. query_flattened_item_when_loading: when loading data from storage to memory, query the item from the bundle data
    2. unflatten_item_dataframe_when_loading: when loading data from storage to memory, unflatten the item dataframe to restore its original structure
    3. flatten_item_when_saving: when saving data from memory to storage, flatten the item content

    Arguments:
        options: the options of Lian
        item_schema: the schema of the item
        bundle_path_summary: the summary of the bundle path
        item_cache_capacity: the capacity of the item cache
        bundle_cache_capacity: the capacity of the bundle cache

    Methods:
        get: load the item from the storage
        save: save the item to the living bundle
        export: export the items in the living bundle to the storage
    """
    def __init__(
        self, options, item_schema, bundle_path_summary, item_cache_capacity, bundle_cache_capacity,
        cache_on_export=True, max_rows=None, max_bytes=None,
        decoded_cache_capacity=0, decoded_max_size=None, copy_on_hit=False, cache_on_save=False,
        metadata_store=None, loader_name=None,
    ):
        # use this to find the path of the corresponding bundle
        self.options = options
        self.item_schema = item_schema
        self.bundle_path_summary = bundle_path_summary
        self.loader_indexing_path = f"{self.bundle_path_summary}.{config.LOADER_INDEXING_PATH}"
        self.metadata_store = metadata_store
        self.loader_name = loader_name or (
            os.path.basename(bundle_path_summary)
            if isinstance(bundle_path_summary, (str, bytes, os.PathLike))
            else ""
        )
        self.cache_on_export = cache_on_export
        self.max_rows = max_rows if max_rows is not None else config.MAX_ROWS
        self.max_bytes = max_bytes
        self.decoded_cache = util.LRUCache(decoded_cache_capacity) if decoded_cache_capacity > 0 else None
        self.decoded_max_size = decoded_max_size
        self.copy_on_hit = copy_on_hit
        self.cache_on_save = cache_on_save

        # caching cfg of method_a/symbol_graph of method_b/
        self.item_cache = util.LRUCache(item_cache_capacity)
        # caching dead cfg_bundle/symbol_graph_bundle...
        self.bundle_cache = util.LRUCache(bundle_cache_capacity)
        # active bundle of item1, item2 ...
        self.active_bundle = {}
        self.active_bundle_length = 0
        self.active_bundle_bytes = 0
        self.active_item_bytes = {}
        self.item_id_to_bundle_id = {}
        self.bundle_count = 0
        self._bundle_id_step = 1
        self._shard_written_bundles = None
        self._indexing_dirty = True
        self._index_lazy = False
        self._index_miss_cache = set()

    def estimate_flattened_bytes(self, flattened_item) -> int:
        return 0

    def query_flattened_item_when_loading(self, item_id, bundle_data):
        return None

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        return item_df

    def flatten_item_when_saving(self, _id, item_content):
        return None

    def _collect_active_bundle_rows(self):
        accumulated_rows = []
        for key in sorted(self.active_bundle.keys()):
            accumulated_rows.extend(self.active_bundle[key].flattened_item)
        return accumulated_rows

    def convert_active_bundle_to_dataframe(self):
        return DataModel(self._collect_active_bundle_rows(), columns=self.item_schema)

    def _export_active_bundle_direct(self, bundle_path):
        return DataModel.save_rows_direct(
            self._collect_active_bundle_rows(),
            bundle_path,
            columns=self.item_schema,
        )

    def get_bundle_path(self, bundle_id):
        return f"{self.bundle_path_summary}.bundle{bundle_id}"

    def new_bundle_id(self):
        result = self.bundle_count
        self.bundle_count += self._bundle_id_step
        return result

    def begin_worker_shard(self, worker_idx, num_workers):
        self._ensure_index_restored()
        self.active_bundle = {}
        self.active_bundle_length = 0
        self.active_bundle_bytes = 0
        self.active_item_bytes = {}
        self.cache_on_save = False
        self.cache_on_export = False
        self.bundle_count = self.bundle_count + worker_idx
        self._bundle_id_step = num_workers
        self._shard_written_bundles = {}

    def finish_worker_shard(self):
        self.export()
        written = self._shard_written_bundles or {}
        next_bundle_id = self.bundle_count
        self._shard_written_bundles = None
        self._bundle_id_step = 1
        return (written, next_bundle_id)

    def merge_worker_shard(self, written, next_bundle_id):
        if written:
            self._ensure_index_restored()
            for item_id, bundle_id in written.items():
                self.item_id_to_bundle_id[item_id] = bundle_id
                self.item_cache.remove(item_id)
                if self.decoded_cache is not None:
                    self.decoded_cache.remove(item_id)
            if next_bundle_id > self.bundle_count:
                self.bundle_count = next_bundle_id
            self._indexing_dirty = True
    
    def mark_lazy_restore_indexing(self):
        self._index_lazy = True
        self._indexing_dirty = False
        self._index_miss_cache.clear()

    def _lookup_bundle_id(self, _id):
        bundle_id = self.item_id_to_bundle_id.get(_id, None)
        if bundle_id is not None:
            return bundle_id
        if not self._index_lazy or self.metadata_store is None or _id in self._index_miss_cache:
            return None
        conn = self.metadata_store.query_conn()
        if conn is None:
            return None
        key_kind, item_key = _encode_index_key(_id, coerce_callsite=self._coerce_callsite_keys)
        row = conn.execute(
            "SELECT bundle_id FROM loader_bundle_index WHERE loader_name = ? AND key_kind = ? AND item_key = ?",
            (self.loader_name, key_kind, item_key),
        ).fetchone()
        if row is not None:
            bid = int(row[0])
            self.item_id_to_bundle_id[_id] = bid
            self.bundle_count = max(self.bundle_count, bid + 1)
            return bid
        if len(self._index_miss_cache) > 8192:
            self._index_miss_cache.clear()
        self._index_miss_cache.add(_id)
        return None

    def _ensure_index_restored(self):
        if self._index_lazy:
            if self.metadata_store is not None and self.metadata_store.exists():
                self._restore_indexing_sqlite()
            self._index_lazy = False
            self._index_miss_cache.clear()

    def contain(self, _id):
        return self._lookup_bundle_id(_id) is not None

    def _flatten_for_active_bundle(self, _id, item_content):
        return self.flatten_item_when_saving(_id, item_content)

    def _flattened_item_to_data_model(self, flattened_item):
        return DataModel(flattened_item, columns=self.item_schema)

    def get_raw_item_by_id(self, _id):
        if self.item_cache.contain(_id):
            return self.item_cache.get(_id)

        bundle_id = self._lookup_bundle_id(_id)
        if bundle_id is None:
            return None

        if bundle_id == -1:
            # the item should be in the active bundle at this moment
            result = self.active_bundle.get(_id, None)
            if util.is_available(result):
                if result.data_model is None:
                    result.data_model = self._flattened_item_to_data_model(result.flattened_item)
                dm = result.data_model
                self.item_cache.put(_id, dm)
                return dm
            return None

        # read this item from existing bundles
        bundle_data = None
        if self.bundle_cache.contain(bundle_id):
            bundle_data = self.bundle_cache.get(bundle_id)
        else:
            bundle_path = self.get_bundle_path(bundle_id)
            if not os.path.exists(bundle_path):
                return None
            try:
                bundle_data = DataModel().load(bundle_path)
            except Exception:
                return None
            self.bundle_cache.put(bundle_id, bundle_data)

        item_df = self.query_flattened_item_when_loading(_id, bundle_data)
        self.item_cache.put(_id, item_df)
        return item_df 
    
    supports_active_unflatten = False

    def _copy_decoded_item(self, item):
        return item.copy()

    def get_item_by_id(self, _id, copy_on_hit=None):
        should_copy = self.copy_on_hit if copy_on_hit is None else copy_on_hit
        if self.decoded_cache is not None and self.decoded_cache.contain(_id):
            cached = self.decoded_cache.get(_id)
            return self._copy_decoded_item(cached) if (should_copy and cached is not None) else cached

        if (
            self.supports_active_unflatten
            and not self.item_cache.contain(_id)
            and self._lookup_bundle_id(_id) == -1
        ):
            active = self.active_bundle.get(_id)
            if active is not None and active.data_model is None:
                result = self.unflatten_item_dataframe_when_loading(_id, active.flattened_item)
                if self.decoded_cache is not None and (
                    self.decoded_max_size is None or result is None or len(result) <= self.decoded_max_size
                ):
                    self.decoded_cache.put(_id, result)
                return self._copy_decoded_item(result) if (should_copy and result is not None) else result

        item_df = self.get_raw_item_by_id(_id)
        if item_df is None:
            result = None
        elif isinstance(item_df, DataModel):
            result = self.unflatten_item_dataframe_when_loading(_id, item_df)
        elif util.is_empty(item_df):
            result = self.unflatten_item_dataframe_when_loading(_id, DataModel([]))
        else:
            result = item_df

        if self.decoded_cache is not None and (
            self.decoded_max_size is None or result is None or len(result) <= self.decoded_max_size
        ):
            self.decoded_cache.put(_id, result)
        return self._copy_decoded_item(result) if (should_copy and result is not None) else result

    def get_all(self):
        self._ensure_index_restored()
        all_results = {}
        for item_id in self.item_id_to_bundle_id:
            all_results[item_id] = self.get_raw_item_by_id(item_id)
        return all_results

    def remove_unit_id(self, _id):
        self._ensure_index_restored()
        self.item_cache.remove(_id)
        if self.decoded_cache is not None:
            self.decoded_cache.remove(_id)
        if _id in self.item_id_to_bundle_id:
            bundle_id = self.item_id_to_bundle_id[_id]
            del self.item_id_to_bundle_id[_id]
            self._indexing_dirty = True

            if bundle_id == -1:
                # in active bundle
                self.active_bundle_length -= len(self.active_bundle[_id].flattened_item)
                self.active_bundle_bytes -= self.active_item_bytes.pop(_id, 0)
                del self.active_bundle[_id]
            else:
                # in storage
                self.bundle_cache.remove(bundle_id)
                bundle_path = self.get_bundle_path(bundle_id)
                bundle_data = DataModel().load(bundle_path)
                bundle_data.remove_rows("unit_id", _id)
                bundle_data.save(bundle_path)

    def save(self, _id, item_content):
        self._ensure_index_restored()
        flattened_item = self._flatten_for_active_bundle(_id, item_content)
        self.item_cache.remove(_id)
        if self.decoded_cache is not None:
            self.decoded_cache.remove(_id)
        if _id in self.active_bundle:
            self.active_bundle_length -= len(self.active_bundle[_id].flattened_item)
            self.active_bundle_bytes -= self.active_item_bytes.pop(_id, 0)
        self.active_bundle[_id] = ActiveItem(flattened_item = flattened_item, data_model = None)
        self.item_id_to_bundle_id[_id] = -1
        self._indexing_dirty = True
        if self.cache_on_save and self.decoded_cache is not None and (
            self.decoded_max_size is None or item_content is None or len(item_content) <= self.decoded_max_size
        ):
            self.decoded_cache.put(_id, item_content)
        self.active_bundle_length += len(flattened_item)
        if self.max_bytes is not None:
            item_bytes = self.estimate_flattened_bytes(flattened_item)
            self.active_item_bytes[_id] = item_bytes
            self.active_bundle_bytes += item_bytes
        if (
            self.active_bundle_length > self.max_rows
            or (self.max_bytes is not None and self.active_bundle_bytes >= self.max_bytes)
        ):
            self.export()
        return item_content

    def export(self):
        if self.active_bundle_length > 0:
            new_bundle_id = self.new_bundle_id()
            bundle_path = f"{self.bundle_path_summary}.bundle{new_bundle_id}"
            bundle_df = None
            if not self.cache_on_export and self._export_active_bundle_direct(bundle_path):
                saved = True
            else:
                bundle_df = self.convert_active_bundle_to_dataframe()
                saved = bundle_df.save(bundle_path)
            if not saved or not os.path.exists(bundle_path):
                util.error(f"Failed to export bundle to {bundle_path}; clearing corrupted active bundle.")
                for item_id in self.active_bundle:
                    self.item_id_to_bundle_id.pop(item_id, None)
                self.active_bundle = {}
                self.active_bundle_length = 0
                self.active_bundle_bytes = 0
                self.active_item_bytes = {}
                self._indexing_dirty = True
                return

            if self.cache_on_export and bundle_df is not None:
                self.bundle_cache.put(new_bundle_id, bundle_df)
            for item_id in self.active_bundle:
                self.item_id_to_bundle_id[item_id] = new_bundle_id
            if self._shard_written_bundles is not None:
                for item_id in self.active_bundle:
                    self._shard_written_bundles[item_id] = new_bundle_id

            self.active_bundle = {}
            self.active_bundle_length = 0
            self.active_bundle_bytes = 0
            self.active_item_bytes = {}
            self._indexing_dirty = True

        #self.item_cache.clean()

    _coerce_callsite_keys = False

    def _export_indexing_sqlite(self):
        if not self.item_id_to_bundle_id:
            if self.metadata_store.exists():
                with self.metadata_store.write_session() as sess:
                    sess.conn().execute(
                        "DELETE FROM loader_bundle_index WHERE loader_name = ?",
                        (self.loader_name,),
                    )
            self._indexing_dirty = False
            return
        coerce = self._coerce_callsite_keys
        rows = []
        for key, value in self.item_id_to_bundle_id.items():
            bid = int(value)
            if bid < 0:
                continue
            key_kind, item_key = _encode_index_key(key, coerce_callsite=coerce)
            rows.append((self.loader_name, key_kind, item_key, bid))
        with self.metadata_store.write_session() as sess:
            conn = sess.conn()
            conn.execute(
                "DELETE FROM loader_bundle_index WHERE loader_name = ?",
                (self.loader_name,),
            )
            conn.executemany(
                "INSERT OR REPLACE INTO loader_bundle_index(loader_name, key_kind, item_key, bundle_id) VALUES (?, ?, ?, ?)",
                rows,
            )
        self._indexing_dirty = False

    def _restore_indexing_sqlite(self):
        coerce = self._coerce_callsite_keys
        with self.metadata_store.read_session() as conn:
            if conn is None:
                return False
            rows = conn.execute(
                "SELECT key_kind, item_key, bundle_id FROM loader_bundle_index WHERE loader_name = ?",
                (self.loader_name,),
            ).fetchall()
        for key_kind, item_key, bundle_id in rows:
            decoded_key = _decode_index_key(key_kind, item_key, coerce_callsite=coerce)
            bid = int(bundle_id)
            self.item_id_to_bundle_id[decoded_key] = bid
            self.bundle_count = max(self.bundle_count, bid + 1)
        self._indexing_dirty = False
        self._index_lazy = False
        self._index_miss_cache.clear()
        return True

    def export_indexing(self):
        if not self._indexing_dirty:
            return
        if self.metadata_store is not None:
            self._export_indexing_sqlite()
            return
        results = []
        for (key, value) in self.item_id_to_bundle_id.items():
            if int(value) < 0:
                continue
            results.append([key, value])

        DataModel(results, columns = schema.loader_indexing_schema).save(self.loader_indexing_path)
        self._indexing_dirty = False

    def restore_indexing(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            if self._restore_indexing_sqlite():
                return
        if not os.path.exists(self.loader_indexing_path):
            return

        df = DataModel().load(self.loader_indexing_path)
        for row in df:
            data = row.raw_data()
            # TODO
            #  TEMPORARY FIX, EXPECTED TO BE IMPROVED LATER
            #  This is due to pandas feather format saving tuples but loading numpy.ndarray
            try:
                self.item_id_to_bundle_id[data[0]] = data[1]
                self.bundle_count = max(self.bundle_count, data[1] + 1)
            except TypeError:
                key_tuple = tuple(data[0])
                self.item_id_to_bundle_id[key_tuple] = data[1]
                self.bundle_count = max(self.bundle_count, data[1] + 1)
        self._indexing_dirty = False


class UnitLevelLoader(GeneralLoader):
    """
    This loader is used to manage unit-level data content
    """
    def query_flattened_item_when_loading(self, unit_id, bundle_data):
        flattened_item = bundle_data.query_index_column_value("unit_id", unit_id)
        return flattened_item

    def flatten_item_when_saving(self, unit_id, item_content):
        results = []
        for item in item_content:
            to_dict_result = item
            if not isinstance(item, dict):
                to_dict_result = item.to_dict()
            if "unit_id" not in to_dict_result:
                to_dict_result["unit_id"] = unit_id
            results.append(to_dict_result)
        return results


class OneToManyMapLoader:
    _missing_many_default = -1

    def __init__(self, path, schema, metadata_store=None, map_name=None, key_is_str=False):
        self.path = path
        self.schema = schema
        self.metadata_store = metadata_store
        self.map_name = map_name or os.path.basename(path)
        self.key_is_str = key_is_str
        self.one_to_many = {}
        self.many_to_one = {}
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False
        self._missing_ones = set()
        self._missing_manys = set()

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False
        self._dirty = False
        self._missing_ones.clear()
        self._missing_manys.clear()

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def save(self, one, many):
        self._ensure_restored()
        if many is None:
            return
        if isinstance(many, (int, float, numpy.integer, numpy.floating)):
            self.one_to_many[one] = [many]
            self.many_to_one[many] = one
            self._dirty = True
            return
        if len(many) == 0:
            return

        if isinstance(many, (set, numpy.ndarray)):
            many = list(many)

        self.one_to_many[one] = many

        if isinstance(many, str):
            self.many_to_one[many] = one
        else:
            for each_id in many:
                self.many_to_one[each_id] = one
        self._dirty = True

    def convert_one_to_many(self, one):
        if one in self.one_to_many:
            return self.one_to_many[one]
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if one in self._missing_ones:
                return []
            conn = self.metadata_store.query_conn()
            if conn is None:
                return []
            if self.key_is_str:
                if not isinstance(one, str):
                    return []
                rows = conn.execute(
                    "SELECT item_id FROM name_to_id_map WHERE map_name = ? AND name = ? ORDER BY rowid",
                    (self.map_name, one),
                ).fetchall()
            else:
                if isinstance(one, bool) or not isinstance(one, (int, numpy.integer)):
                    return []
                rows = conn.execute(
                    "SELECT many_id FROM one_to_many_int WHERE map_name = ? AND one_id = ? ORDER BY rowid",
                    (self.map_name, int(one)),
                ).fetchall()
            if rows:
                vals = [r[0] for r in rows]
                self.one_to_many[one] = vals
                for v in vals:
                    self.many_to_one[v] = one
                return vals
            if len(self._missing_ones) > 8192:
                self._missing_ones.clear()
            self._missing_ones.add(one)
        return []

    def convert_many_to_one(self, item_in_many):
        if item_in_many in self.many_to_one:
            return self.many_to_one[item_in_many]
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if item_in_many in self._missing_manys:
                return self._missing_many_default
            if isinstance(item_in_many, bool) or not isinstance(item_in_many, (int, numpy.integer)):
                return self._missing_many_default
            conn = self.metadata_store.query_conn()
            if conn is None:
                return self._missing_many_default
            if self.key_is_str:
                row = conn.execute(
                    "SELECT name FROM name_to_id_map WHERE map_name = ? AND item_id = ? LIMIT 1",
                    (self.map_name, int(item_in_many)),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT one_id FROM one_to_many_int WHERE map_name = ? AND many_id = ? LIMIT 1",
                    (self.map_name, int(item_in_many)),
                ).fetchone()
            if row is not None:
                val = row[0]
                self.many_to_one[item_in_many] = val
                return val
            if len(self._missing_manys) > 8192:
                self._missing_manys.clear()
            self._missing_manys.add(item_in_many)
        return self._missing_many_default

    def get_all_items_in_many(self):
        self._ensure_restored()
        return self.many_to_one.keys()

    def export(self):
        if not self._dirty or len(self.one_to_many) == 0:
            return

        if self.metadata_store is not None:
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                if self.key_is_str:
                    conn.execute("DELETE FROM name_to_id_map WHERE map_name = ?", (self.map_name,))
                    rows = [
                        (self.map_name, str(one), int(item_id))
                        for one, many in self.one_to_many.items()
                        for item_id in many
                    ]
                    if rows:
                        conn.executemany(
                            "INSERT INTO name_to_id_map(map_name, name, item_id) VALUES (?, ?, ?)",
                            rows,
                        )
                else:
                    conn.execute("DELETE FROM one_to_many_int WHERE map_name = ?", (self.map_name,))
                    rows = [
                        (self.map_name, int(one), int(item_id))
                        for one, many in self.one_to_many.items()
                        for item_id in many
                    ]
                    if rows:
                        conn.executemany(
                            "INSERT INTO one_to_many_int(map_name, one_id, many_id) VALUES (?, ?, ?)",
                            rows,
                        )
            self._dirty = False
            return

        results = []
        for (one, many) in self.one_to_many.items():
            results.append([one, many])
        DataModel(results, columns = self.schema).save(self.path)
        self._dirty = False

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    if self.key_is_str:
                        rows = conn.execute(
                            "SELECT name, item_id FROM name_to_id_map WHERE map_name = ? ORDER BY rowid",
                            (self.map_name,),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            "SELECT one_id, many_id FROM one_to_many_int WHERE map_name = ? ORDER BY rowid",
                            (self.map_name,),
                        ).fetchall()
                    self.one_to_many = {}
                    self.many_to_one = {}
                    for one, item_in_many in rows:
                        self.one_to_many.setdefault(one, []).append(item_in_many)
                        self.many_to_one[item_in_many] = one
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
            one, many = row.raw_data()
            if isinstance(many, numpy.ndarray):
                many = many.tolist()
            elif not isinstance(many, (list, tuple, set)):
                many = [many] if many is not None else []
            self.one_to_many[one] = many
            for item_in_many in many:
                self.many_to_one[item_in_many] = one
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True
        self._missing_ones.clear()
        self._missing_manys.clear()


class MethodLevelAnalysisResultLoader(GeneralLoader):
    _coerce_callsite_keys = True

    def query_flattened_item_when_loading(self, _id, bundle_data):
        if type(_id) == tuple:
            flattened_item = bundle_data.query_index_column_value("hash_id", hash(_id))
        elif hasattr(_id, 'caller_id') and hasattr(_id, 'call_stmt_id') and hasattr(_id, 'callee_id'):
            flattened_item = bundle_data.query_index_column_value("hash_id", hash(_id))
        else:
            flattened_item = bundle_data.query_index_column_value("method_id", _id)
        return flattened_item

    def export_indexing(self):
        if not self._indexing_dirty:
            return
        if self.metadata_store is not None:
            self._export_indexing_sqlite()
            return
        results = []
        for (key, value) in self.item_id_to_bundle_id.items():
            if isinstance(key, CallSite):
                serializable_key = key.to_tuple()
            else:
                serializable_key = key
            results.append([serializable_key, value])

        DataModel(results, columns = schema.loader_indexing_schema).save(self.loader_indexing_path)
        self._indexing_dirty = False

    def restore_indexing(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            if self._restore_indexing_sqlite():
                return
        if not os.path.exists(self.loader_indexing_path):
            return

        df = DataModel().load(self.loader_indexing_path)
        for row in df:
            data = row.raw_data()
            key = data[0]
            if isinstance(key, (list, numpy.ndarray)):
                key = tuple(key)
            if isinstance(key, tuple) and len(key) == 3:
                try:
                    key = CallSite(key[0], key[1], key[2])
                except (TypeError, IndexError):
                    pass
            try:
                self.item_id_to_bundle_id[key] = data[1]
                self.bundle_count = max(self.bundle_count, data[1] + 1)
            except TypeError:
                key = tuple(key)
                self.item_id_to_bundle_id[key] = data[1]
                self.bundle_count = max(self.bundle_count, data[1] + 1)
        self._indexing_dirty = False
