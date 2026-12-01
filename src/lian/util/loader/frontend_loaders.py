#!/usr/bin/env python3

import os

from lian.config import config
from lian.config.constants import LIAN_SYMBOL_KIND
from lian.util import util
from lian.util.data_model import DataModel
from lian.util.loader.base import UnitLevelLoader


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
    def export(self):
        if self.active_bundle_length > 0:
            new_bundle_id = self.new_bundle_id()
            bundle_df = self.convert_active_bundle_to_dataframe()
            bundle_path = f"{self.bundle_path_summary}.bundle{new_bundle_id}"
            saved = bundle_df.save(bundle_path)
            if saved is None or not os.path.exists(bundle_path):
                return

            for item_id, bundle_id in self.item_id_to_bundle_id.items():
                if bundle_id == -1:
                    self.item_id_to_bundle_id[item_id] = new_bundle_id

            self.active_bundle = {}
            self.active_bundle_length = 0
            self._indexing_dirty = True


class UniqueSymbolIDAssignerLoader:
    def __init__(self, path):
        self.path = path
        self.negative_symbol_id = config.BUILTIN_SYMBOL_START_ID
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
        self.negative_symbol_id -= 1
        return self.negative_symbol_id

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
