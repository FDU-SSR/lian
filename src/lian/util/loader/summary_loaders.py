#!/usr/bin/env python3

import ast
import json

import numpy

from lian.config import config
from lian.util import util
from lian.util.data_model import DataModel
from lian.common_structs import (
    AccessPoint,
    CallSite,
    MethodDefUseSummary,
    MethodInternalCallee,
    MethodSummaryInstance,
    MethodSummaryTemplate,
    ParameterMapping,
)
from lian.util.loader.base import MethodLevelAnalysisResultLoader, _iter_loader_columns


class CalleeParameterMapping(MethodLevelAnalysisResultLoader):
    def __init__(self, options, item_schema, bundle_path_summary, item_cache_capacity, bundle_cache_capacity, cache_on_export=True, max_rows=None):
        super().__init__(
            options,
            item_schema,
            bundle_path_summary,
            item_cache_capacity,
            bundle_cache_capacity,
            cache_on_export=cache_on_export,
            max_rows=max_rows,
        )
        self.decoded_item_cache = util.LRUCache(item_cache_capacity)

    @staticmethod
    def copy_parameter_mapping(parameter_mapping):
        return parameter_mapping.copy()

    @staticmethod
    def _parse_access_point(raw_str):
        try:
            point = json.loads(raw_str)
        except (json.JSONDecodeError, ValueError, TypeError):
            point = ast.literal_eval(raw_str)
        return AccessPoint(
            kind=point["kind"],
            key=point["key"],
            state_id=point["state_id"],
        )

    def save(self, _id, item_content):
        self.decoded_item_cache.remove(_id)
        return super().save(_id, item_content)

    def get_item_by_id(self, _id):
        if not self.item_cache.contain(_id) and self.item_id_to_bundle_id.get(_id) == -1:
            active = self.active_bundle.get(_id)
            if active is not None and active.data_model is None:
                cached_item = self.decoded_item_cache.get(_id)
                if cached_item is not None and cached_item[0] is active.flattened_item:
                    decoded_item = cached_item[1]
                else:
                    decoded_item = tuple(self.unflatten_item_dataframe_when_loading(_id, active.flattened_item))
                    self.decoded_item_cache.put(_id, (active.flattened_item, decoded_item))
                return [self.copy_parameter_mapping(item) for item in decoded_item]

        item_df = self.get_raw_item_by_id(_id)
        if item_df is None:
            return None
        if not isinstance(item_df, DataModel):
            if util.is_empty(item_df):
                item_df = DataModel([])
            else:
                return item_df

        cached_item = self.decoded_item_cache.get(_id)
        if cached_item is not None and cached_item[0] is item_df:
            decoded_item = cached_item[1]
        else:
            decoded_item = tuple(self.unflatten_item_dataframe_when_loading(_id, item_df))
            self.decoded_item_cache.put(_id, (item_df, decoded_item))

        return [self.copy_parameter_mapping(item) for item in decoded_item]

    def remove_unit_id(self, _id):
        self.decoded_item_cache.remove(_id)
        return super().remove_unit_id(_id)

    def unflatten_item_dataframe_when_loading(self, _id, flattened_item):
        parameter_mapping_list = []
        cols = (
            "arg_access_path",
            "parameter_access_path",
            "arg_index_in_space",
            "arg_state_id",
            "arg_source_symbol_id",
            "parameter_symbol_id",
            "parameter_type",
            "is_default_value",
        )
        for (
            access_path_str_list,
            parameter_access_point_str,
            arg_index_in_space,
            arg_state_id,
            arg_source_symbol_id,
            parameter_symbol_id,
            parameter_type,
            is_default_value,
        ) in _iter_loader_columns(flattened_item, cols):
            arg_access_path = []
            if access_path_str_list is not None:
                for access_path_point_str in access_path_str_list:
                    if util.is_available(access_path_point_str):
                        arg_access_path.append(self._parse_access_point(access_path_point_str))

            parameter_access_path = (
                self._parse_access_point(parameter_access_point_str)
                if util.is_available(parameter_access_point_str)
                else AccessPoint()
            )

            parameter_mapping_list.append(
                ParameterMapping(
                    arg_index_in_space=arg_index_in_space,
                    arg_state_id=arg_state_id,
                    arg_source_symbol_id=arg_source_symbol_id,
                    parameter_symbol_id=parameter_symbol_id,
                    arg_access_path=arg_access_path,
                    parameter_type=parameter_type,
                    parameter_access_path=parameter_access_path,
                    is_default_value=is_default_value,
                )
            )
        return parameter_mapping_list

    def flatten_item_when_saving(self, _id, parameter_mapping_list: list[ParameterMapping]):
        all_parameter_mapping = []
        for parameter_mapping in parameter_mapping_list:
            record = parameter_mapping.to_dict(_id)
            all_parameter_mapping.append(record)
        return all_parameter_mapping


class MethodDefUseSummaryLoader:
    def __init__(self, path):
        self.method_summary_records = {}
        self._normalized_summary_cache = util.LRUCache(
            config.LRU_CACHE_CAPACITY
        )
        self.path = path

    @staticmethod
    def _as_collection(value):
        if value is None:
            return ()
        if isinstance(value, numpy.ndarray):
            value = value.tolist()
        if isinstance(value, (list, tuple, set)):
            return value
        if isinstance(value, (float, numpy.floating)) and numpy.isnan(value):
            return ()
        return (value,)

    @classmethod
    def _normalize_id_set(cls, values):
        return {int(value) for value in cls._as_collection(values)}

    @classmethod
    def _normalize_parameter_symbol_ids(cls, values):
        values = cls._as_collection(values)
        if len(values) == 2 and all(
            not isinstance(value, (list, tuple, numpy.ndarray))
            for value in values
        ):
            values = (values,)

        normalized = set()
        for pair in values:
            if isinstance(pair, numpy.ndarray):
                pair = pair.tolist()
            if not isinstance(pair, (list, tuple)):
                raise TypeError(
                    "parameter_symbol_ids must contain two-element sequences"
                )
            if len(pair) != 2:
                raise ValueError(
                    "parameter_symbol_ids must contain exactly two values"
                )
            normalized.add((int(pair[0]), int(pair[1])))
        return normalized

    @classmethod
    def _normalize_summary(cls, summary):
        return MethodDefUseSummary(
            method_id=int(summary.method_id),
            parameter_symbol_ids=cls._normalize_parameter_symbol_ids(
                summary.parameter_symbol_ids
            ),
            local_symbol_ids=cls._normalize_id_set(summary.local_symbol_ids),
            defined_external_symbol_ids=cls._normalize_id_set(
                summary.defined_external_symbol_ids
            ),
            used_external_symbol_ids=cls._normalize_id_set(
                summary.used_external_symbol_ids
            ),
            return_symbol_ids=cls._normalize_id_set(summary.return_symbol_ids),
            this_symbol_id=int(summary.this_symbol_id),
        )

    def get_copy(self, method_id):
        summary = self._normalized_summary_cache.get(method_id)
        if summary is None:
            raw_summary = self.method_summary_records.get(method_id)
            if raw_summary is None:
                return MethodDefUseSummary()
            summary = self._normalize_summary(raw_summary)
            self._normalized_summary_cache.put(method_id, summary)
        return summary.copy()
    
    def get(self, method_id):
        return self.method_summary_records[method_id].get(method_id)

    def save(self, method_id, basic_method_summary: MethodDefUseSummary):
        self.method_summary_records[method_id] = basic_method_summary
        self._normalized_summary_cache.remove(method_id)

    def restore(self):
        # read file and convert to self.all_method_def_use
        df = DataModel().load(self.path)
        self.method_summary_records = {}
        self._normalized_summary_cache.clean()
        for row in df:
            self.method_summary_records[row.method_id] = MethodDefUseSummary(
                row.method_id,
                row.parameter_symbol_ids,
                row.local_symbol_ids,
                row.defined_external_symbol_ids,
                row.used_external_symbol_ids,
                row.return_symbol_ids,
                row.this_symbol_id
            )

    def export(self):
        if len(self.method_summary_records) == 0:
            return

        results = []
        for method_id in sorted(self.method_summary_records.keys()):
            summary = self.method_summary_records[method_id]
            results.append(summary.to_dict())
        DataModel(results).save(self.path)


class MethodSummaryLoader:
    def __init__(self, path):
        self.method_summary_records = {}
        self.path = path

    def get(self, _id):
        return self.method_summary_records.get(_id)

    def save(self, _id, method_summary):
        self.method_summary_records[_id] = method_summary

    def convert_list_to_dict(self, l, method_summary=None):
        if l is None:
            return {}
        if len(l) == 0:
            return {}

        results = {}
        for item in l:
            key = item[0]
            raw_index = item[1]
            new_index = item[2]
            if len(item) > 3:
                default_value_symbol_id = item[3]
            else:
                default_value_symbol_id = -1

            if key not in results:
                results[key] = set()
            results[key].add(raw_index)

            if method_summary is not None:
                if new_index != -1 and new_index != raw_index:
                    method_summary.raw_to_new_index[raw_index] = new_index
                if default_value_symbol_id != -1:
                    method_summary.index_to_default_value[raw_index] = default_value_symbol_id

        return results

    def restore(self):
        # read file and convert to self.all_method_def_use
        df = DataModel().load(self.path)
        for row in df:
            if row.caller_id:
                method_instance = MethodSummaryInstance(
                    key = CallSite(row.caller_id, row.call_stmt_id, row.method_id),
                    parameter_symbols = {},
                    defined_external_symbols = {},
                    used_external_symbols = {},
                    return_symbols = {},
                    key_dynamic_content = {},
                    dynamic_call_stmts = row.dynamic_call_stmts,
                    this_symbols = {}
                )
                method_instance.parameter_symbols = self.convert_list_to_dict(row.parameter_symbols, method_instance)
                method_instance.defined_external_symbols = self.convert_list_to_dict(row.defined_external_symbols, method_instance)
                method_instance.used_external_symbols = self.convert_list_to_dict(row.used_external_symbol_ids, method_instance)
                method_instance.return_symbols = self.convert_list_to_dict(row.return_symbols, method_instance)
                method_instance.key_dynamic_content = self.convert_list_to_dict(row.key_dynamic_content, method_instance)
                method_instance.this_symbols = self.convert_list_to_dict(row.this_symbols, method_instance)
                self.method_summary_records[(row.caller_id, row.call_stmt_id, row.method_id)] = method_instance
            else:
                method_summary = MethodSummaryTemplate(
                    key = row.method_id,
                    parameter_symbols = {},
                    defined_external_symbols = {},
                    used_external_symbols = {},
                    return_symbols = {},
                    key_dynamic_content = {},
                    dynamic_call_stmts = row.dynamic_call_stmts,
                    this_symbols = {}
                )
                method_summary.parameter_symbols = self.convert_list_to_dict(row.parameter_symbols, method_summary)
                method_summary.defined_external_symbols = self.convert_list_to_dict(row.defined_external_symbols, method_summary)
                method_summary.used_external_symbols = self.convert_list_to_dict(row.used_external_symbol_ids, method_summary)
                method_summary.return_symbols = self.convert_list_to_dict(row.return_symbols, method_summary)
                method_summary.key_dynamic_content = self.convert_list_to_dict(row.key_dynamic_content, method_summary)
                method_summary.this_symbols = self.convert_list_to_dict(row.this_symbols, method_summary)
                self.method_summary_records[row.method_id] = method_summary

    def export(self):
        if len(self.method_summary_records) == 0:
            return

        results = []
        for method_id in sorted(self.method_summary_records.keys()):
            summary = self.method_summary_records[method_id]
            results.append(summary.to_dict())
        DataModel(results).save(self.path)


class MethodInternalCalleesLoader:
    def __init__(self, path):
        self.path = path
        self.method_internal_callees_records = {}

    def get(self, method_id):
        return self.method_internal_callees_records.get(method_id)

    def save(self, method_id, method_internal_callees):
        self.method_internal_callees_records[method_id] = method_internal_callees

    def restore(self):
        # read file and convert to self.all_method_def_use
        df = DataModel().load(self.path)
        for row in df:
            callee = MethodInternalCallee(
                row.method_id,
                row.callee_type,
                row.stmt_id,
                row.callee_symbol_id,
                row.callee_symbol_index
            )
            if callee.method_id not in self.method_internal_callees_records:
                self.method_internal_callees_records[callee.method_id] = set()
            self.method_internal_callees_records[callee.method_id].add(callee)

    def export(self):
        if len(self.method_internal_callees_records) == 0:
            return

        results = []
        for callee_set in self.method_internal_callees_records.values():
            for callee in callee_set:
                results.append(callee.to_dict())
        DataModel(results).save(self.path)
