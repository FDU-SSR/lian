#!/usr/bin/env python3

import copy
import dataclasses
import numpy

from lian.config.constants import CALLEE_TYPE
from lian.util import util
from lian.common_structs.state_space import AccessPoint

@dataclasses.dataclass
class SimplyGroupedMethodTypes:
    no_callees: set
    only_direct_callees: set
    mixed_direct_callees: set
    only_dynamic_callees: set
    containing_dynamic_callees: set
    containing_error_callees: set

    def to_dict(self):
        return {
            "no_callees": list(self.no_callees),
            "only_direct_callees": list(self.only_direct_callees),
            "mixed_direct_callees": list(self.mixed_direct_callees),
            "only_dynamic_callees": list(self.only_dynamic_callees),
            "containing_dynamic_callees": list(self.containing_dynamic_callees),
            "containing_error_callees": list(self.containing_error_callees)
        }

    def __repr__(self) -> str:
        return f"no_callees: {self.no_callees}\n" \
            f"only_direct_callees: {self.only_direct_callees}\n" \
            f"mixed_direct_callees: {self.mixed_direct_callees}\n" \
            f"only_dynamic_callees: {self.only_dynamic_callees}\n" \
            f"containing_dynamic_callees: {self.containing_dynamic_callees}\n" \
            f"containing_error_callees: {self.containing_error_callees}"

    def get_methods_with_direct_call(self):
        return [
            *self.no_callees,
            *self.only_direct_callees,
            # *self.mixed_direct_callees,
            # *self.only_dynamic_callees,
            # *self.containing_error_callees
        ]

    def get_methods_with_dynamic_call(self):
        return [
            *self.mixed_direct_callees,
            *self.only_dynamic_callees,
            *self.containing_error_callees
        ]

@dataclasses.dataclass
class MethodDefUseSummary:
    method_id: int = -1
    parameter_symbol_ids: set[tuple] = dataclasses.field(default_factory=set)
    local_symbol_ids: set[int] = dataclasses.field(default_factory=set)
    defined_external_symbol_ids: set[int] = dataclasses.field(default_factory=set)
    used_external_symbol_ids: set[int] = dataclasses.field(default_factory=set)
    return_symbol_ids: set[int] = dataclasses.field(default_factory=set)
    this_symbol_id : int = -1

    def to_dict(self):
        return {
            "method_id": self.method_id,
            "parameter_symbol_ids": self.parameter_symbol_ids,
            "local_symbol_ids": self.local_symbol_ids,
            "defined_external_symbol_ids": self.defined_external_symbol_ids,
            "used_external_symbol_ids": self.used_external_symbol_ids,
            "return_symbol_ids": self.return_symbol_ids,
            "this_symbol_id":self.this_symbol_id,
        }

    def __str__(self):
        return  f"method_id={self.method_id}, " \
                f"parameter_symbol_ids={self.parameter_symbol_ids}, " \
                f"local_symbol_ids={self.local_symbol_ids}, " \
                f"defined_external_symbol_ids={self.defined_external_symbol_ids}, " \
                f"used_external_symbol_ids={self.used_external_symbol_ids}, " \
                f"return_symbol_ids={self.return_symbol_ids}, "\
                f"this_symbol_id={self.this_symbol_id}"


    def copy(self):
        return MethodDefUseSummary(
            method_id = self.method_id,
            parameter_symbol_ids = self.parameter_symbol_ids.copy(),
            local_symbol_ids = self.local_symbol_ids.copy(),
            defined_external_symbol_ids = self.defined_external_symbol_ids.copy(),
            used_external_symbol_ids = self.used_external_symbol_ids.copy(),
            return_symbol_ids = self.return_symbol_ids.copy(),
            this_symbol_id = self.this_symbol_id
        )

def _copy_int_set_dict(d):
    return {k: v.copy() if isinstance(v, set) else copy.deepcopy(v) for k, v in d.items()}

@dataclasses.dataclass
class MethodSummaryTemplate:
    key: int = -1
    parameter_symbols: dict[int, set[int]] = dataclasses.field(default_factory=dict)
    defined_external_symbols: dict[int, set[int]] = dataclasses.field(default_factory=dict)
    used_external_symbols: dict[int, set[int]] = dataclasses.field(default_factory=dict)
    return_symbols: dict[int, set[int]] = dataclasses.field(default_factory=dict)
    key_dynamic_content: dict[int, set[int]] = dataclasses.field(default_factory=dict)
    dynamic_call_stmts: set[int] = dataclasses.field(default_factory=set)
    this_symbols : dict[int, set[int]] = dataclasses.field(default_factory=dict)
    external_symbol_to_state : dict[int, int] = dataclasses.field(default_factory=dict)
    raw_to_new_index: dict[int, int] = dataclasses.field(default_factory=dict) # Mapping from the original index in the full space to the new index in the compact space
    index_to_default_value: dict[int, int] = dataclasses.field(default_factory=dict) # index -> default_value_symbol_id  mapping

    def copy(self):
        summary = MethodSummaryTemplate(
            key = self.key,
            parameter_symbols = _copy_int_set_dict(self.parameter_symbols),
            defined_external_symbols = _copy_int_set_dict(self.defined_external_symbols),
            used_external_symbols = _copy_int_set_dict(self.used_external_symbols),
            return_symbols = _copy_int_set_dict(self.return_symbols),
            key_dynamic_content = _copy_int_set_dict(self.key_dynamic_content),
            dynamic_call_stmts = self.dynamic_call_stmts.copy(),
            this_symbols = _copy_int_set_dict(self.this_symbols),
            external_symbol_to_state = self.external_symbol_to_state.copy(),
            raw_to_new_index = self.raw_to_new_index.copy(),
            index_to_default_value = self.index_to_default_value.copy()
        )
        return summary

    def convert_parameter_dict_to_list(self, d: dict):
        if len(d) == 0:
            return []

        results = []
        for key in sorted(d.keys()):
            index_set = d[key]
            for index in index_set:
                new_index = self.raw_to_new_index.get(index, index)
                default_value_symbol_id = self.index_to_default_value.get(index, -1)

                if default_value_symbol_id != -1:
                    results.append((key, index, new_index, default_value_symbol_id))
                else:
                    results.append((key, index, new_index))
        return results

    def convert_dict_to_list(self, d: dict):
        if len(d) == 0:
            return []

        results = []
        for key in sorted(d.keys()):
            if isinstance(d[key], (int, numpy.int64)):
                results.append((key, d[key]))
                continue
            index_set = d[key]
            for index in index_set:
                new_index = self.raw_to_new_index.get(index, index)
                results.append((key, index, new_index))
        return results

    def to_dict(self):
        return {
            "method_id": self.key,
            "parameter_symbols": self.convert_parameter_dict_to_list(self.parameter_symbols),
            "defined_external_symbols": self.convert_dict_to_list(self.defined_external_symbols),
            "used_external_symbols": self.convert_dict_to_list(self.used_external_symbols),
            "return_symbols": self.convert_dict_to_list(self.return_symbols),
            "key_dynamic_content": self.convert_dict_to_list(self.key_dynamic_content),
            "dynamic_call_stmts": self.dynamic_call_stmts,
            "this_symbols": self.convert_dict_to_list(self.this_symbols),
            "external_symbol_to_state":self.convert_dict_to_list(self.external_symbol_to_state)
        }

    def __str__(self):
        return  f"method_id={self.key}, " \
                f"parameter_symbols={self.parameter_symbols}, " \
                f"defined_external_symbols={self.defined_external_symbols}, " \
                f"key_dynamic_content={self.key_dynamic_content}, " \
                f"used_external_symbols={self.used_external_symbols}, " \
                f"return_symbols={self.return_symbols}, "\
                f"dynamic_call_stmts={self.dynamic_call_stmts}, " \
                f"this_symbols={self.this_symbols}, "\
                f"external_symbol_to_state={self.external_symbol_to_state}"

    def get_important_symbol_records(self):
        return [self.parameter_symbols, self.defined_external_symbols, self.used_external_symbols, self.return_symbols, self.key_dynamic_content, self.this_symbols]

    def adjust_ids(self, old_index_to_new_index):
        previous_raw_to_new_index = self.raw_to_new_index.copy()
        updated_raw_to_new_index = {}
        for content_record in self.get_important_symbol_records():
            for symbol_id in content_record:
                for raw_index in content_record[symbol_id]:
                    if raw_index in updated_raw_to_new_index:
                        continue
                    current_index = previous_raw_to_new_index.get(
                        raw_index, raw_index
                    )
                    updated_raw_to_new_index[raw_index] = (
                        util.map_index_to_new_index(
                            current_index, old_index_to_new_index
                        )
                    )
        self.raw_to_new_index.update(updated_raw_to_new_index)

@dataclasses.dataclass
class DeferredIndexUpdate:
    state_index : int
    state_symbol_id : int
    stmt_id : int
    arg_state_indexes: set[int] = dataclasses.field(default_factory=set)
    access_path:list[AccessPoint] = dataclasses.field(default_factory=list)
    set_to_update: set[int] = dataclasses.field(default_factory=set)


    def __eq__(self, other):
        if not isinstance(other, DeferredIndexUpdate):
            return False
        return (
            self.state_index == other.state_index and
            self.access_path == other.access_path and
            self.state_symbol_id == other.state_symbol_id and
            self.stmt_id == other.stmt_id and
            self.arg_state_indexes == other.arg_state_indexes
        )

    def __hash__(self):
        return hash((self.state_index, self.state_symbol_id, self.stmt_id))


DeferedIndexUpdate = DeferredIndexUpdate

@dataclasses.dataclass
class MethodSummaryInstance(MethodSummaryTemplate):
    def __post_init__(self):
        self.call_site = self.key
        self.caller_id = self.call_site.caller_id
        self.call_stmt_id = self.call_site.call_stmt_id
        self.method_id = self.call_site.callee_id

    def copy_template_to_instance(self, summary_template: MethodSummaryTemplate):
        self.key = summary_template.key
        # self.parameter_symbols = summary_template.parameter_symbols
        # self.defined_external_symbols = summary_template.defined_external_symbols
        self.used_external_symbols = summary_template.used_external_symbols
        # self.return_symbols = summary_template.return_symbols
        self.key_dynamic_content = summary_template.key_dynamic_content
        self.dynamic_call_stmts = summary_template.dynamic_call_stmts
        self.resolver_result = {}
        # self.this_symbols = summary_template.this_symbols

    def copy(self):
        summary = MethodSummaryInstance(
            key=self.call_site,
            parameter_symbols=_copy_int_set_dict(self.parameter_symbols),
            defined_external_symbols=_copy_int_set_dict(self.defined_external_symbols),
            used_external_symbols=_copy_int_set_dict(self.used_external_symbols),
            return_symbols=_copy_int_set_dict(self.return_symbols),
            key_dynamic_content=_copy_int_set_dict(self.key_dynamic_content),
            dynamic_call_stmts=self.dynamic_call_stmts.copy(),
            this_symbols=_copy_int_set_dict(self.this_symbols),
            external_symbol_to_state=self.external_symbol_to_state.copy(),
            raw_to_new_index=self.raw_to_new_index.copy(),
            index_to_default_value=self.index_to_default_value.copy(),
        )
        return summary

    def to_dict(self):
        return {
            "caller_id": self.caller_id,
            "call_stmt_id": self.call_stmt_id,
            "method_id": self.method_id,
            "parameter_symbols": self.convert_parameter_dict_to_list(self.parameter_symbols),
            "defined_external_symbols": self.convert_dict_to_list(self.defined_external_symbols),
            "used_external_symbols": self.convert_dict_to_list(self.used_external_symbols),
            "return_symbols": self.convert_dict_to_list(self.return_symbols),
            "key_dynamic_content": self.convert_dict_to_list(self.key_dynamic_content),
            "dynamic_call_stmts": self.dynamic_call_stmts,
            "this_symbols": self.convert_dict_to_list(self.this_symbols),
            "external_symbol_to_state":self.convert_dict_to_list(self.external_symbol_to_state)
        }

@dataclasses.dataclass
class MethodInternalCallee:
    method_id: int = -1
    callee_type: int = CALLEE_TYPE.DIRECT_CALLEE
    stmt_id: int = -1
    callee_symbol_id: int = -1
    callee_symbol_index: int = -1

    def to_dict(self):
        return {
            "method_id": self.method_id,
            "callee_type": self.callee_type,
            "stmt_id": self.stmt_id,
            "callee_symbol_id": self.callee_symbol_id,
            "callee_symbol_index": self.callee_symbol_index
        }

    def __hash__(self):
        return hash((self.callee_type, self.stmt_id, self.callee_symbol_id, self.callee_symbol_index))

    def __eq__(self, other):
        if not isinstance(other, MethodInternalCallee):
            return False

        return (self.callee_type == other.callee_type) \
            and (self.stmt_id == other.stmt_id) \
            and (self.callee_symbol_id == other.callee_symbol_id) \
            and (self.callee_symbol_index == other.callee_symbol_index)

@dataclasses.dataclass
class SummaryData:
    summary: object = None
    s2space: object = None
