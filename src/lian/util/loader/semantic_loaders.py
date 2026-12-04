#!/usr/bin/env python3

import ast
import json

import numpy
import pandas as pd

from lian.config import config
from lian.config.constants import ACCESS_POINT_KIND, SYMBOL_OR_STATE
from lian.util import util
from lian.util.data_model import DataModel
from lian.common_structs import (
    AccessPoint,
    BitVectorManager,
    CallSite,
    MethodDefUseSummary,
    MethodInternalCallee,
    MethodSummaryInstance,
    MethodSummaryTemplate,
    ParameterMapping,
    State,
    StateDefNode,
    StmtStatus,
    Symbol,
    SymbolDefNode,
    SymbolStateSpace,
)
from lian.util.loader.base import (
    MethodLevelAnalysisResultLoader,
    _iter_loader_columns,
    json_dict_value_list_to_set_hook,
)


class BitVectorManagerLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True

    def unflatten_item_dataframe_when_loading(self, _id, flattened_item):
        manager = BitVectorManager()
        counter = 0
        id_to_bit_pos = {}
        bit_pos_to_id = {}
        if isinstance(flattened_item, list):
            for row in flattened_item:
                counter += 1
                bit_id = None
                state_id = row.get("state_id")
                symbol_id = row.get("symbol_id")
                if state_id:
                    bit_id = StateDefNode(index=int(row["index"]), state_id=int(state_id), stmt_id=int(row["stmt_id"]))
                elif symbol_id:
                    bit_id = SymbolDefNode(index=int(row["index"]), symbol_id=int(symbol_id), stmt_id=int(row["stmt_id"]))
                if not bit_id:
                    continue
                bit_pos = int(row["bit_pos"])
                bit_pos_to_id[bit_pos] = bit_id
                id_to_bit_pos[bit_id] = bit_pos
            manager.counter = max(bit_pos_to_id) + 1 if bit_pos_to_id else 1
            manager.id_to_bit_pos = id_to_bit_pos
            manager.bit_pos_to_id = bit_pos_to_id
            return manager
        for row in flattened_item:
            counter += 1
            bit_id = None
            if row.state_id:
                bit_id = StateDefNode(index = int(row.index), state_id = int(row.state_id), stmt_id = int(row.stmt_id))
            elif row.symbol_id:
                bit_id = SymbolDefNode(index = int(row.index), symbol_id = int(row.symbol_id), stmt_id = int(row.stmt_id))
            if not bit_id:
                continue
            bit_pos_to_id[int(row.bit_pos)] = bit_id
            id_to_bit_pos[bit_id] = int(row.bit_pos)
        manager.counter = counter
        manager.id_to_bit_pos = id_to_bit_pos
        manager.bit_pos_to_id = bit_pos_to_id
        return manager

    def flatten_item_when_saving(self, method_id, bit_vector_manager: BitVectorManager):
        return bit_vector_manager.to_dict(method_id)


class StmtStatusLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True
    _DELTA_MIN_BITS = 8

    def _copy_decoded_item(self, item):
        return {k: v.copy() for k, v in item.items()}

    def estimate_flattened_bytes(self, flattened_item) -> int:
        if not flattened_item:
            return 0
        total = 0
        for row in flattened_item:
            total += (
                len(row["in_symbol_bits"])
                + len(row["out_symbol_bits"])
                + len(row["in_state_bits"])
                + len(row["out_state_bits"])
            )
        return total

    def unflatten_item_dataframe_when_loading(self, method_id, flattened_item):
        stmt_to_status = {}
        sym_node_cache, state_node_cache = {}, {}
        sym_bits_str_cache, state_bits_str_cache = {}, {}
        prev_sym_set = set()
        prev_state_set = set()

        def _decode_node(item, cls, id_key, node_cache):
            if isinstance(item, list):
                key = (int(item[0]), int(item[1]), int(item[2]))
            else:
                key = (int(item["index"]), int(item[id_key]), int(item["stmt_id"]))
            node = node_cache.get(key)
            if node is None:
                node = cls(key[0], key[1], key[2])
                node_cache[key] = node
            return node

        def _parse_def_bits(raw_str, prev_set, cls, id_key, str_cache, node_cache):
            if not raw_str or raw_str == "[]":
                return set()
            if raw_str == "=":
                return set(prev_set)
            if raw_str[0] == "{":
                delta = json.loads(raw_str)
                cur = set(prev_set)
                for item in delta.get("r", ()):
                    cur.discard(_decode_node(item, cls, id_key, node_cache))
                for item in delta.get("a", ()):
                    cur.add(_decode_node(item, cls, id_key, node_cache))
                return cur
            cached = str_cache.get(raw_str)
            if cached is None:
                cached = tuple(
                    _decode_node(item, cls, id_key, node_cache)
                    for item in json.loads(raw_str)
                )
                str_cache[raw_str] = cached
            return set(cached)

        def _parse_int_list(raw):
            return [] if (not raw or raw == "[]") else json.loads(raw)

        cols = (
            "stmt_id",
            "defined_symbol",
            "used_symbols",
            "implicitly_defined_symbols",
            "implicitly_used_symbols",
            "in_symbol_bits",
            "out_symbol_bits",
            "defined_states",
            "in_state_bits",
            "out_state_bits",
            "field",
        )
        for (
            stmt_id,
            defined_symbol,
            used_symbols,
            implicitly_defined_symbols,
            implicitly_used_symbols,
            in_symbol_bits,
            out_symbol_bits,
            defined_states,
            in_state_bits,
            out_state_bits,
            field_name,
        ) in _iter_loader_columns(flattened_item, cols):
            in_sym_bits = _parse_def_bits(
                in_symbol_bits, prev_sym_set, SymbolDefNode, "symbol_id", sym_bits_str_cache, sym_node_cache
            )
            prev_sym_set = in_sym_bits
            out_sym_bits = _parse_def_bits(
                out_symbol_bits, prev_sym_set, SymbolDefNode, "symbol_id", sym_bits_str_cache, sym_node_cache
            )
            prev_sym_set = out_sym_bits
            in_st_bits = _parse_def_bits(
                in_state_bits, prev_state_set, StateDefNode, "state_id", state_bits_str_cache, state_node_cache
            )
            prev_state_set = in_st_bits
            out_st_bits = _parse_def_bits(
                out_state_bits, prev_state_set, StateDefNode, "state_id", state_bits_str_cache, state_node_cache
            )
            prev_state_set = out_st_bits
            stmt_to_status[stmt_id] = StmtStatus(
                stmt_id = int(stmt_id),
                defined_symbol = int(defined_symbol),
                used_symbols = _parse_int_list(used_symbols),
                implicitly_defined_symbols = _parse_int_list(implicitly_defined_symbols),
                implicitly_used_symbols = _parse_int_list(implicitly_used_symbols),
                in_symbol_bits = in_sym_bits,
                out_symbol_bits = out_sym_bits,
                defined_states = set() if (not defined_states or defined_states == "[]") else set(json.loads(defined_states)),
                in_state_bits = in_st_bits,
                out_state_bits = out_st_bits,
                field_name = field_name,
            )
        return stmt_to_status

    def flatten_item_when_saving(self, method_id, stmt_to_status: dict[int, StmtStatus]):
        sym_node_str, state_node_str = {}, {}
        sym_bits_cache, state_bits_cache = {}, {}
        # Hold references to cached bit sets for the duration of the loop so
        # Python cannot recycle id(bit_set) while iterating.
        kept_sets = []
        prev_sym_set = set()
        prev_state_set = set()

        def _dump_int_seq(seq):
            if not seq:
                return "[]"
            parts = []
            for x in seq:
                if isinstance(x, (int, numpy.integer)):
                    parts.append(str(int(x)))
                else:
                    return json.dumps(list(seq) if isinstance(seq, set) else seq)
            return "[" + ", ".join(parts) + "]"

        def _fmt_node(b, cls, id_key, node_cache):
            s = node_cache.get(b)
            if s is None:
                if isinstance(b, cls):
                    s = f"[{int(b.index)},{int(getattr(b, id_key))},{int(b.stmt_id)}]"
                else:
                    s = json.dumps(b.to_simple_dict())
                node_cache[b] = s
            return s

        def _dump_def_bits(bit_set, prev_set, cls, id_key, node_cache, bits_cache):
            if not bit_set:
                return "[]", ()
            n = len(bit_set)
            if n >= self._DELTA_MIN_BITS and prev_set:
                if bit_set is prev_set or (n == len(prev_set) and bit_set == prev_set):
                    return "=", prev_set
                added = bit_set - prev_set
                removed = prev_set - bit_set
                if len(added) + len(removed) < n:
                    parts = []
                    if added:
                        parts.append('"a":[' + ",".join(_fmt_node(b, cls, id_key, node_cache) for b in added) + "]")
                    if removed:
                        parts.append('"r":[' + ",".join(_fmt_node(b, cls, id_key, node_cache) for b in removed) + "]")
                    return "{" + ",".join(parts) + "}", bit_set
            sid = id(bit_set)
            cached = bits_cache.get(sid)
            if cached is None:
                cached = "[" + ",".join(_fmt_node(b, cls, id_key, node_cache) for b in bit_set) + "]"
                kept_sets.append(bit_set)
                bits_cache[sid] = cached
            return cached, bit_set

        all_status = []
        for _, status in stmt_to_status.items():
            in_sym_s, prev_sym_set = _dump_def_bits(
                status.in_symbol_bits, prev_sym_set, SymbolDefNode, "symbol_id", sym_node_str, sym_bits_cache
            )
            out_sym_s, prev_sym_set = _dump_def_bits(
                status.out_symbol_bits, prev_sym_set, SymbolDefNode, "symbol_id", sym_node_str, sym_bits_cache
            )
            in_st_s, prev_state_set = _dump_def_bits(
                status.in_state_bits, prev_state_set, StateDefNode, "state_id", state_node_str, state_bits_cache
            )
            out_st_s, prev_state_set = _dump_def_bits(
                status.out_state_bits, prev_state_set, StateDefNode, "state_id", state_node_str, state_bits_cache
            )
            all_status.append({
                "method_id"                 : method_id,
                "stmt_id"                   : status.stmt_id,
                "defined_symbol"            : status.defined_symbol,
                "used_symbols"              : _dump_int_seq(status.used_symbols),
                "implicitly_defined_symbols": _dump_int_seq(status.implicitly_defined_symbols),
                "implicitly_used_symbols"   : _dump_int_seq(status.implicitly_used_symbols),
                "in_symbol_bits"            : in_sym_s,
                "out_symbol_bits"           : out_sym_s,
                "defined_states"            : _dump_int_seq(status.defined_states),
                "in_state_bits"             : in_st_s,
                "out_state_bits"            : out_st_s,
                "field"                     : status.field_name,
            })
        return all_status


class SymbolStateSpaceLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True
    def unflatten_item_dataframe_when_loading(self, _id, flattened_item):
        symbol_state_space = SymbolStateSpace()
        cols = (
            "symbol_or_state",
            "stmt_id",
            "symbol_id",
            "source_unit_id",
            "source_symbol_id",
            "source_state_id",
            "name",
            "default_data_type",
            "states",
            "access_path",
            "tangping_elements",
            "fields",
            "array",
            "data_type",
            "state_type",
            "state_id",
            "value",
            "tangping_flag",
        )
        for (
            symbol_or_state,
            stmt_id,
            symbol_id,
            source_unit_id,
            source_symbol_id,
            source_state_id,
            name,
            default_data_type,
            states,
            raw_ap,
            raw_tp,
            raw_fields,
            raw_array,
            data_type,
            state_type,
            state_id,
            value,
            tangping_flag,
        ) in _iter_loader_columns(flattened_item, cols):
            if symbol_or_state == SYMBOL_OR_STATE.SYMBOL:
                item = Symbol(
                    stmt_id = stmt_id,
                    symbol_id = symbol_id,
                    source_unit_id = source_unit_id,
                    name = name,
                    default_data_type = default_data_type,
                    states = {int(s) for s in states} if (states is not None and len(states) > 0) else set(),
                    symbol_or_state = symbol_or_state
                )
            else:
                if not raw_ap or raw_ap == "[]":
                    access_path = []
                else:
                    access_path = [
                        AccessPoint(
                            kind = int(access_path_point['kind']),
                            key = access_path_point['key'],
                            state_id = int(access_path_point['state_id'])
                        )
                        for access_path_point in json.loads(raw_ap)
                    ]
                if not raw_tp or raw_tp == "[]":
                    tangping_elements = set()
                else:
                    tangping_elements = json.loads(raw_tp)
                    if isinstance(tangping_elements, list):
                        tangping_elements = set(tangping_elements)
                fields = {} if (not raw_fields or raw_fields == "{}") else json.loads(raw_fields, object_hook=json_dict_value_list_to_set_hook)
                array = [] if (not raw_array or raw_array == "[]") else json.loads(raw_array, object_hook=json_dict_value_list_to_set_hook)
                item = State(
                    stmt_id = stmt_id,
                    data_type = data_type,
                    state_type = state_type,
                    state_id = state_id,
                    value = value,
                    fields = fields,
                    array = array,
                    tangping_flag = tangping_flag,
                    tangping_elements = tangping_elements,
                    source_symbol_id = int(source_symbol_id) if not util.isna(source_symbol_id) else -1,
                    source_state_id = int(source_state_id) if not util.isna(source_state_id) else -1,
                    access_path = access_path,
                    symbol_or_state = symbol_or_state
                )
            symbol_state_space.add(item)

        return symbol_state_space

    def flatten_item_when_saving(self, _id, symbol_state_space: SymbolStateSpace):
        return symbol_state_space.to_dict(_id)

    def _build_active_bundle_columns(self, missing=numpy.nan):
        if self.active_bundle_length == 0:
            return None
        c_index = []
        c_sos = []
        c_stmt_id = []
        c_state_id = []
        c_name = []
        c_default_dt = []
        c_states = []
        c_dt = []
        c_val = []
        c_fields = []
        c_array = []
        c_method_id = []
        c_src_unit = []
        c_sym_id = []
        c_state_type = []
        c_tp_flag = []
        c_tp_elems = []
        c_src_sym = []
        c_src_state = []
        c_ap = []
        SYM = SYMBOL_OR_STATE.SYMBOL
        ST = SYMBOL_OR_STATE.STATE
        EXT_ST = SYMBOL_OR_STATE.EXTERNAL_KEY_STATE
        for key in sorted(self.active_bundle.keys()):
            for row in self.active_bundle[key].flattened_item:
                sos = row.get("symbol_or_state")
                if sos == SYM:
                    c_src_unit.append(row["source_unit_id"])
                    c_sym_id.append(row["symbol_id"])
                    c_state_type.append(missing)
                    c_tp_flag.append(missing)
                    c_tp_elems.append(missing)
                    c_src_sym.append(missing)
                    c_src_state.append(missing)
                    c_ap.append(missing)
                elif sos == ST or sos == EXT_ST:
                    c_src_unit.append(missing)
                    c_sym_id.append(missing)
                    c_state_type.append(row["state_type"])
                    c_tp_flag.append(row["tangping_flag"])
                    c_tp_elems.append(row["tangping_elements"])
                    c_src_sym.append(row["source_symbol_id"])
                    c_src_state.append(row["source_state_id"])
                    c_ap.append(row["access_path"])
                else:
                    return None
                c_index.append(row["index"])
                c_sos.append(sos)
                c_stmt_id.append(row["stmt_id"])
                c_state_id.append(row["state_id"])
                c_name.append(row["name"])
                c_default_dt.append(row["default_data_type"])
                c_states.append(row["states"])
                c_dt.append(row["data_type"])
                c_val.append(row["value"])
                c_fields.append(row["fields"])
                c_array.append(row["array"])
                c_method_id.append(row["method_id"])
        return {
            "index": c_index,
            "symbol_or_state": c_sos,
            "stmt_id": c_stmt_id,
            "source_unit_id": c_src_unit,
            "symbol_id": c_sym_id,
            "name": c_name,
            "default_data_type": c_default_dt,
            "states": c_states,
            "state_id": c_state_id,
            "data_type": c_dt,
            "value": c_val,
            "fields": c_fields,
            "array": c_array,
            "method_id": c_method_id,
            "state_type": c_state_type,
            "tangping_flag": c_tp_flag,
            "tangping_elements": c_tp_elems,
            "source_symbol_id": c_src_sym,
            "source_state_id": c_src_state,
            "access_path": c_ap,
        }

    def convert_active_bundle_to_dataframe(self):
        if self.active_bundle_length == 0:
            return DataModel([], columns=self.item_schema)
        cols_map = self._build_active_bundle_columns(missing=numpy.nan)
        if cols_map is None:
            return super().convert_active_bundle_to_dataframe()
        return DataModel(pd.DataFrame(cols_map))

    def _export_active_bundle_direct(self, bundle_path):
        cols_map = self._build_active_bundle_columns(missing=None)
        if cols_map is None:
            return super()._export_active_bundle_direct(bundle_path)
        return DataModel.save_columns_direct(cols_map, bundle_path)

    def estimate_flattened_bytes(self, flattened_item) -> int:
        if not flattened_item:
            return 0
        total = len(flattened_item) * 256
        SYM = SYMBOL_OR_STATE.SYMBOL
        for row in flattened_item:
            if row.get("symbol_or_state") == SYM:
                states = row["states"]
                if states:
                    total += len(states) * 8
            else:
                total += (
                    len(row["fields"])
                    + len(row["array"])
                    + len(row["tangping_elements"])
                    + len(row["access_path"])
                    + len(row["value"])
                )
        return total


class MethodSymbolToDefinedLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True

    def _copy_decoded_item(self, item):
        return {k: set(v) for k, v in item.items()}

    # @profile
    def unflatten_item_dataframe_when_loading(self, method_id, flattened_item):
        defined_symbols = {}
        if isinstance(flattened_item, list):
            for row in flattened_item:
                symbol_id = row["symbol_id"]
                if symbol_id not in defined_symbols:
                    defined_symbols[symbol_id] = set()
                for each_defined in row["defined"]:
                    if isinstance(each_defined, (tuple, numpy.ndarray)):
                        defined_symbols[symbol_id].add(
                            SymbolDefNode(index=int(each_defined[0]), symbol_id=int(symbol_id), stmt_id=int(each_defined[1]))
                        )
                    else:
                        defined_symbols[symbol_id].add(each_defined)
            return defined_symbols
        for row in flattened_item:
            if row.symbol_id not in defined_symbols:
                defined_symbols[row.symbol_id] = set()

            defined = row.defined
            for each_defined in defined:
                if isinstance(each_defined, (tuple, numpy.ndarray)):
                    defined_symbols[row.symbol_id].add(
                        SymbolDefNode(index = int(each_defined[0]), symbol_id = int(row.symbol_id), stmt_id = int(each_defined[1]))
                    )

                else:
                    defined_symbols[row.symbol_id].add(each_defined)

        return defined_symbols

    def flatten_item_when_saving(self, method_id, defined_symbols):
        all_defined = []
        for symbol_id, defined_set in defined_symbols.items():
            defined = [
                (d.index, d.stmt_id) if type(d) is SymbolDefNode else d
                for d in defined_set
            ]
            all_defined.append({
                "method_id": method_id,
                "symbol_id": symbol_id,
                "defined": defined
            })
        return all_defined


class MethodStateToDefinedLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True

    def _copy_decoded_item(self, item):
        return {k: set(v) for k, v in item.items()}

    def unflatten_item_dataframe_when_loading(self, method_id, flattened_item):
        defined_states = {}
        if isinstance(flattened_item, list):
            if not flattened_item:
                return defined_states
            for row in flattened_item:
                state_id = row.get("state_id")
                if util.is_empty(state_id):
                    continue
                if state_id not in defined_states:
                    defined_states[state_id] = set()
                defined_vals = row.get("defined")
                if util.is_empty(defined_vals):
                    continue
                for each_defined in defined_vals:
                    if isinstance(each_defined, (list, tuple)) and len(each_defined) >= 2:
                        defined_states[state_id].add(
                            StateDefNode(
                                index=int(each_defined[0]),
                                state_id=int(state_id),
                                stmt_id=int(each_defined[1]),
                            )
                        )
            return defined_states
        if util.is_empty(flattened_item) or not isinstance(flattened_item, DataModel):
            return defined_states
        for row in flattened_item:
            state_id = getattr(row, "state_id", None)
            if util.is_empty(state_id):
                continue
            if state_id not in defined_states:
                defined_states[state_id] = set()
            defined_vals = getattr(row, "defined", None)
            if util.is_empty(defined_vals):
                continue
            for each_defined in defined_vals:
                if isinstance(each_defined, (list, tuple, numpy.ndarray)) and len(each_defined) >= 2:
                    defined_states[state_id].add(
                        StateDefNode(
                            index=int(each_defined[0]),
                            state_id=int(state_id),
                            stmt_id=int(each_defined[1]),
                        )
                    )
        return defined_states

    def flatten_item_when_saving(self, method_id, defined_states):
        if util.is_empty(defined_states) or not hasattr(defined_states, "items"):
            return []
        return [
            {
                "method_id": method_id,
                "state_id": state_id,
                "defined": [
                    (d.index, d.stmt_id) if type(d) is StateDefNode else d
                    for d in defined_set
                ],
            }
            for state_id, defined_set in defined_states.items()
        ]


class MethodSymbolToUsedLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True

    def _copy_decoded_item(self, item):
        return {k: set(v) for k, v in item.items()}

    def unflatten_item_dataframe_when_loading(self, method_id, flattened_item):
        stmt_to_use = {}
        for symbol_id, used in _iter_loader_columns(flattened_item, ("symbol_id", "used")):
            stmt_to_use[symbol_id] = set(used)
        return stmt_to_use

    def flatten_item_when_saving(self, method_id, used_symbols):
        all_used = []
        for symbol_id, used in used_symbols.items():
            all_used.append({
                "method_id": method_id,
                "symbol_id": symbol_id,
                "used": list(used)
            })
        return all_used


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
        kind = int(point["kind"])
        key = point["key"]
        if kind == ACCESS_POINT_KIND.ARRAY_INDEX and isinstance(key, str):
            int_key = util.str_to_int(key)
            if int_key is not None:
                key = int_key
        return AccessPoint(
            kind=kind,
            key=key,
            state_id=int(point["state_id"]),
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
        return self.method_summary_records.get(method_id)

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
            dyn_calls = set(row.dynamic_call_stmts) if util.is_available(row.dynamic_call_stmts) else set()
            used_ext = getattr(row, "used_external_symbols", None)
            if used_ext is None:
                used_ext = getattr(row, "used_external_symbol_ids", None)
            ext_to_state = {
                int(item[0]): int(item[1])
                for item in (getattr(row, "external_symbol_to_state", None) or ())
                if len(item) >= 2
            }
            if row.caller_id:
                call_site = CallSite(row.caller_id, row.call_stmt_id, row.method_id)
                method_instance = MethodSummaryInstance(
                    key = call_site,
                    parameter_symbols = {},
                    defined_external_symbols = {},
                    used_external_symbols = {},
                    return_symbols = {},
                    key_dynamic_content = {},
                    dynamic_call_stmts = dyn_calls,
                    this_symbols = {},
                    external_symbol_to_state = ext_to_state,
                )
                method_instance.parameter_symbols = self.convert_list_to_dict(row.parameter_symbols, method_instance)
                method_instance.defined_external_symbols = self.convert_list_to_dict(row.defined_external_symbols, method_instance)
                method_instance.used_external_symbols = self.convert_list_to_dict(used_ext, method_instance)
                method_instance.return_symbols = self.convert_list_to_dict(row.return_symbols, method_instance)
                method_instance.key_dynamic_content = self.convert_list_to_dict(row.key_dynamic_content, method_instance)
                method_instance.this_symbols = self.convert_list_to_dict(row.this_symbols, method_instance)
                self.method_summary_records[call_site.hash()] = method_instance
            else:
                method_summary = MethodSummaryTemplate(
                    key = row.method_id,
                    parameter_symbols = {},
                    defined_external_symbols = {},
                    used_external_symbols = {},
                    return_symbols = {},
                    key_dynamic_content = {},
                    dynamic_call_stmts = dyn_calls,
                    this_symbols = {},
                    external_symbol_to_state = ext_to_state,
                )
                method_summary.parameter_symbols = self.convert_list_to_dict(row.parameter_symbols, method_summary)
                method_summary.defined_external_symbols = self.convert_list_to_dict(row.defined_external_symbols, method_summary)
                method_summary.used_external_symbols = self.convert_list_to_dict(used_ext, method_summary)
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
