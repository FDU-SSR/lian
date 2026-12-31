#!/usr/bin/env python3

import ast
import json
import os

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
from lian.util.loader.metadata_store import dumps_json, to_int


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
        manager.counter = max(bit_pos_to_id) + 1 if bit_pos_to_id else 1
        manager.id_to_bit_pos = id_to_bit_pos
        manager.bit_pos_to_id = bit_pos_to_id
        return manager

    def flatten_item_when_saving(self, method_id, bit_vector_manager: BitVectorManager):
        return bit_vector_manager.to_dict(method_id)


_STMT_STATUS_COLS = (
    "method_id",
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

_S2SPACE_COLS = (
    "index",
    "symbol_or_state",
    "stmt_id",
    "source_unit_id",
    "symbol_id",
    "name",
    "default_data_type",
    "states",
    "state_id",
    "data_type",
    "data_type_ids",
    "value",
    "fields",
    "array",
    "method_id",
    "state_type",
    "tangping_flag",
    "tangping_elements",
    "source_symbol_id",
    "source_state_id",
    "access_path",
)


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
            if type(row) is tuple:
                total += len(row[6]) + len(row[7]) + len(row[9]) + len(row[10])
            else:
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

        if isinstance(flattened_item, list) and flattened_item and type(flattened_item[0]) is tuple:
            for row in flattened_item:
                stmt_id = row[1]
                in_sym_bits = _parse_def_bits(
                    row[6], prev_sym_set, SymbolDefNode, "symbol_id", sym_bits_str_cache, sym_node_cache
                )
                prev_sym_set = in_sym_bits
                out_sym_bits = _parse_def_bits(
                    row[7], prev_sym_set, SymbolDefNode, "symbol_id", sym_bits_str_cache, sym_node_cache
                )
                prev_sym_set = out_sym_bits
                in_st_bits = _parse_def_bits(
                    row[9], prev_state_set, StateDefNode, "state_id", state_bits_str_cache, state_node_cache
                )
                prev_state_set = in_st_bits
                out_st_bits = _parse_def_bits(
                    row[10], prev_state_set, StateDefNode, "state_id", state_bits_str_cache, state_node_cache
                )
                prev_state_set = out_st_bits
                def_states_raw = row[8]
                stmt_to_status[stmt_id] = StmtStatus(
                    stmt_id = int(stmt_id),
                    defined_symbol = int(row[2]),
                    used_symbols = _parse_int_list(row[3]),
                    implicitly_defined_symbols = _parse_int_list(row[4]),
                    implicitly_used_symbols = _parse_int_list(row[5]),
                    in_symbol_bits = in_sym_bits,
                    out_symbol_bits = out_sym_bits,
                    defined_states = set() if (not def_states_raw or def_states_raw == "[]") else set(json.loads(def_states_raw)),
                    in_state_bits = in_st_bits,
                    out_state_bits = out_st_bits,
                    field_name = row[11],
                )
            return stmt_to_status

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

    def _serialize_stmt_status_rows(self, method_id, stmt_to_status: dict[int, StmtStatus], as_tuple: bool):
        sym_node_str, state_node_str = {}, {}
        sym_bits_cache, state_bits_cache = {}, {}
        # Hold references to cached bit sets for the duration of the loop so
        # Python cannot recycle id(bit_set) while iterating.
        kept_sets = []
        prev_sym_set = set()
        prev_state_set = set()
        sym_cls = SymbolDefNode
        st_cls = StateDefNode
        delta_min = self._DELTA_MIN_BITS

        def _dump_int_seq(seq):
            if not seq:
                return "[]"
            parts = []
            for x in seq:
                if type(x) is int:
                    parts.append(str(x))
                elif isinstance(x, numpy.integer):
                    parts.append(str(int(x)))
                else:
                    return json.dumps(list(seq) if isinstance(seq, set) else seq)
            return "[" + ", ".join(parts) + "]"

        def _fmt_sym_node(b):
            s = sym_node_str.get(b)
            if s is None:
                if type(b) is sym_cls:
                    s = f"[{b.index},{b.symbol_id},{b.stmt_id}]"
                elif isinstance(b, sym_cls):
                    s = f"[{int(b.index)},{int(b.symbol_id)},{int(b.stmt_id)}]"
                else:
                    s = json.dumps(b.to_simple_dict())
                sym_node_str[b] = s
            return s

        def _fmt_state_node(b):
            s = state_node_str.get(b)
            if s is None:
                if type(b) is st_cls:
                    s = f"[{b.index},{b.state_id},{b.stmt_id}]"
                elif isinstance(b, st_cls):
                    s = f"[{int(b.index)},{int(b.state_id)},{int(b.stmt_id)}]"
                else:
                    s = json.dumps(b.to_simple_dict())
                state_node_str[b] = s
            return s

        def _dump_def_bits(bit_set, prev_set, fmt_node, bits_cache):
            if not bit_set:
                return "[]", ()
            n = len(bit_set)
            if n >= delta_min and prev_set:
                if bit_set is prev_set or (n == len(prev_set) and bit_set == prev_set):
                    return "=", prev_set
                added = bit_set - prev_set
                removed = prev_set - bit_set
                if len(added) + len(removed) < n:
                    parts = []
                    if added:
                        parts.append('"a":[' + ",".join(fmt_node(b) for b in added) + "]")
                    if removed:
                        parts.append('"r":[' + ",".join(fmt_node(b) for b in removed) + "]")
                    return "{" + ",".join(parts) + "}", bit_set
            sid = id(bit_set)
            cached = bits_cache.get(sid)
            if cached is None:
                cached = "[" + ",".join(fmt_node(b) for b in bit_set) + "]"
                kept_sets.append(bit_set)
                bits_cache[sid] = cached
            return cached, bit_set

        all_status = []
        append = all_status.append
        if as_tuple:
            for status in stmt_to_status.values():
                in_sym_s, prev_sym_set = _dump_def_bits(status.in_symbol_bits, prev_sym_set, _fmt_sym_node, sym_bits_cache)
                out_sym_s, prev_sym_set = _dump_def_bits(status.out_symbol_bits, prev_sym_set, _fmt_sym_node, sym_bits_cache)
                in_st_s, prev_state_set = _dump_def_bits(status.in_state_bits, prev_state_set, _fmt_state_node, state_bits_cache)
                out_st_s, prev_state_set = _dump_def_bits(status.out_state_bits, prev_state_set, _fmt_state_node, state_bits_cache)
                append((
                    method_id,
                    status.stmt_id,
                    status.defined_symbol,
                    _dump_int_seq(status.used_symbols),
                    _dump_int_seq(status.implicitly_defined_symbols),
                    _dump_int_seq(status.implicitly_used_symbols),
                    in_sym_s,
                    out_sym_s,
                    _dump_int_seq(status.defined_states),
                    in_st_s,
                    out_st_s,
                    status.field_name,
                ))
        else:
            for status in stmt_to_status.values():
                in_sym_s, prev_sym_set = _dump_def_bits(status.in_symbol_bits, prev_sym_set, _fmt_sym_node, sym_bits_cache)
                out_sym_s, prev_sym_set = _dump_def_bits(status.out_symbol_bits, prev_sym_set, _fmt_sym_node, sym_bits_cache)
                in_st_s, prev_state_set = _dump_def_bits(status.in_state_bits, prev_state_set, _fmt_state_node, state_bits_cache)
                out_st_s, prev_state_set = _dump_def_bits(status.out_state_bits, prev_state_set, _fmt_state_node, state_bits_cache)
                append({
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

    def flatten_item_when_saving(self, method_id, stmt_to_status: dict[int, StmtStatus]):
        return self._serialize_stmt_status_rows(method_id, stmt_to_status, as_tuple=False)

    def _flatten_for_active_bundle(self, method_id, stmt_to_status: dict[int, StmtStatus]):
        return self._serialize_stmt_status_rows(method_id, stmt_to_status, as_tuple=True)

    def _build_active_bundle_columns(self):
        if self.active_bundle_length == 0:
            return None
        flat_rows = []
        for key in sorted(self.active_bundle.keys()):
            flat_rows.extend(self.active_bundle[key].flattened_item)
        if not flat_rows:
            return {c: [] for c in _STMT_STATUS_COLS}
        if type(flat_rows[0]) is tuple and len(flat_rows[0]) == 12 and all(type(r) is tuple and len(r) == 12 for r in flat_rows):
            return dict(zip(_STMT_STATUS_COLS, zip(*flat_rows)))
        return None

    def convert_active_bundle_to_dataframe(self):
        cols_map = self._build_active_bundle_columns()
        if cols_map is None:
            return super().convert_active_bundle_to_dataframe()
        return DataModel(pd.DataFrame(cols_map))

    def _export_active_bundle_direct(self, bundle_path):
        cols_map = self._build_active_bundle_columns()
        if cols_map is None:
            return super()._export_active_bundle_direct(bundle_path)
        return DataModel.save_columns_direct(cols_map, bundle_path)

    def _flattened_item_to_data_model(self, flattened_item):
        if isinstance(flattened_item, list) and flattened_item and type(flattened_item[0]) is tuple and len(flattened_item[0]) == 12:
            return DataModel(pd.DataFrame(dict(zip(_STMT_STATUS_COLS, zip(*flattened_item)))))
        return super()._flattened_item_to_data_model(flattened_item)


class SymbolStateSpaceLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True
    def unflatten_item_dataframe_when_loading(self, _id, flattened_item):
        symbol_state_space = SymbolStateSpace()
        if isinstance(flattened_item, list) and flattened_item and type(flattened_item[0]) is tuple:
            SYM = SYMBOL_OR_STATE.SYMBOL
            json_loads = json.loads
            hook = json_dict_value_list_to_set_hook
            add_item = symbol_state_space.add
            for row in flattened_item:
                if row[1] == SYM:
                    states = row[7]
                    add_item(Symbol(
                        stmt_id=int(row[2]),
                        symbol_id=int(row[4]),
                        source_unit_id=int(row[3]),
                        name=row[5],
                        default_data_type=row[6],
                        states={int(s) for s in states} if states else set(),
                        symbol_or_state=SYM,
                    ))
                else:
                    raw_ap = row[20]
                    if not raw_ap or raw_ap == "[]":
                        access_path = []
                    else:
                        access_path = [
                            AccessPoint(kind=int(p["kind"]), key=p["key"], state_id=int(p["state_id"]))
                            for p in json_loads(raw_ap)
                        ]
                    raw_tp = row[17]
                    tangping_elements = set() if (not raw_tp or raw_tp == "[]") else set(json_loads(raw_tp))
                    raw_fields = row[12]
                    fields = {} if (not raw_fields or raw_fields == "{}") else json_loads(raw_fields, object_hook=hook)
                    raw_array = row[13]
                    if not raw_array or raw_array == "[]":
                        array = []
                    else:
                        array = [set(slot) if isinstance(slot, list) else slot for slot in json_loads(raw_array)]
                    raw_dt_ids = row[10]
                    if not raw_dt_ids or raw_dt_ids == "[]":
                        data_type_ids = frozenset()
                    else:
                        data_type_ids = frozenset(int(x) for x in json_loads(raw_dt_ids))
                    add_item(State(
                        stmt_id=int(row[2]),
                        data_type=row[9],
                        data_type_ids=data_type_ids,
                        state_type=int(row[15]),
                        state_id=int(row[8]),
                        value=row[11],
                        fields=fields,
                        array=array,
                        tangping_flag=bool(row[16]),
                        tangping_elements=tangping_elements,
                        source_symbol_id=int(row[18]),
                        source_state_id=int(row[19]),
                        access_path=access_path,
                        symbol_or_state=row[1],
                    ))
            return symbol_state_space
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
        has_dt_ids = (
            isinstance(flattened_item, list)
            and any((isinstance(row, dict) and "data_type_ids" in row) or hasattr(row, "data_type_ids") for row in flattened_item)
        ) or (
            hasattr(flattened_item, "_schema")
            and "data_type_ids" in flattened_item._schema
        )
        if has_dt_ids:
            cols = cols + ("data_type_ids",)
        for row_vals in _iter_loader_columns(flattened_item, cols):
            if has_dt_ids:
                (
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
                    raw_dt_ids,
                ) = row_vals
            else:
                (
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
                ) = row_vals
                raw_dt_ids = None
            if symbol_or_state == SYMBOL_OR_STATE.SYMBOL:
                item = Symbol(
                    stmt_id = int(stmt_id) if not util.isna(stmt_id) else -1,
                    symbol_id = int(symbol_id) if not util.isna(symbol_id) else -1,
                    source_unit_id = int(source_unit_id) if not util.isna(source_unit_id) else -1,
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
                if not raw_array or raw_array == "[]":
                    array = []
                else:
                    array = [
                        set(slot) if isinstance(slot, list) else slot
                        for slot in json.loads(raw_array)
                    ]
                if not raw_dt_ids or raw_dt_ids == "[]" or util.isna(raw_dt_ids):
                    data_type_ids = frozenset()
                else:
                    parsed_dt_ids = json.loads(raw_dt_ids) if isinstance(raw_dt_ids, str) else raw_dt_ids
                    data_type_ids = frozenset(int(x) for x in parsed_dt_ids)
                item = State(
                    stmt_id = int(stmt_id) if not util.isna(stmt_id) else -1,
                    data_type = data_type,
                    data_type_ids = data_type_ids,
                    state_type = int(state_type) if not util.isna(state_type) else 0,
                    state_id = int(state_id) if not util.isna(state_id) else -1,
                    value = value,
                    fields = fields,
                    array = array,
                    tangping_flag = bool(tangping_flag) if not util.isna(tangping_flag) else False,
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

    def _flatten_for_active_bundle(self, _id, symbol_state_space: SymbolStateSpace):
        return symbol_state_space.to_compact_rows(_id)

    @staticmethod
    def _build_columns_from_rows(row_groups, missing=numpy.nan):
        flat_rows = []
        for rows in row_groups:
            if rows:
                flat_rows.extend(rows)
        if not flat_rows:
            return {c: [] for c in _S2SPACE_COLS}
        first = flat_rows[0]
        if type(first) is tuple and len(first) == 21 and all(type(r) is tuple and len(r) == 21 for r in flat_rows):
            return dict(zip(_S2SPACE_COLS, zip(*flat_rows)))

        c_index = []
        c_sos = []
        c_stmt_id = []
        c_state_id = []
        c_name = []
        c_default_dt = []
        c_states = []
        c_dt = []
        c_dt_ids = []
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
        for row in flat_rows:
            if type(row) is tuple:
                return None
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
                c_dt_ids.append(missing)
            elif sos == ST or sos == EXT_ST:
                c_src_unit.append(missing)
                c_sym_id.append(missing)
                c_state_type.append(row["state_type"])
                c_tp_flag.append(row["tangping_flag"])
                c_tp_elems.append(row["tangping_elements"])
                c_src_sym.append(row["source_symbol_id"])
                c_src_state.append(row["source_state_id"])
                c_ap.append(row["access_path"])
                c_dt_ids.append(row.get("data_type_ids", "[]"))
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
            "data_type_ids": c_dt_ids,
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

    def _build_active_bundle_columns(self, missing=numpy.nan):
        if self.active_bundle_length == 0:
            return None
        return self._build_columns_from_rows(
            (self.active_bundle[key].flattened_item for key in sorted(self.active_bundle.keys())),
            missing=missing,
        )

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

    def _flattened_item_to_data_model(self, flattened_item):
        if isinstance(flattened_item, list) and flattened_item and type(flattened_item[0]) is tuple:
            cols_map = self._build_columns_from_rows((flattened_item,), missing=numpy.nan)
            if cols_map is not None:
                return DataModel(pd.DataFrame(cols_map))
        return super()._flattened_item_to_data_model(flattened_item)

    def estimate_flattened_bytes(self, flattened_item) -> int:
        if not flattened_item:
            return 0
        total = len(flattened_item) * 256
        SYM = SYMBOL_OR_STATE.SYMBOL
        for row in flattened_item:
            if type(row) is tuple:
                if row[1] == SYM:
                    states = row[7]
                    if states:
                        total += len(states) * 8
                else:
                    total += (
                        len(row[12])
                        + len(row[13])
                        + len(row[17])
                        + len(row[20])
                        + len(row[11])
                    )
            elif row.get("symbol_or_state") == SYM:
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
                    if isinstance(each_defined, (tuple, list, numpy.ndarray)):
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
                if isinstance(each_defined, (tuple, list, numpy.ndarray)):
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
    supports_active_unflatten = True

    def __init__(
        self, options, item_schema, bundle_path_summary, item_cache_capacity, bundle_cache_capacity,
        cache_on_export=True, max_rows=None, decoded_cache_capacity=None, copy_on_hit=True,
        metadata_store=None, loader_name=None,
    ):
        super().__init__(
            options,
            item_schema,
            bundle_path_summary,
            item_cache_capacity,
            bundle_cache_capacity,
            cache_on_export=cache_on_export,
            max_rows=max_rows,
            decoded_cache_capacity=item_cache_capacity if decoded_cache_capacity is None else decoded_cache_capacity,
            copy_on_hit=copy_on_hit,
            metadata_store=metadata_store,
            loader_name=loader_name,
        )

    def _copy_decoded_item(self, item):
        return [p.copy() for p in item]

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
    def __init__(self, path, metadata_store=None):
        self.method_summary_records = {}
        self._normalized_summary_cache = util.LRUCache(
            config.LRU_CACHE_CAPACITY
        )
        self.path = path
        self.metadata_store = metadata_store
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False
        self._missing_ids = set()

    def mark_lazy_restore(self):
        self._dirty = False
        self._lazy_db = True
        self._fully_restored = False
        self._missing_ids.clear()

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def _lookup_one_sqlite(self, method_id):
        if method_id in self._missing_ids or isinstance(method_id, bool) or not isinstance(method_id, (int, numpy.integer)):
            return None
        conn = self.metadata_store.query_conn()
        if conn is None:
            return None
        row = conn.execute(
            "SELECT method_id, parameter_symbol_ids, local_symbol_ids, "
            "defined_external_symbol_ids, used_external_symbol_ids, "
            "return_symbol_ids, this_symbol_id FROM method_def_use_summary WHERE method_id = ?",
            (int(method_id),),
        ).fetchone()
        if row is None:
            self._missing_ids.add(method_id)
            return None
        mid, param_s, local_s, def_ext_s, used_ext_s, ret_s, this_id = row
        summary = MethodDefUseSummary(
            mid,
            {tuple(p) for p in json.loads(param_s)},
            {int(x) for x in json.loads(local_s)},
            {int(x) for x in json.loads(def_ext_s)},
            {int(x) for x in json.loads(used_ext_s)},
            {int(x) for x in json.loads(ret_s)},
            int(this_id),
        )
        self.method_summary_records[mid] = summary
        return summary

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
            raw_summary = self.get(method_id)
            if raw_summary is None:
                return MethodDefUseSummary()
            summary = self._normalize_summary(raw_summary)
            self._normalized_summary_cache.put(method_id, summary)
        return summary.copy()
    
    def get(self, method_id):
        raw = self.method_summary_records.get(method_id)
        if raw is not None:
            return raw
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            return self._lookup_one_sqlite(method_id)
        return None

    def save(self, method_id, basic_method_summary: MethodDefUseSummary):
        self._ensure_restored()
        self.method_summary_records[method_id] = basic_method_summary
        self._normalized_summary_cache.remove(method_id)
        self._missing_ids.discard(method_id)
        self._dirty = True

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute(
                        "SELECT method_id, parameter_symbol_ids, local_symbol_ids, "
                        "defined_external_symbol_ids, used_external_symbol_ids, "
                        "return_symbol_ids, this_symbol_id FROM method_def_use_summary"
                    ).fetchall()
                    self.method_summary_records = {}
                    self._normalized_summary_cache.clean()
                    for (
                        method_id,
                        param_s,
                        local_s,
                        def_ext_s,
                        used_ext_s,
                        ret_s,
                        this_id,
                    ) in rows:
                        self.method_summary_records[method_id] = MethodDefUseSummary(
                            method_id,
                            {tuple(p) for p in json.loads(param_s)},
                            {int(x) for x in json.loads(local_s)},
                            {int(x) for x in json.loads(def_ext_s)},
                            {int(x) for x in json.loads(used_ext_s)},
                            {int(x) for x in json.loads(ret_s)},
                            int(this_id),
                        )
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    self._missing_ids.clear()
                    return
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
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True
        self._missing_ids.clear()

    def export(self):
        if not self._dirty or len(self.method_summary_records) == 0:
            return

        if self.metadata_store is not None:
            rows = []
            for method_id in sorted(self.method_summary_records.keys()):
                s = self.method_summary_records[method_id]
                rows.append((
                    int(s.method_id),
                    dumps_json(s.parameter_symbol_ids),
                    dumps_json(s.local_symbol_ids),
                    dumps_json(s.defined_external_symbol_ids),
                    dumps_json(s.used_external_symbol_ids),
                    dumps_json(s.return_symbol_ids),
                    to_int(s.this_symbol_id),
                ))
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM method_def_use_summary")
                conn.executemany(
                    "INSERT OR REPLACE INTO method_def_use_summary("
                    "method_id, parameter_symbol_ids, local_symbol_ids, "
                    "defined_external_symbol_ids, used_external_symbol_ids, "
                    "return_symbol_ids, this_symbol_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )
            self._dirty = False
            return

        results = []
        for method_id in sorted(self.method_summary_records.keys()):
            summary = self.method_summary_records[method_id]
            results.append(summary.to_dict())
        DataModel(results).save(self.path)
        self._dirty = False


class MethodSummaryLoader:
    def __init__(self, path, metadata_store=None, kind=None):
        self.method_summary_records = {}
        self.path = path
        self.metadata_store = metadata_store
        self.kind = kind or os.path.basename(path)
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False
        self._missing_ids = set()

    def mark_lazy_restore(self):
        self._dirty = False
        self._lazy_db = True
        self._fully_restored = False
        self._missing_ids.clear()

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def _decode_payload(self, payload: str):
        data = json.loads(payload)
        used_ext = data.get("used_external_symbols")
        if used_ext is None:
            used_ext = data.get("used_external_symbol_ids")
        self._build_summary_from_fields(
            data.get("caller_id"),
            data.get("call_stmt_id"),
            data["method_id"],
            data.get("parameter_symbols"),
            data.get("defined_external_symbols"),
            used_ext,
            data.get("return_symbols"),
            data.get("key_dynamic_content"),
            data.get("dynamic_call_stmts"),
            data.get("this_symbols"),
            data.get("external_symbol_to_state"),
        )

    def get(self, _id):
        hit = self.method_summary_records.get(_id)
        if hit is not None:
            return hit
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if self.kind == config.METHOD_SUMMARY_TEMPLATE_PATH:
                if _id in self._missing_ids:
                    return None
                conn = self.metadata_store.query_conn()
                if conn is None:
                    return None
                row = conn.execute(
                    "SELECT payload FROM method_summaries WHERE kind = ? AND record_key = ?",
                    (self.kind, str(_id)),
                ).fetchone()
                if row is None:
                    self._missing_ids.add(_id)
                    return None
                self._decode_payload(row[0])
                return self.method_summary_records.get(_id)
            self._ensure_restored()
            return self.method_summary_records.get(_id)
        return None

    def save(self, _id, method_summary):
        self._ensure_restored()
        self.method_summary_records[_id] = method_summary
        self._missing_ids.discard(_id)
        self._dirty = True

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

    def _build_summary_from_fields(
        self, caller_id, call_stmt_id, method_id,
        parameter_symbols, defined_external_symbols, used_external_symbols,
        return_symbols, key_dynamic_content, dynamic_call_stmts,
        this_symbols, external_symbol_to_state,
    ):
        dyn_calls = set(dynamic_call_stmts) if dynamic_call_stmts is not None and len(dynamic_call_stmts) > 0 else set()
        ext_iter = () if external_symbol_to_state is None else external_symbol_to_state
        ext_to_state = {
            int(item[0]): int(item[1])
            for item in ext_iter
            if len(item) >= 2
        }
        if caller_id:
            call_site = CallSite(caller_id, call_stmt_id, method_id)
            record_key = call_site.hash()
            summary = MethodSummaryInstance(
                key=call_site,
                parameter_symbols={},
                defined_external_symbols={},
                used_external_symbols={},
                return_symbols={},
                key_dynamic_content={},
                dynamic_call_stmts=dyn_calls,
                this_symbols={},
                external_symbol_to_state=ext_to_state,
            )
        else:
            record_key = method_id
            summary = MethodSummaryTemplate(
                key=method_id,
                parameter_symbols={},
                defined_external_symbols={},
                used_external_symbols={},
                return_symbols={},
                key_dynamic_content={},
                dynamic_call_stmts=dyn_calls,
                this_symbols={},
                external_symbol_to_state=ext_to_state,
            )
        summary.parameter_symbols = self.convert_list_to_dict(parameter_symbols, summary)
        summary.defined_external_symbols = self.convert_list_to_dict(defined_external_symbols, summary)
        summary.used_external_symbols = self.convert_list_to_dict(used_external_symbols, summary)
        summary.return_symbols = self.convert_list_to_dict(return_symbols, summary)
        summary.key_dynamic_content = self.convert_list_to_dict(key_dynamic_content, summary)
        summary.this_symbols = self.convert_list_to_dict(this_symbols, summary)
        self.method_summary_records[record_key] = summary

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute(
                        "SELECT payload FROM method_summaries WHERE kind = ?",
                        (self.kind,),
                    ).fetchall()
                    self.method_summary_records = {}
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    self._missing_ids.clear()
                    if not rows:
                        return
                    for (payload,) in rows:
                        self._decode_payload(payload)
                    return
        # read file and convert to self.all_method_def_use
        df = DataModel().load(self.path)
        self.method_summary_records = {}
        for row in df:
            used_ext = getattr(row, "used_external_symbols", None)
            if used_ext is None:
                used_ext = getattr(row, "used_external_symbol_ids", None)
            self._build_summary_from_fields(
                row.caller_id,
                row.call_stmt_id,
                row.method_id,
                row.parameter_symbols,
                row.defined_external_symbols,
                used_ext,
                row.return_symbols,
                row.key_dynamic_content,
                row.dynamic_call_stmts,
                row.this_symbols,
                getattr(row, "external_symbol_to_state", None),
            )
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True
        self._missing_ids.clear()

    def export(self):
        if not self._dirty or len(self.method_summary_records) == 0:
            return

        if self.metadata_store is not None:
            rows = [
                (self.kind, str(record_key), dumps_json(self.method_summary_records[record_key].to_dict()))
                for record_key in sorted(self.method_summary_records.keys())
            ]
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM method_summaries WHERE kind = ?", (self.kind,))
                conn.executemany(
                    "INSERT OR REPLACE INTO method_summaries(kind, record_key, payload) VALUES (?, ?, ?)",
                    rows,
                )
            self._dirty = False
            return

        results = []
        for method_id in sorted(self.method_summary_records.keys()):
            summary = self.method_summary_records[method_id]
            results.append(summary.to_dict())
        DataModel(results).save(self.path)
        self._dirty = False


class MethodInternalCalleesLoader:
    def __init__(self, path, metadata_store=None):
        self.path = path
        self.metadata_store = metadata_store
        self.method_internal_callees_records = {}
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False
        self._missing_ids = set()

    def mark_lazy_restore(self):
        self._dirty = False
        self._lazy_db = True
        self._fully_restored = False
        self._missing_ids.clear()

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def get(self, method_id):
        hit = self.method_internal_callees_records.get(method_id)
        if hit is not None:
            return hit
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if method_id in self._missing_ids or isinstance(method_id, bool) or not isinstance(method_id, (int, numpy.integer)):
                return None
            conn = self.metadata_store.query_conn()
            if conn is None:
                return None
            rows = conn.execute(
                "SELECT method_id, callee_type, stmt_id, callee_symbol_id, callee_symbol_index "
                "FROM method_internal_callees WHERE method_id = ?",
                (int(method_id),),
            ).fetchall()
            if not rows:
                self._missing_ids.add(method_id)
                return None
            callees = {
                MethodInternalCallee(mid, ct, sid, csid, csidx)
                for mid, ct, sid, csid, csidx in rows
            }
            self.method_internal_callees_records[method_id] = callees
            return callees
        return None

    def save(self, method_id, method_internal_callees):
        self._ensure_restored()
        self.method_internal_callees_records[method_id] = method_internal_callees
        self._missing_ids.discard(method_id)
        self._dirty = True

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute(
                        "SELECT method_id, callee_type, stmt_id, callee_symbol_id, callee_symbol_index "
                        "FROM method_internal_callees"
                    ).fetchall()
                    self.method_internal_callees_records = {}
                    for method_id, callee_type, stmt_id, callee_symbol_id, callee_symbol_index in rows:
                        callee = MethodInternalCallee(
                            method_id, callee_type, stmt_id, callee_symbol_id, callee_symbol_index
                        )
                        self.method_internal_callees_records.setdefault(callee.method_id, set()).add(callee)
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    self._missing_ids.clear()
                    return
        # read file and convert to self.all_method_def_use
        df = DataModel().load(self.path)
        self.method_internal_callees_records = {}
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
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True
        self._missing_ids.clear()

    def export(self):
        if not self._dirty or len(self.method_internal_callees_records) == 0:
            return

        if self.metadata_store is not None:
            rows = [
                (
                    to_int(c.method_id),
                    to_int(c.callee_type),
                    to_int(c.stmt_id),
                    to_int(c.callee_symbol_id),
                    to_int(c.callee_symbol_index),
                )
                for callee_set in self.method_internal_callees_records.values()
                for c in callee_set
            ]
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM method_internal_callees")
                if rows:
                    conn.executemany(
                        "INSERT INTO method_internal_callees("
                        "method_id, callee_type, stmt_id, callee_symbol_id, callee_symbol_index"
                        ") VALUES (?, ?, ?, ?, ?)",
                        rows,
                    )
            self._dirty = False
            return

        results = []
        for callee_set in self.method_internal_callees_records.values():
            for callee in callee_set:
                results.append(callee.to_dict())
        DataModel(results).save(self.path)
        self._dirty = False
