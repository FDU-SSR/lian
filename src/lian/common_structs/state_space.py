#!/usr/bin/env python3

import dataclasses
import json
import re
import numpy

from lian.config import config
from lian.config.constants import (
    ACCESS_POINT_KIND,
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
    SYMBOL_OR_STATE,
)
from lian.util import util
from lian.common_structs.graph import BasicElement, BasicSpace

global_state_id = config.START_INDEX
global_state_id_step = 1


def get_global_state_id() -> int:
    return global_state_id


def configure_state_id_stride(start_id: int, step: int = 1):
    """Configure strided state_id allocation for parallel workers or restore stride=1."""
    global global_state_id, global_state_id_step
    global_state_id = start_id
    global_state_id_step = step
_EMPTY_FROZENSET = frozenset()
_JSON_ESCAPE_RE = re.compile(r'[^\x20-\x21\x23-\x5b\x5d-\x7e]')


def _is_int_like(v):
    return type(v) is int or (isinstance(v, numpy.integer) and not isinstance(v, bool))


def _encode_json_str(s: str) -> str:
    if not s:
        return '""'
    if _JSON_ESCAPE_RE.search(s) is None:
        return f'"{s}"'
    return json.dumps(s)


def _dump_int_list(items):
    if not items:
        return "[]"
    parts = []
    for x in items:
        if _is_int_like(x):
            parts.append(str(int(x)))
        else:
            return None
    return "[" + ", ".join(parts) + "]"


def _dump_fields(fields):
    parts = []
    for k, v in fields.items():
        if type(k) is str:
            k_json = _encode_json_str(k)
        elif _is_int_like(k):
            k_json = f'"{int(k)}"'
        else:
            return None
        if isinstance(v, (set, list, tuple)):
            v_json = _dump_int_list(v)
        elif _is_int_like(v):
            v_json = str(int(v))
        else:
            return None
        if v_json is None:
            return None
        parts.append(f"{k_json}: {v_json}")
    return "{" + ", ".join(parts) + "}"


def _dump_array(arr):
    parts = []
    for slot in arr:
        if not isinstance(slot, (set, list, tuple)):
            return None
        s_json = _dump_int_list(slot)
        if s_json is None:
            return None
        parts.append(s_json)
    return "[" + ", ".join(parts) + "]"


def _dump_access_path(ap_list):
    n = len(ap_list)
    if n == 1:
        ap = ap_list[0]
        if type(ap) is AccessPoint and type(ap.kind) is int and type(ap.state_id) is int:
            k = ap.key
            if type(k) is str:
                k_json = _encode_json_str(k)
                return f'[{{"kind": {ap.kind}, "key": {k_json}, "state_id": {ap.state_id}}}]'
            if type(k) is int:
                return f'[{{"kind": {ap.kind}, "key": {k}, "state_id": {ap.state_id}}}]'
    parts = []
    for ap in ap_list:
        if type(ap) is not AccessPoint:
            return None
        kind = ap.kind
        state_id = ap.state_id
        if type(kind) is not int:
            if not _is_int_like(kind):
                return None
            kind = int(kind)
        if type(state_id) is not int:
            if not _is_int_like(state_id):
                return None
            state_id = int(state_id)
        k = ap.key
        if type(k) is str:
            k_json = _encode_json_str(k)
        elif type(k) is int:
            k_json = str(k)
        elif _is_int_like(k):
            k_json = str(int(k))
        else:
            return None
        parts.append(f'{{"kind": {kind}, "key": {k_json}, "state_id": {state_id}}}')
    return "[" + ", ".join(parts) + "]"

@dataclasses.dataclass(frozen=True, slots=True)
class AccessPoint:
    kind: int = ACCESS_POINT_KIND.TOP_LEVEL
    key: str = ""
    state_id: int = -1

    def to_dict(self):
        row_dict = {
            "kind": self.kind,
            "key": self.key,
            "state_id": self.state_id
        }
        return row_dict

    def to_dict_str(self):
        return f"{{\"kind\": \"{util.process_string(self.kind)}\", \"key\": \"{util.process_string(self.key)}\", \"state_id\": \"{self.state_id}\"}}"

    def __eq__(self, other):
        if isinstance(other, AccessPoint):
            return self.kind == other.kind and self.key == other.key and self.state_id == other.state_id
        return False

@dataclasses.dataclass(slots=True)
class State(BasicElement):
    """
    state_id: _id
    data_type: the state's data type
    value: state content
    stmt_id: stmt_id, indicating where the state is defined
    """
    stmt_id: int = -1
    state_id: int = -1
    symbol_or_state: int = SYMBOL_OR_STATE.STATE
    state_type: int = STATE_TYPE_KIND.REGULAR

    data_type: str = ""
    data_type_ids: frozenset[int] = _EMPTY_FROZENSET

    value: object = ""
    fields: dict = dataclasses.field(default_factory=lambda: {})
    array: list[set] = dataclasses.field(default_factory=list)

    tangping_elements: set = dataclasses.field(default_factory=set)
    tangping_flag: bool = False

    source_symbol_id: int = -1
    source_state_id: int = -1
    access_path: list[AccessPoint] = dataclasses.field(default_factory=list)

    # unique_id: int = -1
    # analysis_round_number: int = -1
    # analysis_phase_id: int = -1

    def __post_init__(self):
        if self.state_id == -1:
            global global_state_id
            self.state_id = global_state_id
            global_state_id += global_state_id_step

        if self.source_state_id == -1:
            self.source_state_id = self.state_id

        # global global_unique_id
        # global_unique_id += 1
        # self.unique_id = global_unique_id

    def get_id(self):
        return self.state_id

    def get_data_type(self):
        return self.data_type
    
    @staticmethod
    def _safe_str(obj) -> str:
        """
        Best-effort stringification that won't crash on huge int decimal conversion.
        Keeps plain strings unchanged (no added quotes), to preserve prior behavior.
        """
        if type(obj) is str:
            return obj
        if isinstance(obj, int):
            try:
                return str(obj)
            except ValueError:
                return hex(obj)
        try:
            return str(obj)
        except ValueError:
            # fall back to a literal-safe representation
            return State._safe_literal(obj)

    @staticmethod
    def _safe_literal(obj):
        """
        Convert object into a Python-literal string that is safe against Python's
        max int->decimal string conversion limit.

        Notes:
        - For large ints, we fall back to hex integer literals (0x... / -0x...),
          which remain parseable by ast.literal_eval.
        - For containers, we recursively build literals so loader-side
          ast.literal_eval continues to work.
        """
        # primitives
        if obj is None or isinstance(obj, (bool, float)):
            return repr(obj)

        if isinstance(obj, int):
            try:
                return str(obj)
            except ValueError:
                return hex(obj)

        if isinstance(obj, str):
            return repr(obj)

        # containers
        if isinstance(obj, list):
            return "[" + ", ".join(State._safe_literal(v) for v in obj) + "]"

        if isinstance(obj, tuple):
            inner = ", ".join(State._safe_literal(v) for v in obj)
            if len(obj) == 1:
                inner += ","
            return "(" + inner + ")"

        if isinstance(obj, set):
            if len(obj) == 0:
                return "set()"
            return "{" + ", ".join(State._safe_literal(v) for v in obj) + "}"

        if isinstance(obj, dict):
            parts = []
            for k, v in obj.items():
                parts.append(State._safe_literal(k) + ": " + State._safe_literal(v))
            return "{" + ", ".join(parts) + "}"

        # fallback
        try:
            return repr(obj)
        except ValueError:
            # last resort: stringify, but still avoid crashing the serializer
            return repr(f"<unreprable {type(obj).__name__}>")
        
    def _adjust_fields(self):
        keys_to_move = []
        for k in self.fields:
            if not isinstance(k, str) and isinstance(k, (int, numpy.integer)):
                keys_to_move.append((k, int(k)))

        # 2. Execute in-place movement
        for old_k, new_k in keys_to_move:
            value = self.fields[old_k]
            # Remove the old key
            del self.fields[old_k]
            # Assign the new key
            self.fields[new_k] = value

    def _serialize_fields_tuple(self):
        if self.fields:
            fast = _dump_fields(self.fields)
            if fast is not None:
                fields_str = fast
            else:
                self._adjust_fields()
                fields_str = json.dumps(
                    self.fields, default=lambda x: x.item() if hasattr(x, "item") else list(x)
                )
        else:
            fields_str = "{}"

        if self.tangping_elements:
            fast = _dump_int_list(self.tangping_elements)
            tangping_str = fast if fast is not None else json.dumps(
                [x.item() if hasattr(x, "item") else x for x in self.tangping_elements]
            )
        else:
            tangping_str = "[]"

        if self.array:
            fast = _dump_array(self.array)
            array_str = fast if fast is not None else json.dumps(
                self.array, default=lambda x: x.item() if hasattr(x, "item") else list(x)
            )
        else:
            array_str = "[]"

        if self.access_path:
            fast = _dump_access_path(self.access_path)
            ap_str = fast if fast is not None else json.dumps(
                self.access_path, default=lambda x: x.to_dict()
            )
        else:
            ap_str = "[]"

        if self.data_type_ids:
            sorted_ids = sorted(self.data_type_ids)
            fast = _dump_int_list(sorted_ids)
            dt_ids_str = fast if fast is not None else json.dumps([int(x) for x in sorted_ids])
        else:
            dt_ids_str = "[]"

        val = self.value
        safe_val = val if type(val) is str else self._safe_str(val)
        return dt_ids_str, safe_val, tangping_str, fields_str, array_str, ap_str

    def to_compact_row(self, counter, _id):
        if not (self.fields or self.tangping_elements or self.array or self.access_path or self.data_type_ids):
            val = self.value
            safe_val = val if type(val) is str else self._safe_str(val)
            return (
                counter,
                self.symbol_or_state,
                self.stmt_id,
                None,
                None,
                None,
                None,
                None,
                self.state_id,
                self.data_type,
                "[]",
                safe_val,
                "{}",
                "[]",
                _id,
                self.state_type,
                self.tangping_flag,
                "[]",
                self.source_symbol_id,
                self.source_state_id,
                "[]",
            )
        dt_ids_str, safe_val, tangping_str, fields_str, array_str, ap_str = self._serialize_fields_tuple()
        return (
            counter,
            self.symbol_or_state,
            self.stmt_id,
            None,
            None,
            None,
            None,
            None,
            self.state_id,
            self.data_type,
            dt_ids_str,
            safe_val,
            fields_str,
            array_str,
            _id,
            self.state_type,
            self.tangping_flag,
            tangping_str,
            self.source_symbol_id,
            self.source_state_id,
            ap_str,
        )

    def to_dict(self, counter, _id):
        dt_ids_str, safe_val, tangping_str, fields_str, array_str, ap_str = self._serialize_fields_tuple()
        return {
            "index"                 : counter,
            "symbol_or_state"       : self.symbol_or_state,
            "stmt_id"               : self.stmt_id,
            "state_id"              : self.state_id,
            "name"                  : None,
            "default_data_type"     : None,
            "states"                : None,
            "state_type"            : self.state_type,
            "data_type"             : self.data_type,
            "data_type_ids"         : dt_ids_str,
            "value"                 : safe_val,
            "tangping_flag"         : self.tangping_flag,
            "tangping_elements"     : tangping_str,
            "fields"                : fields_str,
            "array"                 : array_str,
            "source_symbol_id"      : self.source_symbol_id,
            "source_state_id"       : self.source_state_id,
            "access_path"           : ap_str,
            "method_id"             : _id,
        }

    def __eq__(self, other):
        if not isinstance(other, State):
            return False
        return (
            self.data_type == other.data_type and
            self.value == other.value and
            self.fields == other.fields and
            self.array == other.array and
            self.tangping_elements == other.tangping_elements
        )

    def copy(self, stmt_id = None, array_override = None, copy_containers: bool = True, copy_fields: bool = True):
        if stmt_id is None:
            stmt_id = self.stmt_id

        if not copy_containers or (not self.fields and not self.array and not self.tangping_elements):
            fields_copy = {}
            array_copy = [] if array_override is None else array_override
            tp_copy = set()
        elif not copy_fields:
            fields_copy = {}
            array_copy = (
                array_override
                if array_override is not None
                else ([v.copy() if type(v) is set else set(v) for v in self.array] if self.array else [])
            )
            tp_copy = self.tangping_elements.copy() if self.tangping_elements else set()
        else:
            fields_copy = (
                {key: v.copy() if type(v) is set else set(v) for key, v in self.fields.items()}
                if self.fields else {}
            )
            array_copy = (
                array_override
                if array_override is not None
                else ([v.copy() if type(v) is set else set(v) for v in self.array] if self.array else [])
            )
            tp_copy = self.tangping_elements.copy() if self.tangping_elements else set()

        new_state = object.__new__(State)
        new_state.stmt_id = stmt_id
        sid = self.state_id
        if sid == -1:
            global global_state_id
            sid = global_state_id
            global_state_id += global_state_id_step
        new_state.state_id = sid
        new_state.symbol_or_state = self.symbol_or_state
        new_state.state_type = self.state_type
        new_state.data_type = self.data_type
        new_state.data_type_ids = self.data_type_ids
        new_state.value = self.value
        new_state.fields = fields_copy
        new_state.array = array_copy
        new_state.tangping_elements = tp_copy
        new_state.tangping_flag = self.tangping_flag
        new_state.source_symbol_id = self.source_symbol_id
        new_state.source_state_id = sid if self.source_state_id == -1 else self.source_state_id
        new_state.access_path = self.access_path.copy() if self.access_path else []
        return new_state

    def __hash__(self):
        return hash((self.stmt_id, self.state_id))

@dataclasses.dataclass(slots=True)
class Symbol(BasicElement):
    """
    symbol_id: _id
    name: symbol name
    state: list of state
        # a = 3; a.value -> 3
        # a = b; a.value -> b.value
        # a = &b; a.value -> addr_of(b) = b.state.state_id
        # if () {} [merge] value -> [state1, state2, 3, b.value, b.state.state_id]
    stmt_id: it is a stmt_id, indicating which scope the symbol is located at
    alias: another alias name (or symbol_id?) of this symbol
    """
    stmt_id: int = -1
    name: str = ""
    default_data_type: str = ""
    states: set[int] = dataclasses.field(default_factory=set)
    symbol_or_state: int = SYMBOL_OR_STATE.SYMBOL
    symbol_id: int = -1
    source_unit_id: int = -1

    # unique_id: int = -1

    # def __post_init__(self):
    #     global global_unique_id
    #     global_unique_id += 1
    #     self.unique_id = global_unique_id

    def copy(self, stmt_id = None):
        if stmt_id is None:
            stmt_id = self.stmt_id

        return Symbol(
            stmt_id = stmt_id,
            name = self.name,
            default_data_type = self.default_data_type,
            states = self.states.copy(),
            symbol_or_state = self.symbol_or_state,
            symbol_id = self.symbol_id,
            source_unit_id = self.source_unit_id,
        )

    def to_dict(self, counter, _id):
        result = {
            "index": counter,
            "symbol_or_state": self.symbol_or_state,
            "stmt_id": self.stmt_id,
            "source_unit_id": self.source_unit_id,
            "symbol_id": self.symbol_id,
            "name": self.name,
            "default_data_type": self.default_data_type,
            "states": list(self.states),
            "state_id": -1,
            "data_type": None,
            "value": None,
            "fields": None,
            "array": None,
        }

        # if isinstance(_id, tuple):
        #     result["caller_id"] = _id[0]
        #     result["call_stmt_id"] = _id[1]
        #     result["method_id"] = _id[2]
        #     result["hash_id"] = hash(_id)
        # else:
        result["method_id"] = _id

        return result

@dataclasses.dataclass(slots=True)
class ParameterMapping:
    arg_index_in_space: int = -1
    arg_state_id: int = -1
    arg_source_symbol_id: int = -1
    arg_access_path: list[AccessPoint] = dataclasses.field(default_factory=list)
    parameter_symbol_id: int = -1
    parameter_type: int = LIAN_INTERNAL.PARAMETER_DECL
    parameter_access_path: AccessPoint = None
    is_default_value: bool = False

    def copy(self):
        return ParameterMapping(
            arg_index_in_space = self.arg_index_in_space,
            arg_state_id = self.arg_state_id,
            arg_source_symbol_id = self.arg_source_symbol_id,
            arg_access_path = self.arg_access_path.copy(),
            parameter_symbol_id = self.parameter_symbol_id,
            parameter_type = self.parameter_type,
            parameter_access_path = self.parameter_access_path,
            is_default_value = self.is_default_value
        )

    def to_dict(self, _id):
        return {
            "hash_id": hash(_id),
            "caller_id": _id.caller_id,
            "call_stmt_id": _id.call_stmt_id,
            "callee_id": _id.callee_id,
            "arg_index_in_space": self.arg_index_in_space,
            "arg_state_id": self.arg_state_id,
            "arg_source_symbol_id": self.arg_source_symbol_id,
            "arg_access_path": [p.to_dict_str() for p in self.arg_access_path],
            "parameter_symbol_id": self.parameter_symbol_id,
            "parameter_type": self.parameter_type,
            "parameter_access_path": self.parameter_access_path.to_dict_str() if self.parameter_access_path else None,
            "is_default_value": self.is_default_value,
        }

@dataclasses.dataclass
class ShiftIndexResult:
    new_indexes: object = None
    old_index_to_new_index: dict = dataclasses.field(default_factory=lambda: {})
    new_index_to_old_index: dict = dataclasses.field(default_factory=lambda: {})

class SymbolStateSpace(BasicSpace, ShiftIndexResult):
    def __init__(self):
        self.space = []
        self.state_index_to_id = {}
        self.new_indexes = None
        self.old_index_to_new_index = {}
        self.new_index_to_old_index = {}

    def rescan(self):
        self.state_index_to_id = {}
        if self.space:
            for index, item in enumerate(self.space):
                if isinstance(item, State):
                    self.state_index_to_id[index] = item.state_id

    def to_compact_rows(self, _id):
        results = []
        append = results.append
        sym_cls = Symbol
        st_cls = State
        for counter, element in enumerate(self.space):
            t = type(element)
            if t is st_cls:
                append(element.to_compact_row(counter, _id))
            elif t is sym_cls:
                append((
                    counter,
                    element.symbol_or_state,
                    element.stmt_id,
                    element.source_unit_id,
                    element.symbol_id,
                    element.name,
                    element.default_data_type,
                    list(element.states),
                    -1,
                    None,
                    None,
                    None,
                    None,
                    None,
                    _id,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                ))
            else:
                append(element.to_dict(counter, _id))
        return results

    def to_dict(self, _id):
        results = []
        for counter in range(len(self.space)):
            element = self.space[counter]
            results.append(element.to_dict(counter, _id))
        return results

    def add(self, item):
        t = type(item)
        if t is State:
            index = len(self.space)
            self.space.append(item)
            self.state_index_to_id[index] = item.state_id
            return index
        if t is Symbol:
            index = len(self.space)
            self.space.append(item)
            return index

        if util.is_empty(item):
            return -1

        index = len(self.space)
        self.space.append(item)

        if isinstance(item, State):
            self.state_index_to_id[index] = item.state_id

        return index

    def convert_state_index_to_state_id(self, state_index):
        return self.state_index_to_id.get(state_index, -1)

    def convert_state_indexes_to_state_ids(self, state_indexes):
        state_ids = set()
        for each_index in state_indexes:
            each_id = self.convert_state_index_to_state_id(each_index)
            if each_id > 0:
                state_ids.add(each_id)
        return state_ids

    def exist_state_index(self, index):
        return index in self.state_index_to_id

    def copy(self):
        copied = SymbolStateSpace()
        for item in self.space:
            copied.add(item.copy())
        copied.old_index_to_new_index = self.old_index_to_new_index.copy()
        copied.new_index_to_old_index = self.new_index_to_old_index.copy()
        return copied

    def cap_state_indexes(self, indexes, limit: int, dedup_state_id: bool = False):
        if not indexes:
            return set()
        if not dedup_state_id and len(indexes) <= limit:
            if all(type(x) is int for x in indexes):
                return indexes
            if any(isinstance(x, numpy.integer) for x in indexes):
                return {int(x) if isinstance(x, numpy.integer) else x for x in indexes}
            return indexes
        if dedup_state_id and len(indexes) <= 1:
            if all(type(x) is int for x in indexes):
                return indexes

        space = self.space
        space_len = len(space)
        best_by_sid = {}
        int_elems = []
        other_elems = []
        for raw_idx in indexes:
            if type(raw_idx) is int:
                idx = raw_idx
                state = space[idx] if 0 <= idx < space_len else None
                if dedup_state_id and type(state) is State and state.state_id != -1:
                    prev = best_by_sid.get(state.state_id)
                    if prev is None or idx > prev:
                        best_by_sid[state.state_id] = idx
                else:
                    int_elems.append(idx)
            elif isinstance(raw_idx, numpy.integer):
                idx = int(raw_idx)
                state = space[idx] if 0 <= idx < space_len else None
                if dedup_state_id and type(state) is State and state.state_id != -1:
                    prev = best_by_sid.get(state.state_id)
                    if prev is None or idx > prev:
                        best_by_sid[state.state_id] = idx
                else:
                    int_elems.append(idx)
            else:
                other_elems.append(raw_idx)

        if dedup_state_id and not other_elems:
            int_elems.extend(best_by_sid.values())
            if len(int_elems) <= limit:
                return set(int_elems)
        elif dedup_state_id:
            int_elems.extend(best_by_sid.values())
            if len(int_elems) + len(other_elems) <= limit:
                return set(int_elems) | set(other_elems)

        decl_elems = []
        regular_elems = []
        for idx in sorted(int_elems, reverse=True):
            state = space[idx] if 0 <= idx < space_len else None
            if type(state) is State and state.data_type in (LIAN_INTERNAL.METHOD_DECL, LIAN_INTERNAL.CLASS_DECL):
                decl_elems.append(idx)
            else:
                regular_elems.append(idx)

        kept = decl_elems[:limit]
        for tail in (regular_elems, other_elems):
            if len(kept) < limit and tail:
                kept.extend(tail[: limit - len(kept)])
        return set(kept)

    def copy_shifted_into(self, target_space, baseline_index: int):
        shift = baseline_index
        target_list = target_space.space
        state_idx_map = target_space.state_index_to_id
        for item in self.space:
            t = type(item)
            if t is Symbol or (t is not State and isinstance(item, Symbol)):
                if item.states:
                    states = {i if i == -1 else i + shift for i in item.states} if shift else item.states.copy()
                else:
                    states = set()
                target_list.append(Symbol(
                    stmt_id=item.stmt_id,
                    name=item.name,
                    default_data_type=item.default_data_type,
                    states=states,
                    symbol_or_state=item.symbol_or_state,
                    symbol_id=item.symbol_id,
                    source_unit_id=item.source_unit_id,
                ))
            elif t is State or isinstance(item, State):
                if shift:
                    fields = {k: ({i if i == -1 else i + shift for i in v} if v else set()) for k, v in item.fields.items()} if item.fields else {}
                    array = [({i if i == -1 else i + shift for i in v} if v else set()) for v in item.array] if item.array else []
                    tp = {i if i == -1 else i + shift for i in item.tangping_elements} if item.tangping_elements else set()
                else:
                    fields = {k: v.copy() for k, v in item.fields.items()} if item.fields else {}
                    array = [v.copy() for v in item.array] if item.array else []
                    tp = item.tangping_elements.copy() if item.tangping_elements else set()
                idx = len(target_list)
                target_list.append(State(
                    stmt_id=item.stmt_id,
                    state_id=item.state_id,
                    symbol_or_state=item.symbol_or_state,
                    state_type=item.state_type,
                    data_type=item.data_type,
                    data_type_ids=item.data_type_ids,
                    value=item.value,
                    fields=fields,
                    array=array,
                    tangping_elements=tp,
                    tangping_flag=item.tangping_flag,
                    source_symbol_id=item.source_symbol_id,
                    source_state_id=item.source_state_id,
                    access_path=item.access_path.copy() if item.access_path else [],
                ))
                state_idx_map[idx] = item.state_id
            elif not util.is_empty(item):
                target_space.add(item.copy())

    def __repr__(self):
        return str(self.to_dict(0))

    def __len__(self):
        return len(self.space)

    def shift_indexes(self, target_indexes, baseline_index, shift_result = None):
        # shift target_indexes by baseline_index
        old_index_to_new_index = {}
        new_index_to_old_index = {}
        new_indexes = []
        is_list = True
        if isinstance(target_indexes, set):
            new_indexes = set()
            is_list = False

        if util.is_available(shift_result):
            shift_result.new_indexes = new_indexes
            old_index_to_new_index = shift_result.old_index_to_new_index
            new_index_to_old_index = shift_result.new_index_to_old_index

        for index in target_indexes:
            if index in old_index_to_new_index:
                if is_list:
                    new_indexes.append(old_index_to_new_index[index])
                else:
                    new_indexes.add(old_index_to_new_index[index])
                continue
            new_index = index + baseline_index
            old_index_to_new_index[index] = new_index
            new_index_to_old_index[new_index] = index
            if is_list:
                new_indexes.append(new_index)
            else:
                new_indexes.add(new_index)

        if util.is_available(shift_result):
            shift_result.old_index_to_new_index.update(old_index_to_new_index)
            shift_result.new_index_to_old_index.update(new_index_to_old_index)
        return new_indexes

    def extract_related_elements_to_new_space(self, target_list):
        src_space = self.space
        src_len = len(src_space)
        state_cls = State
        sym_cls = Symbol
        all_indexes = set()
        target_list_copy = set(target_list)

        # scanning all needed elements
        while target_list_copy:
            index = target_list_copy.pop()
            if index in all_indexes:
                continue
            if type(index) is int:
                if index < 0 or index >= src_len:
                    continue
            elif not isinstance(index, numpy.integer) or int(index) < 0 or int(index) >= src_len:
                continue
            content = src_space[index]
            if content is None:
                continue
            t = type(content)
            if t is state_cls or (t is not sym_cls and isinstance(content, state_cls)):
                all_indexes.add(index)
                if content.fields:
                    for each_value in content.fields.values():
                        target_list_copy.update(each_value)
                if content.tangping_elements:
                    target_list_copy.update(content.tangping_elements)
                if content.array:
                    for each_value in content.array:
                        target_list_copy.update(each_value)
            elif t is sym_cls or isinstance(content, sym_cls):
                all_indexes.add(index)
                if content.states:
                    target_list_copy.update(content.states)
            elif not util.is_empty(content):
                all_indexes.add(index)

        sorted_indexes = sorted(all_indexes)
        old_index_to_new_index = {}
        new_index_to_old_index = {}
        for new_idx, old_idx in enumerate(sorted_indexes):
            old_index_to_new_index[old_idx] = new_idx
            new_index_to_old_index[new_idx] = old_idx

        def _remap_index_set(old_indexes):
            if not old_indexes:
                return set() if type(old_indexes) is set else ([] if type(old_indexes) is list else old_indexes)
            ti = type(old_indexes)
            if ti is set or isinstance(old_indexes, set):
                return {old_index_to_new_index[i] for i in old_indexes if i in old_index_to_new_index}
            if ti is list or isinstance(old_indexes, list):
                return [old_index_to_new_index[i] for i in old_indexes if i in old_index_to_new_index]
            if ti is int or isinstance(old_indexes, numpy.integer):
                return old_index_to_new_index.get(old_indexes, old_indexes)
            return old_indexes

        results = []
        results_append = results.append
        state_idx_map = {}
        for new_idx, old_idx in enumerate(sorted_indexes):
            content = src_space[old_idx]
            t = type(content)
            if t is state_cls or (t is not sym_cls and isinstance(content, state_cls)):
                copied = content.copy(copy_containers=False)
                if content.tangping_elements:
                    copied.tangping_elements = _remap_index_set(content.tangping_elements)
                if content.fields:
                    copied.fields = {k: _remap_index_set(v) for k, v in content.fields.items()}
                if content.array:
                    copied.array = [_remap_index_set(slot) for slot in content.array]
                state_idx_map[new_idx] = copied.state_id
                results_append(copied)
            elif t is sym_cls or isinstance(content, sym_cls):
                copied = Symbol(
                    stmt_id=content.stmt_id,
                    name=content.name,
                    default_data_type=content.default_data_type,
                    states=_remap_index_set(content.states) if content.states else set(),
                    symbol_or_state=content.symbol_or_state,
                    symbol_id=content.symbol_id,
                    source_unit_id=content.source_unit_id,
                )
                results_append(copied)
            else:
                results_append(content.copy())

        space = SymbolStateSpace()
        space.space = results
        space.state_index_to_id = state_idx_map
        space.old_index_to_new_index = old_index_to_new_index
        space.new_index_to_old_index = new_index_to_old_index
        return space

    def compact_duplicate_state_ids(self):
        state_id_to_indexes = {}
        has_duplicates = False
        for idx, item in enumerate(self.space):
            if isinstance(item, State) and item.state_id != -1:
                group = state_id_to_indexes.get(item.state_id)
                if group is None:
                    state_id_to_indexes[item.state_id] = [idx]
                else:
                    group.append(idx)
                    has_duplicates = True

        if not has_duplicates:
            return self

        new_space = []
        compact_to_dedup = {}
        handled_state_ids = set()

        for idx, item in enumerate(self.space):
            if not isinstance(item, State) or item.state_id == -1:
                new_idx = len(new_space)
                new_space.append(item)
                compact_to_dedup[idx] = new_idx
                continue

            state_id = item.state_id
            if state_id in handled_state_ids:
                continue
            handled_state_ids.add(state_id)

            group = state_id_to_indexes[state_id]
            new_idx = len(new_space)
            if len(group) == 1:
                new_space.append(item)
                compact_to_dedup[idx] = new_idx
                continue

            merged = item.copy()
            merged_array = []
            merged_fields = {}
            merged_tangping_elements = set()
            merged_tangping_flag = False
            for g_idx in group:
                g_state = self.space[g_idx]
                for arr_pos, arr_set in enumerate(g_state.array):
                    util.add_to_list_with_default_set(merged_array, arr_pos, arr_set)
                for field_name, field_set in g_state.fields.items():
                    util.add_to_dict_with_default_set(merged_fields, field_name, field_set)
                merged_tangping_flag |= g_state.tangping_flag
                merged_tangping_elements.update(g_state.tangping_elements)
                compact_to_dedup[g_idx] = new_idx

            if merged_tangping_flag:
                for arr_set in merged_array:
                    merged_tangping_elements.update(arr_set)
                for field_set in merged_fields.values():
                    merged_tangping_elements.update(field_set)
                merged.array = []
                merged.fields = {}
            else:
                merged.array = merged_array
                merged.fields = merged_fields
            merged.tangping_flag = merged_tangping_flag
            merged.tangping_elements = merged_tangping_elements
            new_space.append(merged)

        def _remap(indexes):
            if isinstance(indexes, set):
                return {compact_to_dedup[i] for i in indexes if i in compact_to_dedup}
            if isinstance(indexes, list):
                return [compact_to_dedup[i] for i in indexes if i in compact_to_dedup]
            if isinstance(indexes, (int, numpy.integer)):
                return compact_to_dedup.get(indexes, indexes)
            return indexes

        self.space = new_space
        for element in new_space:
            if isinstance(element, State):
                element.tangping_elements = self.cap_state_indexes(
                    _remap(element.tangping_elements), config.MAX_TANGPING_ELEMENTS
                )
                for field_name in list(element.fields.keys()):
                    element.fields[field_name] = self.cap_state_indexes(
                        _remap(element.fields[field_name]), config.MAX_FIELD_STATES
                    )
                element.array = [
                    self.cap_state_indexes(_remap(idx_group), config.MAX_FIELD_STATES)
                    for idx_group in element.array
                ]
            elif isinstance(element, Symbol):
                element.states = _remap(element.states)

        if self.old_index_to_new_index:
            self.old_index_to_new_index = {
                old_i: compact_to_dedup[c_i]
                for old_i, c_i in self.old_index_to_new_index.items()
                if c_i in compact_to_dedup
            }
        else:
            self.old_index_to_new_index = compact_to_dedup

        new_index_to_old_index = {}
        for old_i, new_i in self.old_index_to_new_index.items():
            if new_i not in new_index_to_old_index:
                new_index_to_old_index[new_i] = old_i
        self.new_index_to_old_index = new_index_to_old_index

        self.rescan()
        return self

    def append_space_copy(self, another, mutate_source=True):
        baseline_index = len(self.space)
        old_index_to_new_index = {
            old_index: baseline_index + old_index
            for old_index in range(len(another))
        }
        new_index_to_old_index = {
            new_index: old_index
            for old_index, new_index in old_index_to_new_index.items()
        }

        def shift_references(indexes):
            is_set = isinstance(indexes, set)
            shifted = set() if is_set else []
            for index in indexes:
                if index not in old_index_to_new_index:
                    raise IndexError(
                        f"symbol state space reference index {index} "
                        "is out of range"
                    )
                if is_set:
                    shifted.add(old_index_to_new_index[index])
                else:
                    shifted.append(old_index_to_new_index[index])
            return shifted

        copied_elements = []
        for source in another:
            t = type(source)
            if t is State or isinstance(source, State):
                element = source.copy(copy_containers=False)
                element.tangping_elements = shift_references(
                    source.tangping_elements
                )
                element.fields = {
                    name: shift_references(indexes)
                    for name, indexes in source.fields.items()
                }
                element.array = [
                    shift_references(indexes) for indexes in source.array
                ]
            elif t is Symbol or isinstance(source, Symbol):
                element = Symbol(
                    stmt_id=source.stmt_id,
                    name=source.name,
                    default_data_type=source.default_data_type,
                    states=shift_references(source.states),
                    symbol_or_state=source.symbol_or_state,
                    symbol_id=source.symbol_id,
                    source_unit_id=source.source_unit_id,
                )
            else:
                element = source.copy()
            copied_elements.append(element)

        for element in copied_elements:
            self.add(element)

        if mutate_source:
            another.old_index_to_new_index = old_index_to_new_index
            another.new_index_to_old_index = new_index_to_old_index
        return old_index_to_new_index
