#!/usr/bin/env python3

import dataclasses
import json
import networkx as nx
import numpy

from lian.util import util
from lian.common_structs.graph import BasicGraphWithSelfCircle

@dataclasses.dataclass(slots=True)
class StateDefNode:
    index: int = -1
    state_id: int = -1
    stmt_id: int = -1
    _hash: int = dataclasses.field(init=False, repr=False, compare=False)

    def __post_init__(self):
        self._hash = hash((self.index, self.state_id, self.stmt_id))

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other: object) -> bool:
        return isinstance(other, StateDefNode) and self.state_id == other.state_id and self.index == other.index and self.stmt_id == other.stmt_id

    def to_dict(self, method_id, bit_pos):
        return {
            "method_id": method_id,
            "bit_pos": bit_pos,
            "index": self.index,
            "state_id": self.state_id,
            "stmt_id": self.stmt_id
        }
    
    def to_simple_dict(self):
        return {
            "index": int(self.index),
            "state_id": int(self.state_id),
            "stmt_id": int(self.stmt_id)
        }

@dataclasses.dataclass(slots=True)
class SymbolDefNode:
    index: int = -1
    symbol_id: int = -1
    stmt_id: int = -1
    _hash: int = dataclasses.field(init=False, repr=False, compare=False)

    def __post_init__(self):
        self._hash = hash((self.index, self.symbol_id, self.stmt_id))

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SymbolDefNode) and self.index == other.index and self.symbol_id == other.symbol_id and self.stmt_id == other.stmt_id

    def to_tuple(self):
        return (self.index, self.symbol_id, self.stmt_id,)

    def to_dict(self, method_id = -1, bit_pos = -1):
        return {
            "method_id": method_id,
            "bit_pos": bit_pos,
            "index": self.index,
            "symbol_id": self.symbol_id,
            "stmt_id": self.stmt_id
        }
    
    def to_simple_dict(self):
        return {
            "index": int(self.index),
            "symbol_id": int(self.symbol_id),
            "stmt_id": int(self.stmt_id)
        }

@dataclasses.dataclass
class LastSymbolDefNode:
    index: int = -1
    symbol_id: int = -1
    last_stmt_id: int= -1

    def __hash__(self) -> int:
        return hash((self.index, self.symbol_id, self.last_stmt_id))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SymbolDefNode) and self.index == other.index and self.symbol_id == other.symbol_id and self.last_stmt_id == other.last_stmt_id

@dataclasses.dataclass(slots=True)
class StmtStatus:
    stmt_id: int = -1

    defined_symbol: int = -1
    used_symbols: list[int] = dataclasses.field(default_factory=list)
    implicitly_defined_symbols: list[int] = dataclasses.field(default_factory=list)
    implicitly_used_symbols: list[int] = dataclasses.field(default_factory=list)
    in_symbol_bits: set[SymbolDefNode]   = dataclasses.field(default_factory=set)
    out_symbol_bits: set[SymbolDefNode] = dataclasses.field(default_factory=set)

    defined_states: set[int]= dataclasses.field(default_factory=set)
    in_state_bits: set[StateDefNode]  = dataclasses.field(default_factory=set)
    out_state_bits: set[StateDefNode] = dataclasses.field(default_factory=set)

    field_name: str = ""

    def copy(self):
        return StmtStatus(
            stmt_id = self.stmt_id,
            defined_symbol = self.defined_symbol,
            used_symbols = self.used_symbols.copy(),
            implicitly_defined_symbols = self.implicitly_defined_symbols.copy(),
            implicitly_used_symbols = self.implicitly_used_symbols.copy(),
            in_symbol_bits = self.in_symbol_bits,
            out_symbol_bits = self.out_symbol_bits,
            defined_states = self.defined_states.copy(),
            in_state_bits = self.in_state_bits,
            out_state_bits = self.out_state_bits,
            field_name = self.field_name,
        )

    def to_dict(self, method_id):
        new_in_symbol_bits = []
        for each_bit in self.in_symbol_bits:
            new_in_symbol_bits.append(each_bit.to_simple_dict())

        new_out_symbol_bits = []
        for each_bit in self.out_symbol_bits:
            new_out_symbol_bits.append(each_bit.to_simple_dict())

        new_in_state_bits = []
        for each_bit in self.in_state_bits:
            new_in_state_bits.append(each_bit.to_simple_dict())

        new_out_state_bits = []
        for each_bit in self.out_state_bits:
            new_out_state_bits.append(each_bit.to_simple_dict())

        return {
            "method_id"                 : method_id,
            "stmt_id"                   : self.stmt_id,
            "defined_symbol"            : self.defined_symbol,
            "used_symbols"              : json.dumps(self.used_symbols),
            "implicitly_defined_symbols": json.dumps(self.implicitly_defined_symbols),
            "implicitly_used_symbols"   : json.dumps(self.implicitly_used_symbols),
            "in_symbol_bits"            : json.dumps(new_in_symbol_bits),
            "out_symbol_bits"           : json.dumps(new_out_symbol_bits),
            "defined_states"            : json.dumps(list(self.defined_states)),
            "in_state_bits"             : json.dumps(new_in_state_bits),
            "out_state_bits"            : json.dumps(new_out_state_bits),
            "field"                     : self.field_name,
        }

class BitVectorManager:
    def __init__(self):
        self.bit_vector_id = 0
        self.counter = 1
        self.id_to_bit_pos = {}
        self.bit_pos_to_id = {}

    def init(self, id_list: set):
        for bit_id in id_list:
            self.add_bit_id(bit_id)

    def to_dict(self, method_id):
        results = []
        for bit_pos, bit_id in self.bit_pos_to_id.items():
            if isinstance(bit_id, (int, numpy.int64)):
                results.append({
                    "method_id": method_id,
                    "bit_pos": bit_pos,
                    "stmt_id": bit_id,
                })
            elif isinstance(bit_id, (SymbolDefNode, StateDefNode)):
                results.append(bit_id.to_dict(method_id, bit_pos))
        return results

    def add_bit_id(self, bit_id):
        if not isinstance(bit_id, (SymbolDefNode, StateDefNode)):
            raise ValueError(f"bit_id {bit_id} is not a SymbolDefNode or StateDefNode")
        if bit_id in self.id_to_bit_pos:
            return
        self.id_to_bit_pos[bit_id] = self.counter
        self.bit_pos_to_id[self.counter] = bit_id
        self.counter += 1

    def find_bit_pos_by_id(self, bit_id):
        return self.id_to_bit_pos.get(bit_id, -1)

    # find all 1s -> bit_id
    def explain(self, bit_vector):
        return bit_vector

    def kill_bit_ids(self, bit_vector, id_list):
        if not bit_vector or not id_list:
            return bit_vector
        if isinstance(bit_vector, set) and isinstance(id_list, (set, frozenset)):
            if len(bit_vector) < len(id_list):
                bit_vector.difference_update(bit_vector & id_list)
            else:
                bit_vector.difference_update(id_list)
            return bit_vector
        for bit_id in id_list:
            if not isinstance(bit_id, (SymbolDefNode, StateDefNode)):
                raise ValueError(f"bit_id {bit_id} is not a SymbolDefNode or StateDefNode")

            bit_vector.discard(bit_id)
        return bit_vector

    def gen_bit_ids(self, bit_vector, id_list):
        for bit_id in id_list:

            if not isinstance(bit_id, (SymbolDefNode, StateDefNode)):
                raise ValueError(f"bit_id {bit_id} is not a SymbolDefNode or StateDefNode")
            
            bit_vector.add(bit_id)
        return bit_vector

    def is_bit_id_available(self, bit_vector, bit_id):
        bit_pos = self.id_to_bit_pos.get(bit_id)
        if bit_pos is not None:
            if (bit_vector & (1 << bit_pos)) != 0:
                return True
        return False



    def copy(self):
        bit_vector_manager = BitVectorManager()
        bit_vector_manager.bit_vector_id = self.bit_vector_id
        bit_vector_manager.counter = self.counter
        bit_vector_manager.id_to_bit_pos = self.id_to_bit_pos.copy()
        bit_vector_manager.bit_pos_to_id = self.bit_pos_to_id.copy()
        return bit_vector_manager

class SymbolGraph(BasicGraphWithSelfCircle):
    def __init__(self, method_id):
        super().__init__()
        self.method_id = method_id
        self.graph = nx.DiGraph()

    def add_edge(self, src_node, dst_node, weight = None):
        if util.is_empty(src_node) or util.is_empty(dst_node):
            return
        
        self._add_one_edge(src_node, dst_node, weight)

class StateGraph(SymbolGraph):
    pass
