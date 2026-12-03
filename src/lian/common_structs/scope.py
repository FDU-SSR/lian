#!/usr/bin/env python3

import dataclasses

from lian.config.constants import LIAN_SYMBOL_KIND
from lian.common_structs.graph import BasicElement, BasicSpace

@dataclasses.dataclass
class ImportStmtInfo:
    stmt_id: int            = -1
    imported_unit_id: int   = -1
    imported_stmt_id: int   = -1
    is_parsed: bool         = False
    is_unit: bool           = False

@dataclasses.dataclass(slots=True)
class Scope(BasicElement):
    unit_id: int = -1
    stmt_id: int = -1
    scope_id: int = -1
    parent_stmt_id: int = -1
    scope_kind: LIAN_SYMBOL_KIND = LIAN_SYMBOL_KIND.METHOD_KIND
    source: str = ""            # for from_import_stmt source import name as alis
    name: str = ""
    # attrs: list = dataclasses.field(default_factory=list)
    attrs: str = ""
    supers: str = ""
    alias: str = ""

    def get_id(self):
        return self.stmt_id

    def to_dict(self):
        row_dict = {
            "unit_id": self.unit_id,
            "stmt_id": self.stmt_id,
            "scope_id": self.scope_id,
            "parent_stmt_id": self.parent_stmt_id,
            "scope_kind": self.scope_kind,
            "name": self.name,
            "attrs": self.attrs,
            "supers": self.supers,
            "alias": self.alias,
            "source": self.source
        }
        return row_dict

    def from_dict(self, _dict: dict):
        for key, value in _dict.items():
            if hasattr(self, key):
                setattr(self, key, value)
        return self

    def __repr__(self):
        result = self.to_dict()
        return (f"Scope [{str(result)}]")

class ScopeSpace(BasicSpace):
    def to_dict(self):
        results = []
        for row in self.space:
            results.append(row.to_dict())
        return results

@dataclasses.dataclass
class SourceSymbolScopeInfo:
    source_unit_id:int = -1
    source_symbol_id:int = -1 # Also functions as source_decl_stmt_id
    decl_scope_id: int = -1
    current_symbol_id: int = -1

    def __post_init__(self):
        # After instantiation, defaults to source_symbol_id if current_symbol_id is not explicitly assigned
        if self.current_symbol_id == -1:
            self.current_symbol_id = self.source_symbol_id

@dataclasses.dataclass
class UnitSymbolDeclSummary:
    unit_id: int = -1
     # <variable_name: set<scope_id>>
    symbol_name_to_scope_ids: dict[str, set] = dataclasses.field(default_factory=dict)
    # <scope_id: <variable_name, stmt_id>>
    scope_id_to_symbol_info: dict[int, dict[str, int]] = dataclasses.field(default_factory=dict)
    # <scope_id: set<scope_id>>
    scope_id_to_available_scope_ids: dict[int, set[int]] = dataclasses.field(default_factory=dict)

    def __repr__(self):
        return  f"UnitSymbolDeclSummary(\n" \
                f"symbol_name_to_scope_ids:{str(self.symbol_name_to_scope_ids)}\n" \
                f"scope_id_to_symbol_info:{str(self.scope_id_to_symbol_info)}\n" \
                f"scope_id_to_available_scope_ids:{str(self.scope_id_to_available_scope_ids)})"

class SymbolNodeInImportGraph:
    def __init__(self, scope_id, symbol_type, symbol_id, symbol_name, unit_id=-1):
        self.scope_id:int = scope_id
        self.symbol_type:int = symbol_type
        self.symbol_id:int = symbol_id
        self.symbol_name:str = symbol_name
        self.unit_id:int = unit_id

    def clone(self):
        node = SymbolNodeInImportGraph(
            self.scope_id,
            self.symbol_type,
            self.symbol_id,
            self.symbol_name,
            self.unit_id
        )
        return node

    def __eq__(self, value):
        if isinstance(value, SymbolNodeInImportGraph):
            return (
                self.scope_id == value.scope_id and
                self.symbol_type == value.symbol_type and
                self.symbol_id == value.symbol_id and
                self.symbol_name == value.symbol_name and
                self.unit_id == value.unit_id
            )
        return False

    def __hash__(self):
        return hash((
            self.scope_id, self.symbol_type, self.symbol_id,
            self.symbol_name, self.unit_id
        ))
        #return hash((self.scope_id, self.symbol_type, self.symbol_id, self.symbol_name))

    def to_dict(self):
        result = {
            "scope_id": self.scope_id,
            "symbol_type": self.symbol_type,
            "symbol_id": self.symbol_id,
            "symbol_name": self.symbol_name,
        }
        if self.unit_id > 0:
            result["unit_id"] = self.unit_id

        return result

    def to_tuple(self):
        return (
            self.scope_id, self.symbol_type, self.symbol_id,
            self.symbol_name, self.unit_id
        )

    def __repr__(self):
        return f"SymbolNode(scope_id={self.scope_id}, symbol_type={self.symbol_type}, symbol_id={self.symbol_id}, symbol_name={self.symbol_name}, unit_id={self.unit_id})"

@dataclasses.dataclass
class MethodInClass:
    unit_id: int = -1
    class_id: int = -1
    name: str = ""
    stmt_id: int = -1

    def to_dict(self):
        return {
            "unit_id": self.unit_id,
            "class_id": self.class_id,
            "name": self.name,
            "stmt_id": self.stmt_id
        }

    def __repr__(self) -> str:
        return f"MethodInClass(unit_id={self.unit_id}, class_id={self.class_id}, name={self.name}, stmt_id={self.stmt_id})"

    def __hash__(self) -> int:
        return hash((self.class_id, self.name, self.unit_id))

@dataclasses.dataclass
class TypeNode:
    name: str = ""
    class_stmt_id: int = -1
    unit_id: int = -1
    parent_name: str = ""
    parent_id: int = -1
    parent_index: int = -1

    def to_dict(self):
        return {
            "class_stmt_id": self.class_stmt_id,
            "unit_id": self.unit_id,
            "parent_name": self.parent_name,
            "parent_id": self.parent_id,
            "parent_index": self.parent_index,
            "name": self.name
        }

    def __repr__(self) -> str:
        return f"TypeNode(class_stmt_id={self.class_stmt_id}, unit_id={self.unit_id}, parent_name={self.parent_name}, parent_id={self.parent_id}, parent_index={self.parent_index}, name={self.name})"

@dataclasses.dataclass
class TypeGraphEdge:
    parent_name: str = ""
    name: str = ""
    parent_pos: int = -1

    def __hash__(self) -> int:
        return hash((self.parent_name, self.name, self.parent_pos))

    def __eq__(self, other) -> bool:
        if not isinstance(other, TypeGraphEdge):
            return False
        return self.parent_name == other.parent_name and self.name == other.name and self.parent_pos == other.parent_pos

    def to_dict(self):
        return {
            "parent_name": self.parent_name,
            "name": self.name,
            "parent_pos": self.parent_pos
        }

@dataclasses.dataclass
class CountStmtDefStateNode:
    """Inspect the number of new states created by different statement types (for debugging purposes)"""
    stmt_id : int
    stmt_operation : str = ""
    in_states : set[int] = dataclasses.field(default_factory=set)
    new_out_states_len : int = 0


    def add_new_states_count(self, len):
        self.new_out_states_len += len


    def print_as_beautiful_dict(self):
        ordered_fields = [
            'new_out_states_len',
            'stmt_id',
            'stmt_operation',
            'in_states'
        ]
        node_dict = dataclasses.asdict(self)
        print(f"{'='*20} Node {node_dict['stmt_id']} {'='*20}")
        for field in ordered_fields:
            value = node_dict[field]

            if field == 'in_states':
                print(f"{field:18} :")
                if isinstance(value, dict):
                    for key, val in value.items():
                        print(f"{'':20}{key:6} : {val}")
                else:
                    print(f"{'':20}{value}")
            else:
                print(f"{field:18} : {value}")

        print(f"{'='*50}")

    def print_as_dict(self):
        ordered_fields = [
            'new_out_states_len',
            'stmt_id',
            'stmt_operation',
            'in_states'
        ]
        node_dict = dataclasses.asdict(self)
        ordered_dict = {field: node_dict[field] for field in ordered_fields}
