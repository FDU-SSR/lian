#!/usr/bin/env python3

import dataclasses
from collections import defaultdict

from lian.config.constants import SFG_NODE_KIND
from lian.util import readable_gir, util
from lian.util.data_model import Row
from lian.common_structs.call_path import CallSite
from lian.common_structs.dataflow import SymbolGraph

class StateFlowGraph(SymbolGraph):
    def __init__(self, method_id):
        super().__init__(method_id)
        self.state_index_to_nodes = defaultdict(set)

    def _index_state_node(self, node):
        if isinstance(node, SFGNode) and node.node_type == SFG_NODE_KIND.STATE:
            self.state_index_to_nodes[node.index].add(node)

    def _add_one_edge(self, src_node, dst_node, weight):
        if type(src_node) is SFGNode and type(dst_node) is SFGNode:
            self.graph.add_edge(src_node, dst_node, weight = weight)
            if src_node.node_type == SFG_NODE_KIND.STATE:
                self.state_index_to_nodes[src_node.index].add(src_node)
            if dst_node.node_type == SFG_NODE_KIND.STATE:
                self.state_index_to_nodes[dst_node.index].add(dst_node)
            return
        super()._add_one_edge(src_node, dst_node, weight)
        if self.graph.has_node(src_node):
            self._index_state_node(src_node)
        if self.graph.has_node(dst_node):
            self._index_state_node(dst_node)

    def add_edge(self, src_node, dst_node, weight = None):
        if type(src_node) is SFGNode and type(dst_node) is SFGNode:
            self._add_one_edge(src_node, dst_node, weight)
            return
        if util.is_empty(dst_node):
            return

        if isinstance(src_node, list):
            for node in src_node:
                if util.is_empty(node):
                    continue
                self._add_one_edge(node, dst_node, weight)
        else:
            if util.is_empty(src_node):
                return
            self._add_one_edge(src_node, dst_node, weight)


class NullStateFlowGraph:
    """No-op StateFlowGraph used in P2 when SFG output is not requested."""

    __slots__ = ("method_id", "graph", "state_index_to_nodes")

    def __init__(self, method_id=-1):
        self.method_id = method_id
        self.graph = None
        self.state_index_to_nodes = {}

    def add_edge(self, src_node, dst_node, weight=None):
        pass

    def __bool__(self):
        return False

class SFGNode:
    """
    node_type: the type of sfg node (symbol or state)
    def_stmt_id: which stmt defines current node
    index: the indexing position of current node in symbol state space
    node_id: symbol or state ID
    context_id: the context ID of current node, i.e., 1-call ID, the ID of call_stmt that calls current method (being tested)
    name: the name of symbol node
    value: the value of state node
    """
    __slots__ = (
        "node_type",
        "def_stmt_id",
        "index",
        "node_id",
        "name",
        "context_id",
        "line_no",
        "access_path",
        "operation",
        "stmt",
        "_hash",
    )

    # @profile
    def __init__(self, node_type=-1, def_stmt_id=-1, method_id=-1, index=-1, node_id=-1, context=None, stmt=None, name="ep", access_path=None):
        # Node type
        self.node_type = node_type
        # The stmt_id where this node is defined
        self.def_stmt_id = def_stmt_id
        # Index of this node in the symbol state space
        self.index = index
        # Specific ID of this node, typically symbol_id or state_id (determined by node_type)
        self.node_id = node_id
        self.name = name
        # context info: here we use 1-call, indicating which call_stmt calls current method (being tested)
        # Hence it is call_site
        self.context_id = -1
        if isinstance(context, int):
            self.context_id = context
        elif isinstance(context, CallSite):
            self.context_id = context.call_stmt_id
        #self.method_name=None
        #self.module_name=None
        self.line_no = -1
        self.access_path = [] if access_path is None else access_path
        # if access_path:
        #     self.access_path = util.access_path_formatter(access_path)
        self.operation = ""
        self.stmt = None

        if stmt is not None:
            self.stmt = stmt
            self.line_no = stmt.start_row
            if not name:
                self.name = stmt.operation

            if type(stmt) is Row:
                cached = stmt._gir_str
                if cached is None:
                    cached = readable_gir.get_gir_str(stmt)
                    object.__setattr__(stmt, "_gir_str", cached)
                self.operation = cached
            else:
                self.operation = readable_gir.get_gir_str(stmt)

        self._hash = hash((self.node_type, self.def_stmt_id, self.index, self.node_id, self.context_id))

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other) -> bool:
        return (
            isinstance(other, SFGNode)
            and self.node_type == other.node_type
            and self.def_stmt_id == other.def_stmt_id
            and self.index == other.index
            and self.node_id == other.node_id
            and self.context_id == other.context_id
        )

    def to_dict(self):
        if self.node_type == SFG_NODE_KIND.STMT:
            return {
                "node_type"             : self.node_type,
                "stmt_id"               : self.def_stmt_id,
                "context"            : self.context_id,
            }

        return {
            "node_type"             : self.node_type,
            "stmt_id"               : self.def_stmt_id,
            "index"                 : self.index,
            "internal_id"           : self.node_id,
            "context"            : self.context_id,
        }

    def copy(self):
        return SFGNode(
            node_type = self.node_type,
            def_stmt_id = self.def_stmt_id,
            index = self.index,
            node_id = self.node_id,
            context = self.context_id,
            name = self.name,
            stmt = self.stmt,
            access_path = self.access_path.copy() if self.access_path else [],
        )

    def to_tuple(self):
        return (
            self.node_type,
            self.def_stmt_id,
            self.index,
            self.node_id,
            self.context_id,
            self.name,
            self.stmt,
            self.line_no,
            self.operation,
            self.access_path
        )

    def from_tuple(self, tup):
        self.node_type, self.def_stmt_id, self.index, self.node_id, self.context_id, self.name, self.stmt, self.line_no, self.operation, self.access_path = tup
        self._hash = hash((self.node_type, self.def_stmt_id, self.index, self.node_id, self.context_id))
        return self

@dataclasses.dataclass(slots=True)
class SFGEdge:
    """
    edge_type: the type of sfg edge (SYMBOL_FLOW, STATE COPY, STATE INCLUSION etc.)
    stmt_id: where this edge is defined
    round: the round number the edge is defined
    name: the edge name; it is usually used in field operations for indicating the field name
    """
    # Edge type
    edge_type: int = -1
    # Location where this edge is defined
    stmt_id: int = -1
    # The round in which this edge is defined
    round: int = -1
    # The phase that generated this edge
    #phase: int = -1
    # Position of this node among its siblings, e.g., index in the parameter list
    pos: int = -1
    # Name of the edge during connection
    name: str = ""

    def __hash__(self) -> int:
        return hash((self.edge_type, self.stmt_id, self.round, self.pos, self.name))

    def __eq__(self, other) -> bool:
        return isinstance(other, SFGEdge) and self.edge_type == other.edge_type and self.stmt_id == other.stmt_id and self.round == other.round and self.pos == other.pos and self.name == other.name

    def copy(self):
        return SFGEdge(
            edge_type = self.edge_type,
            stmt_id = self.stmt_id,
            round = self.round,
            pos = self.pos,
            name = self.name,
        )

    def to_dict_with_prefix(self, prefix):
        return {
            f"{prefix}_edge_type"                       : self.edge_type,
            f"{prefix}_stmt_id"                         : self.stmt_id,
            f"{prefix}_round"                           : self.round,
            #f"{prefix}_phase"                          : self.phase,
            f"{prefix}_name"                            : self.name,
        }

    def to_dict(self):
        return {
            "edge_type"                                 : self.edge_type,
            "stmt_id"                                   : self.stmt_id,
            "round"                                     : self.round,
            #"phase"                                    : self.phase,
            "name"                                      : self.name,
        }

    def to_tuple(self):
        return (
            self.edge_type,
            self.stmt_id,
            self.round,
            self.pos,
            self.name,
        )

    def from_tuple(self, tup):
        self.edge_type, self.stmt_id, self.round, self.pos, self.name = tup
        return self
