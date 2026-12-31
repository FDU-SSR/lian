#!/usr/bin/env python3

import heapq
from collections import deque
import networkx as nx
import numpy

from lian.util import util
from lian.util.data_model import Row

class BasicElement:
    __slots__ = ()

    def get_id(self):
        pass

    def change_id(self, new_id=None):
        pass

class BasicSpace:
    def __init__(self):
        self.id_to_indexes = {}
        self.index_to_id = {}
        self.space = []
        # else:
        #     self.space = copy.deepcopy(space)

    def change_id(self, index, new_id):
        element = self.space[index]
        element.change_id(new_id)

        self.notify_id_change(index, new_id)

    def notify_id_change(self, index, new_id):
        old_id = self.index_to_id.get(index)
        self.index_to_id[index] = new_id

        if old_id in self.id_to_indexes:
            self.id_to_indexes[old_id].discard(index)
        if new_id not in self.id_to_indexes:
            self.id_to_indexes[new_id] = set()
        self.id_to_indexes[new_id].add(index)

    def find_first_by_id(self, _id):
        if _id in self.id_to_indexes:
            indexes = self.id_to_indexes[_id]
            if len(indexes) != 0:
                return self.space[min(indexes)]
        return None

    def find_all_by_id(self, _id):
        result = []
        if _id in self.id_to_indexes:
            indexes = self.id_to_indexes[_id]
            for each_index in indexes:
                result.append(self.space[each_index])
        return result

    def __getitem__(self, index):
        space = self.space
        if type(index) is int:
            return space[index] if 0 <= index < len(space) else None
        if not isinstance(index, (int, numpy.integer)):
            if index is None:
                return None
            int_index = util.str_to_int(index)
            if int_index is None:
                return None
            index = int_index
        else:
            index = int(index)
        if 0 <= index < len(space):
            return space[index]
        return None

    def add(self, item):
        index = -1
        if util.is_empty(item):
            return index

        self.space.append(item)
        index = len(self.space) - 1

        if isinstance(item, BasicElement):
            _id = item.get_id()
            self.index_to_id[index] = _id
            if _id not in self.id_to_indexes:
                self.id_to_indexes[_id] = set()
            self.id_to_indexes[_id].add(index)

        return index

    def __iter__(self):
        for row in self.space:
            yield row

    def get_length(self):
        return len(self.space)

def _norm_int_node_id(x):
    if type(x) is int:
        return x
    if isinstance(x, numpy.int64):
        return int(x)
    if isinstance(x, (float, numpy.floating)):
        if util.is_empty(x):
            return None
        if float(x).is_integer():
            return int(x)
        return None
    if isinstance(x, str):
        s = x.strip()
        if not s:
            return None
        if s.lstrip('-').isdigit():
            return int(s)
        return None
    return None


def _normalize_stmt_id(stmt):
    t = type(stmt)
    if t is int or t is str or t is list:
        return stmt
    if isinstance(stmt, numpy.int64):
        return stmt
    if isinstance(stmt, (float, numpy.floating)):
        if util.is_empty(stmt):
            return None
        if float(stmt).is_integer():
            return int(stmt)
        return stmt
    if hasattr(stmt, "stmt_id"):
        return stmt.stmt_id
    return None


class FastDiGraph:
    __slots__ = ("_succ",)

    def __init__(self):
        self._succ = {}

    def add_edge(self, u, v, weight=None):
        succ = self._succ
        nbrs = succ.get(u)
        if nbrs is None:
            succ[u] = {v: weight}
        else:
            nbrs[v] = weight
        if v not in succ:
            succ[v] = {}

    def has_edge(self, u, v):
        nbrs = self._succ.get(u)
        return nbrs is not None and v in nbrs

    def has_node(self, n):
        return n in self._succ

    def __contains__(self, n):
        return n in self._succ

    def __len__(self):
        return len(self._succ)

    def __bool__(self):
        return bool(self._succ)

    def nodes(self):
        return self._succ.keys()

    def successors(self, u):
        return iter(self._succ[u])

    def number_of_edges(self):
        return sum(len(nbrs) for nbrs in self._succ.values())

    def edges(self, data=False, default=None):
        succ = self._succ
        if data is False:
            for u, nbrs in succ.items():
                for v in nbrs:
                    yield (u, v)
        elif data is True:
            for u, nbrs in succ.items():
                for v, w in nbrs.items():
                    yield (u, v, {"weight": w} if w is not None else {})
        elif data == "weight":
            for u, nbrs in succ.items():
                for v, w in nbrs.items():
                    yield (u, v, default if w is None else w)
        else:
            for u, nbrs in succ.items():
                for v in nbrs:
                    yield (u, v, default)

    def copy(self):
        copied = FastDiGraph()
        copied._succ = {u: nbrs.copy() for u, nbrs in self._succ.items()}
        return copied

    def to_nx(self):
        g = nx.DiGraph()
        for u, nbrs in self._succ.items():
            if not nbrs:
                g.add_node(u)
            else:
                for v, w in nbrs.items():
                    if w is None:
                        g.add_edge(u, v)
                    else:
                        g.add_edge(u, v, weight=w)
        return g


class BasicGraph:
    def __init__(self):
        self.graph = nx.MultiDiGraph()

    def retrieve_graph(self):
        return self.graph

    def _add_one_edge(self, src_stmt_id, dst_stmt_id, weight):
        if src_stmt_id == dst_stmt_id:
            return
        src_id = _norm_int_node_id(src_stmt_id)
        dst_id = _norm_int_node_id(dst_stmt_id)
        if src_id is None or dst_id is None:
            return
        if src_id < 0:
            return
        if not self.graph.has_edge(src_id, dst_id):
            self.graph.add_edge(src_id, dst_id, weight = weight)

    # def add_node(self, node):
    #     if node:
    #         self.graph.add_node(node)

    def has_edge(self, src, dst):
        return self.graph.has_edge(src, dst)

    @profile
    def add_edge(self, src_stmt, dst_stmt, weight = None):
        if util.is_empty(src_stmt) or util.is_empty(dst_stmt) :
            return

        src_stmt_id = _normalize_stmt_id(src_stmt)
        if isinstance(src_stmt_id, list):
            for src in src_stmt_id:
                self.add_edge(src, dst_stmt, weight)
            return
        if src_stmt_id is None:
            return

        dst_stmt_id = _normalize_stmt_id(dst_stmt)
        if dst_stmt_id is None or isinstance(dst_stmt_id, list):
            return

        self._add_one_edge(src_stmt_id, dst_stmt_id, weight)

    def backward_search(self, node, node_constraint):
        """
        query_constraint_over_node: given an node, check if the node meet the requirements or not.

        [return]
        true/false: the current node will be kept
        the list or set of the nodes, which meet the requirements: the list or set will be saved
        """
        satisfying_nodes = set()
        visited = set()

        if node not in self.graph:
            return satisfying_nodes

        stack = [node]

        while stack:
            current_node = stack.pop()
            if current_node in visited:
                continue
            visited.add(current_node)

            tmp_result = node_constraint(current_node)
            if tmp_result:
                if isinstance(tmp_result, bool):
                    satisfying_nodes.add(current_node)
                else:
                    satisfying_nodes.update(tmp_result)

                # stop this path
                continue

            for parent in util.graph_predecessors(self.graph, current_node):
                if parent not in visited:
                    stack.append(parent)

        return satisfying_nodes

class BasicGraphWithSelfCircle(BasicGraph):
    @staticmethod
    def _coerce_node_id(x):
        if isinstance(x, (int, numpy.int64)):
            return int(x)
        if isinstance(x, (float, numpy.floating)):
            if util.is_empty(x):
                return None
            if float(x).is_integer():
                return int(x)
            return None
        if isinstance(x, str):
            s = x.strip()
            if not s:
                return None
            if s.lstrip('-').isdigit():
                return int(s)
            return s
        return x

    def _add_one_edge(self, src_stmt_id, dst_stmt_id, weight):
        src_id = self._coerce_node_id(src_stmt_id)
        dst_id = self._coerce_node_id(dst_stmt_id)
        if src_id is None or dst_id is None:
            return
        if isinstance(src_id, (int, numpy.integer)) and src_id < 0:
            return
        self.graph.add_edge(src_id, dst_id, weight = weight)

class SimpleWorkList:
    def __init__(self, init_data=None, graph=None, entry_node=None):
        self.work_list = []
        self.all_data = set()
        self.graph = graph
        self.priority_dict = {}

        if self.graph:
            if not entry_node:
                first_nodes = list(sorted(util.find_graph_nodes_with_zero_in_degree(self.graph)))
                if first_nodes:
                    entry_node = first_nodes[0]

            if entry_node:
                # Prevent duplicate insertion of late-execution nodes
                # For example: if () {1; } else {2; 3;} 4
                cfg_order = list(reversed(list(
                    nx.dfs_postorder_nodes(self.graph, source = entry_node)
                )))

                self.priority_dict = {
                    node: idx for idx, node in enumerate(cfg_order)
                }

        if not self.priority_dict:
            self.work_list = deque(self.work_list)

        if init_data:
            self.add(init_data)

    def _add_with_priority(self, item):
        if isinstance(item, (int, numpy.integer)) and int(item) <= 0:
            return
        if item not in self.all_data:
            if self.priority_dict:
                heapq.heappush(self.work_list, (self.priority_dict.get(item, 0), item))
            else:
                self.work_list.append(item)
            self.all_data.add(item)

    def fast_add(self, item):
        if item not in self.all_data:
            self._add_with_priority(item)
        return self

    def add(self, data):
        if hasattr(data, '__iter__'):
            for node in data:
                if node not in self.all_data:
                    self._add_with_priority(node)

            return self

        if data not in self.all_data:
            self._add_with_priority(data)

        return self

    def pop(self):
        if len(self.work_list) <= 0:
            return None

        if self.priority_dict:
            result = heapq.heappop(self.work_list)[1]
        else:
            result = self.work_list.popleft()
        if result in self.all_data:
            self.all_data.remove(result)
        return result

    def insert_to_first(self, stmt_id):
        if self.priority_dict:
            heapq.heappush(self.work_list, (-1, stmt_id))
        else:
            self.work_list.appendleft(stmt_id)
        self.all_data.add(stmt_id)

    def peek(self):
        if len(self.work_list) <= 0:
            return None

        result = self.work_list[0]
        if self.priority_dict and isinstance(result, tuple):
            result = result[1]

        return result

    def __len__(self):
        return len(self.work_list)

    def is_available(self):
        return len(self.work_list) != 0

    def __iter__(self):
        for row in self.work_list:
            yield row[1] if self.priority_dict and isinstance(row, tuple) else row

    def __repr__(self):
        return f"{self.work_list}"

    def __getitem__(self, index):
        if 0 <= index < len(self.work_list):
            result = self.work_list[index]
            if self.priority_dict and isinstance(result, tuple):
                result = result[1]
            return result
        return None

    def __contains__(self, index):
        return index in self.all_data

class SimpleSet:
    def __init__(self, init_data=None):
        self.all_data = set()
        if init_data:
            self.add(init_data)

    def fast_add(self, item):
        if item not in self.all_data:
            self.all_data.add(item)
        return self

    def add(self, data):
        if hasattr(data, '__iter__'):
            for node in data:
                self.all_data.add(node)
            return self

        if data not in self.all_data:
            self.all_data.add(data)

        return self

    def remove(self, item):
        if len(self.all_data) <= 0:
            return None

        if item in self.all_data:
            self.all_data.remove(item)

    def __len__(self):
        return len(self.all_data)

    def __contains__(self, index):
        return index in self.all_data

class CFGNode:
    __slots__ = ("stmt", "edge")

    def __init__(self, stmt, edge = None):
        self.stmt = stmt
        self.edge = edge

class ControlFlowGraph(BasicGraph):
    def __init__(self, method_id):
        self.method_id = method_id
        self.graph = nx.DiGraph()

    def add_edge(self, src_stmt, dst_stmt, control_flow_type = None):
        if type(src_stmt) is CFGNode:
            control_flow_type = src_stmt.edge
            src_stmt = src_stmt.stmt
        if src_stmt is None or dst_stmt is None:
            return
        ts = type(src_stmt)
        if ts is int:
            src_id = src_stmt
        elif ts is Row:
            pos = src_stmt._schema.get("stmt_id")
            src_id = src_stmt._row[pos] if pos is not None else None
            if type(src_id) is not int and isinstance(src_id, numpy.integer):
                src_id = int(src_id)
        else:
            src_id = None
        if type(src_id) is int:
            td = type(dst_stmt)
            if td is int:
                dst_id = dst_stmt
            elif td is Row:
                pos = dst_stmt._schema.get("stmt_id")
                dst_id = dst_stmt._row[pos] if pos is not None else None
                if type(dst_id) is not int and isinstance(dst_id, numpy.integer):
                    dst_id = int(dst_id)
            else:
                dst_id = None
            if type(dst_id) is int:
                if src_id != dst_id and src_id >= 0:
                    nbrs = self.graph._succ.get(src_id)
                    if nbrs is None or dst_id not in nbrs:
                        self.graph.add_edge(src_id, dst_id, weight = control_flow_type)
                return
        super().add_edge(src_stmt, dst_stmt, control_flow_type)
