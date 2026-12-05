#!/usr/bin/env python3

import dataclasses
import heapq
from collections import deque
import networkx as nx
import numpy

from lian.util import util

class BasicElement:
    __slots__ = ()

    def get_id(self):
        pass

    def change_id(self, new_id=None):
        pass

class ToDict:
    def to_dict(self):
        """
        Converts the dataclass to a dict
        """
        result = {}
        for field in dataclasses.fields(self):
            result[field.name] = getattr(self, field.name)
        return result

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

    def find_all_stmt_ids_by_id(self, _id):
        result = []
        all_elements = self.find_all_by_id(_id)
        if all_elements:
            for elem in all_elements:
                result.append(elem.stmt_id)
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

class BasicGraph:
    def __init__(self):
        self.graph = nx.MultiDiGraph()

    def retrieve_graph(self):
        return self.graph

    def show(self):
        import matplotlib.pyplot as plt
        self.draw_graph()
        plt.show()

    def draw_graph(self):
        import matplotlib.pyplot as plt
        plt.clf()
        pos = nx.circular_layout(self.graph)
        nx.draw(
            self.graph, pos, with_labels=True, node_color='skyblue', node_size=700,
            edge_color='k', linewidths=1, font_size=15, arrows=True
        )
        edge_labels = dict([((u, v,), d['weight']) for u, v, d in self.graph.edges(data=True)])
        nx.draw_networkx_edge_labels(self.graph, pos, edge_labels=edge_labels)

    def save_png(self, path):
        import matplotlib.pyplot as plt
        self.draw_graph()
        plt.savefig(path)

    def _add_one_edge(self, src_stmt_id, dst_stmt_id, weight):
        if src_stmt_id == dst_stmt_id:
            return
        def _norm_id(x):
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
                return None
            return None

        src_id = _norm_id(src_stmt_id)
        dst_id = _norm_id(dst_stmt_id)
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
        src_stmt_id = -1
        dst_stmt_id = -1
        if util.is_empty(src_stmt) or util.is_empty(dst_stmt) :
            return

        def normalize_stmt_id(stmt):
            if isinstance(stmt, list):
                return stmt

            if isinstance(stmt, (int, numpy.int64, str)):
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

        src_stmt_id = normalize_stmt_id(src_stmt)
        if isinstance(src_stmt_id, list):
            for src in src_stmt_id:
                self.add_edge(src, dst_stmt, weight)
            return
        if src_stmt_id is None:
            return

        dst_stmt_id = normalize_stmt_id(dst_stmt)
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

class MultipleDirectedGraph(BasicGraph):
    pass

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
    def __init__(self, stmt, edge = None):
        self.stmt = stmt
        self.edge = edge

class ControlFlowGraph(BasicGraph):
    def __init__(self, method_id):
        self.method_id = method_id
        self.graph = nx.MultiDiGraph()

    def add_edge(self, src_stmt, dst_stmt, control_flow_type = None):
        if isinstance(src_stmt, CFGNode):
            self.add_edge(src_stmt.stmt, dst_stmt, src_stmt.edge)
        else:
            super().add_edge(src_stmt, dst_stmt, control_flow_type)

class UnionFind:
    def __init__(self):
        self.parent = {}

    def find(self, x):
        if x not in self.parent:
            self.parent[x] = x
            return x
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, x, y):
        x_root = self.find(x)
        y_root = self.find(y)

        if x_root != y_root:
            self.parent[y_root] = x_root

    def get_sets(self):
        sets = {}
        for element in self.parent:
            root = self.find(element)
            if root in sets:
                sets[root].add(element)

            else:
                sets[root] = {element}

        return sets.values()
