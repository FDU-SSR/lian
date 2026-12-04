#!/usr/bin/env python3

from collections import namedtuple
import json
import math
import os
import re
import types


_JSON_ESCAPE_RE = re.compile(r'[^\x20-\x21\x23-\x5b\x5d-\x7e]')

import networkx as nx
import numpy

from lian.config.constants import IMPORT_GRAPH_EDGE_KIND
from lian.util import util
from lian.util.data_model import DataModel, Row
from lian.common_structs import (
    AccessPoint,
    BasicGraph,
    CallGraph,
    CallPath,
    CallSite,
    ControlFlowGraph,
    SFGEdge,
    SFGNode,
    StateFlowGraph,
    SymbolDefNode,
    SymbolGraph,
    TypeGraphEdge,
)
from lian.util.loader.base import GeneralLoader, MethodLevelAnalysisResultLoader, _iter_loader_columns


class CFGLoader(GeneralLoader):
    supports_active_unflatten = True

    def query_flattened_item_when_loading(self, method_id, bundle_data):
        flattened_item = bundle_data.query_index_column_value("method_id", method_id)
        return flattened_item

    def unflatten_item_dataframe_when_loading(self, method_id, item_df):
        graph = nx.DiGraph()
        if isinstance(item_df, list):
            for _, src_stmt_id, dst_stmt_id, control_flow_type in item_df:
                if src_stmt_id != dst_stmt_id:
                    graph.add_edge(int(src_stmt_id), int(dst_stmt_id), weight=control_flow_type)
            return graph
        for src_stmt_id, dst_stmt_id, control_flow_type in _iter_loader_columns(
            item_df, ("src_stmt_id", "dst_stmt_id", "control_flow_type")
        ):
            if src_stmt_id != dst_stmt_id:
                graph.add_edge(int(src_stmt_id), int(dst_stmt_id), weight=control_flow_type)
        return graph

    def flatten_item_when_saving(self, method_id, cfg: nx.DiGraph):
        edges = []
        old_edges = cfg.edges(data='weight', default = 0)
        for e in old_edges:
            edges.append((
                method_id,
                e[0],
                e[1],
                0 if util.is_empty(e[2]) else e[2]
            ))
        return edges


class CallGraphLoader:
    def __init__(self, path):
        self.path = path
        self.call_graph = None

    def save(self, basic_call_graph: CallGraph):
        self.call_graph = basic_call_graph

    def get(self):
        return self.call_graph

    def restore(self):
        df = DataModel().load(self.path)
        self.call_graph = CallGraph()
        for row in df:
            self.call_graph.add_edge(row.source_method_id, row.target_method_id, row.stmt_id)

    def export(self):
        if util.is_empty(self.call_graph):
            return

        results = []
        for edge in self.call_graph.graph.edges(data='weight'):
            results.append({
                "source_method_id": edge[0],
                "target_method_id": edge[1],
                "stmt_id": edge[2]
            })
        DataModel(results).save(self.path)


class CallPathLoader:
    def __init__(self, file_path):
        self.path = file_path
        self.all_paths = set()

    def save(self, all_paths: set):
        self.all_paths = all_paths

    def get_all(self):
        return self.all_paths

    def restore(self):
        df = DataModel().load(self.path)
        for row in df:
            path_tuple = row.call_path
            callsite_list = []
            if util.is_available(path_tuple):
                for item in path_tuple:
                    callsite_list.append(CallSite(item[0], item[1], item[2]))

            path = CallPath(tuple(callsite_list))
            self.all_paths.add(path)

    def export(self):
        if len(self.all_paths) == 0:
            return

        dict_list = []
        for index, path in enumerate(self.all_paths):
            callsite_list = []
            for callsite in path:
                callsite_list.append(callsite.to_tuple())
            dict_list.append({
                "index": index,
                "call_path": tuple(callsite_list)
            })

        DataModel(dict_list).save(self.path)

    def get_callers_by_method_id(self, method_id, entry_point = -1):
        caller = set()
        for path in self.all_paths:
            if not path:
                continue
            if entry_point > 0 and path[0].caller_id != entry_point:
                continue
            for call_site in path:
                if call_site.callee_id == method_id and call_site.callee_id != 0:
                    caller.add(call_site.caller_id)
        return caller

    def get_callees_by_method_id(self, method_id, entry_point = -1):
        callee = set()
        for path in self.all_paths:
            if not path:
                continue
            if entry_point > 0 and path[0].caller_id != entry_point:
                continue
            for call_site in path:
                if call_site.caller_id == method_id and call_site.callee_id != 0:
                    callee.add(call_site.callee_id)
        return callee

    def get_call_path_between_two_methods(self, src_method, dst_method):
        """if dst_method is None, return all call_path from src to end"""
        call_paths_between_two_methods = []
        for path in self.all_paths:
            if not path:
                continue
            current_path = []
            found_src = False
            for idx, call_site in enumerate(path):
                if not found_src and call_site.caller_id == src_method:
                    found_src = True
                if found_src:
                    current_path.append(call_site)
                    if dst_method and call_site.callee_id == dst_method:
                        call_paths_between_two_methods.append(current_path)
                        break
                    if not dst_method and idx == len(path) - 1:
                        call_paths_between_two_methods.append(current_path)
                        break
        return call_paths_between_two_methods

    def get_call_path_by_entry_point(self, entry_point):
        call_paths_between_two_methods = []
        for path in self.all_paths:
            if not path:
                continue
            if 0 < entry_point != path[0].caller_id:
                continue
            call_paths_between_two_methods.append(path)
        return call_paths_between_two_methods

    def get_lowest_common_ancestor(self, node1, node2, entry_point):
        parent_map = {}
        all_nodes = set()
        for path in self.all_paths:
            if not path or path[0].caller_id != entry_point:
                continue
            for call_site in path:
                if call_site.callee_id not in parent_map:
                    parent_map[call_site.callee_id] = call_site.caller_id
                all_nodes.add(call_site.caller_id)
                all_nodes.add(call_site.callee_id)
        if node1 not in all_nodes or node2 not in all_nodes:
            return None

        ancestors_of_n1 = set()
        curr = node1
        while curr is not None and curr not in ancestors_of_n1:
            ancestors_of_n1.add(curr)
            curr = parent_map.get(curr)

        curr = node2
        visited_n2 = set()
        while curr is not None and curr not in visited_n2:
            if curr in ancestors_of_n1:
                return curr
            visited_n2.add(curr)
            curr = parent_map.get(curr)

        return None


class ImportGraphLoader:
    def __init__(self, path):
        self.path = path
        self.import_graph = None
        self.import_graph_nodes = []
        self.import_deps = None
        self.symbol_id_to_import_node = {}
        self.import_graph_nodes_save_path = self.path + "_nodes"

        dir_path = os.path.dirname(self.path)
        new_save_path = os.path.join(dir_path, "import_deps")
        self.import_deps_save_path = new_save_path

        self.EdgeNodePair = namedtuple("EdgeNodePair", ["edge", "node"])

    def save(self, import_graph):
        self.import_graph = import_graph

    def get(self):
        return self.import_graph

    def save_nodes(self, symbol_id_to_symbol_node):
        # 定义排序键函数，根据节点的 unit_id 和 symbol_id 进行排序
        def sort_key(node_key):
            node = symbol_id_to_symbol_node[node_key]
            return node.unit_id, node.symbol_id

        result = []
        for node_key in sorted(symbol_id_to_symbol_node, key=sort_key):
            result.append(symbol_id_to_symbol_node[node_key])

        # 对图节点的键按照排序规则进行排序
        self.import_graph_nodes = result
        self.symbol_id_to_import_node = symbol_id_to_symbol_node

    def get_nodes(self):
        return self.import_graph_nodes

    def save_deps(self, import_deps):
        self.import_deps = import_deps

    def get_deps(self):
        return self.import_deps

    def get_successor_nodes_from_ids(self, successor_ids):
        result = []
        if isinstance(successor_ids, int):
            successor_ids = [successor_ids]
        for each_succ in successor_ids:
            import_node = self.symbol_id_to_import_node.get(each_succ)
            if import_node:
                result.append(import_node)
        return result

    def get_internal_successor_nodes(self, node_id):
        successor_ids = util.graph_successors_with_weight(
            self.import_graph, node_id, IMPORT_GRAPH_EDGE_KIND.INTERNAL_SYMBOL
        )
        return self.get_successor_nodes_from_ids(successor_ids)

    def get_external_successor_nodes(self, node_id):
        successor_ids = util.graph_successors_with_weight(
            self.import_graph, node_id, IMPORT_GRAPH_EDGE_KIND.EXTERNAL_SYMBOL
        )
        return self.get_successor_nodes_from_ids(successor_ids)

    def get_edges_and_nodes_with_edge_attrs(self, node_id, attr_dict: dict):
        """attr可以是：real_name, weight(edge_kind), site(import_stmt_id), symbol_type(该Node type)"""
        edge_node_list = util.graph_successors_with_edge_attrs(self.import_graph, node_id, attr_dict)
        return [self.EdgeNodePair(edge, self.get_successor_nodes_from_ids(node_index)) for edge, node_index in edge_node_list]

    def get_import_node_with_name(self, unit_id, import_name):
        """在unit中给定import_name，找到被import的节点，没有则返回None"""        
        result = None
        edge_node_list = self.get_edges_and_nodes_with_edge_attrs(unit_id, {"real_name":import_name})
        if util.is_available(edge_node_list) and edge_node_list[0].node:
            result = edge_node_list[0].node[0]
        return result

    def restore(self):
        df = DataModel().load(self.path)
        self.import_graph = nx.DiGraph()
        for row in df:
            attrs = {"weight": row.edge_type}
            for k in ("real_name", "site", "symbol_type"):
                v = getattr(row, k, None)
                if not util.isna(v):
                    attrs[k] = v
            self.import_graph.add_edge(row.parent_node, row.child_node, **attrs)

        self.import_graph_nodes = DataModel().load(self.import_graph_nodes_save_path)
        for each_node in self.import_graph_nodes:
            self.symbol_id_to_import_node[each_node.symbol_id] = each_node

        df = DataModel().load(self.import_deps_save_path)
        self.import_deps = nx.DiGraph()
        for row in df:
            self.import_deps.add_edge(row.unit_id, row.imported_unit_id)

    def export(self):
        if util.is_empty(self.import_graph):
            return

        results = []
        for u, v, data in self.import_graph.edges(data=True):
            edge_info = {
                "parent_node": u,
                "child_node": v,
                "edge_type": data.get('weight', None),
                "real_name": data.get('real_name', ""),
                "site": data.get('site', -1),
                "symbol_type": data.get('symbol_type', -1),
            }
            results.append(edge_info)

        DataModel(results).save(self.path)

        node_info_list = []
        for each_node in self.import_graph_nodes:
            node_info_list.append(each_node.to_dict())
        DataModel(node_info_list).save(self.import_graph_nodes_save_path)

        results = []
        if self.import_deps is not None:
            for edge in self.import_deps.edges:
                results.append({
                    "unit_id": edge[0],
                    "imported_unit_id": edge[1]
                })
        DataModel(results).save(self.import_deps_save_path)

class TypeGraphLoader:
    def __init__(self, path):
        self.path = path
        self.type_graph = None

    def save(self, type_graph):
        self.type_graph = type_graph

    def get(self):
        return self.type_graph

    def restore(self):
        df = DataModel().load(self.path)
        self.type_graph = BasicGraph()
        for row in df:
            edge = TypeGraphEdge(
                name=row.name,
                parent_pos=row.parent_pos,
                parent_name=row.parent_name,
            )
            self.type_graph.add_edge(row.type_id, row.parent_type_id, edge)

    def export(self):
        if util.is_empty(self.type_graph):
            return

        results = []
        for edge in self.type_graph.graph.edges(data='weight'):
            results.append({
                "type_id": edge[0],
                "parent_type_id": edge[1],
                "name": edge[2].name,
                "parent_pos": edge[2].parent_pos,
                "parent_name": edge[2].parent_name
            })
        DataModel(results).save(self.path)


class SymbolGraphLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True

    def unflatten_item_dataframe_when_loading(self, _id, item_df):
        method_id = _id
        symbol_graph = SymbolGraph(method_id)
        if isinstance(item_df, list):
            for row in item_df:
                def_stmt_id = row.get("defined_symbol_stmt_id")
                if util.is_available(def_stmt_id):
                    key = SymbolDefNode(
                        index=int(row["defined_symbol_index"]),
                        symbol_id=int(row["defined_symbol_id"]),
                        stmt_id=int(def_stmt_id),
                    )
                    symbol_graph.add_edge(row["stmt_id"], key, row["edge_type"])
                else:
                    key = SymbolDefNode(
                        index=int(row["used_symbol_index"]),
                        symbol_id=int(row["used_symbol_id"]),
                        stmt_id=int(row["used_symbol_stmt_id"]),
                    )
                    symbol_graph.add_edge(key, row["stmt_id"], row["edge_type"])
            return symbol_graph.graph
        for row in item_df:
            if util.is_available(row.defined_symbol_stmt_id):
                key = SymbolDefNode(
                    index = int(row.defined_symbol_index),
                    symbol_id = int(row.defined_symbol_id),
                    stmt_id = int(row.defined_symbol_stmt_id)
                )
                symbol_graph.add_edge(row.stmt_id, key, row.edge_type)
            else:
                key = SymbolDefNode(
                    index = int(row.used_symbol_index),
                    symbol_id = int(row.used_symbol_id),
                    stmt_id = int(row.used_symbol_stmt_id)
                )
                symbol_graph.add_edge(key, row.stmt_id, row.edge_type)
        return symbol_graph.graph

    def flatten_item_when_saving(self, _id, symbol_graph: nx.DiGraph):
        method_id = _id
        edges = []
        old_edges = symbol_graph.edges(data='weight', default = 0)
        for e in old_edges:
            src_node = e[0]
            dst_node = e[1]
            edge_type = 0 if util.is_empty(e[2]) else e[2]
            if isinstance(src_node, (int, numpy.int64)):
                # defined node
                edges.append({
                    "method_id": method_id,
                    "stmt_id": int(src_node),
                    "defined_symbol_stmt_id": int(dst_node.stmt_id),
                    "defined_symbol_index": int(dst_node.index),
                    "defined_symbol_id": int(dst_node.symbol_id),
                    "edge_type": edge_type
                })
            else:
                # used node
                edges.append({
                    "method_id": method_id,
                    "used_symbol_stmt_id": int(src_node.stmt_id),
                    "used_symbol_index": int(src_node.index),
                    "used_symbol_id": int(src_node.symbol_id),
                    "stmt_id": int(dst_node),
                    "edge_type": edge_type
                })
        return edges


class StateFlowGraphLoader(MethodLevelAnalysisResultLoader):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._stmt_json_cache = util.LRUCache(4096)

    def export(self):
        super().export()
        self._stmt_json_cache.clean()

    def remove_unit_id(self, _id):
        super().remove_unit_id(_id)
        self._stmt_json_cache.clean()

    def _encode_str(self, s: str) -> str:
        if not s:
            return '""'
        if _JSON_ESCAPE_RE.search(s) is None:
            return f'"{s}"'
        return json.dumps(s)

    def _json_default(self, item):
        if hasattr(item, "to_dict"):
            return item.to_dict()
        if hasattr(item, "to_dict_str"):
            return item.to_dict_str()
        if isinstance(item, (set, tuple)):
            return list(item)
        if isinstance(item, numpy.integer):
            return int(item)
        if isinstance(item, numpy.floating):
            return float(item)
        return str(item)

    @staticmethod
    def _is_int_like(v):
        return type(v) is int or (isinstance(v, numpy.integer) and not isinstance(v, bool))

    @staticmethod
    def _format_num(v):
        if type(v) is int or (isinstance(v, numpy.integer) and not isinstance(v, bool)):
            return str(int(v))
        if isinstance(v, (float, numpy.floating)):
            fv = float(v)
            if math.isfinite(fv):
                return str(fv)
        return None

    def _serialize_row_stmt(self, stmt: Row):
        row = stmt._row
        parts = []
        encode_str = self._encode_str
        is_int_like = self._is_int_like
        for k, pos in stmt._schema.items():
            if type(k) is not str:
                return None
            v = row[pos]
            if v is None:
                v_json = "null"
            elif type(v) is bool:
                v_json = "true" if v else "false"
            elif is_int_like(v):
                v_json = str(int(v))
            elif type(v) is str:
                v_json = encode_str(v)
            elif isinstance(v, (float, numpy.floating)):
                fv = float(v)
                if not math.isfinite(fv):
                    return None
                v_json = str(fv)
            else:
                return None
            parts.append(f"{encode_str(k)}: {v_json}")
        return "{" + ", ".join(parts) + "}"

    def _serialize_stmt(self, stmt):
        sid = id(stmt)
        entry = self._stmt_json_cache.get(sid)
        if entry is not None and entry[0] is stmt:
            return entry[1]
        s = self._serialize_row_stmt(stmt) if type(stmt) is Row else None
        if s is None:
            s = json.dumps(stmt, default=self._json_default)
        self._stmt_json_cache.put(sid, (stmt, s))
        return s

    def _serialize_node(self, node: SFGNode):
        line_no_json = self._format_num(node.line_no) if isinstance(node, SFGNode) else None
        if (
            line_no_json is not None
            and self._is_int_like(node.node_type)
            and self._is_int_like(node.def_stmt_id)
            and self._is_int_like(node.index)
            and self._is_int_like(node.node_id)
            and self._is_int_like(node.context_id)
            and (type(node.name) is str or node.name is None or self._is_int_like(node.name))
            and (type(node.operation) is str or node.operation is None)
            and isinstance(node.access_path, list)
        ):
            ap_list = node.access_path
            if not ap_list:
                ap_json = "[]"
            else:
                ap_parts = []
                for ap in ap_list:
                    if (
                        isinstance(ap, AccessPoint)
                        and self._is_int_like(ap.kind)
                        and self._is_int_like(ap.state_id)
                    ):
                        k = ap.key
                        if type(k) is str:
                            key_json = self._encode_str(k)
                        elif self._is_int_like(k):
                            key_json = str(int(k))
                        else:
                            ap_parts = None
                            break
                        ap_parts.append(f'{{"kind": {int(ap.kind)}, "key": {key_json}, "state_id": {int(ap.state_id)}}}')
                    else:
                        ap_parts = None
                        break
                ap_json = None if ap_parts is None else ("[" + ", ".join(ap_parts) + "]")

            if ap_json is not None:
                stmt_json = "null" if node.stmt is None else self._serialize_stmt(node.stmt)
                if node.name is None:
                    name_json = "null"
                elif type(node.name) is str:
                    name_json = self._encode_str(node.name)
                else:
                    name_json = str(int(node.name))
                op_json = "null" if node.operation is None else self._encode_str(node.operation)
                return (
                    f"[{int(node.node_type)}, {int(node.def_stmt_id)}, {int(node.index)}, "
                    f"{int(node.node_id)}, {int(node.context_id)}, {name_json}, "
                    f"{stmt_json}, {line_no_json}, {op_json}, {ap_json}]"
                )
        return json.dumps(node.to_tuple(), default=self._json_default)

    def _deserialize_access_path(self, access_path):
        if not isinstance(access_path, list):
            return access_path
        result = []
        for item in access_path:
            if isinstance(item, dict):
                result.append(AccessPoint(**item))
            else:
                result.append(item)
        return result

    def _deserialize_stmt(self, stmt):
        if isinstance(stmt, dict):
            return types.SimpleNamespace(**stmt)
        return stmt

    def _deserialize_node(self, raw_node):
        if isinstance(raw_node, str):
            raw_node = json.loads(raw_node)
        node = SFGNode().from_tuple(tuple(raw_node))
        node.stmt = self._deserialize_stmt(node.stmt)
        node.access_path = self._deserialize_access_path(node.access_path)
        return node

    def _serialize_edge(self, edge: SFGEdge):
        if edge is None:
            return "null"
        if (
            isinstance(edge, SFGEdge)
            and self._is_int_like(edge.edge_type)
            and self._is_int_like(edge.stmt_id)
            and self._is_int_like(edge.round)
            and self._is_int_like(edge.pos)
            and type(edge.name) is str
        ):
            name_json = self._encode_str(edge.name)
            return f"[{int(edge.edge_type)}, {int(edge.stmt_id)}, {int(edge.round)}, {int(edge.pos)}, {name_json}]"
        return json.dumps(edge.to_tuple(), default=self._json_default)

    def _deserialize_edge(self, raw_edge):
        if raw_edge is None:
            return None
        if isinstance(raw_edge, str):
            raw_edge = json.loads(raw_edge)
        if raw_edge is None:
            return None
        return SFGEdge().from_tuple(tuple(raw_edge))

    def unflatten_item_dataframe_when_loading(self, method_id, item_df):
        symbol_graph = StateFlowGraph(method_id)
        node_cache = {}
        edge_cache = {}

        def _load_node(raw_node):
            if isinstance(raw_node, str):
                node = node_cache.get(raw_node)
                if node is None:
                    node = self._deserialize_node(raw_node)
                    node_cache[raw_node] = node
                return node
            return self._deserialize_node(raw_node)

        def _load_edge(raw_edge):
            if isinstance(raw_edge, str):
                edge = edge_cache.get(raw_edge)
                if edge is None:
                    edge = self._deserialize_edge(raw_edge)
                    edge_cache[raw_edge] = edge
                return edge
            return self._deserialize_edge(raw_edge)

        for row in item_df:
            if not row or not row.source_node or not row.dest_node:
                continue
            symbol_graph.add_edge(
                _load_node(row.source_node),
                _load_node(row.dest_node),
                _load_edge(row.edge)
            )
        return symbol_graph.graph

    def flatten_item_when_saving(self, method_id, state_flow_graph: nx.DiGraph):
        edges = []
        node_cache, edge_cache = {}, {}

        def _node_str(node):
            nid = id(node)
            s = node_cache.get(nid)
            if s is None:
                s = self._serialize_node(node)
                node_cache[nid] = s
            return s

        for src_node, dst_node, edge in state_flow_graph.edges(data='weight', default=None):
            edge_s = edge_cache.get(edge)
            if edge_s is None:
                edge_s = edge_cache[edge] = self._serialize_edge(edge)
            edges.append({
                "method_id": method_id,
                "source_node": _node_str(src_node),
                "edge": edge_s,
                "dest_node": _node_str(dst_node),
            })
        return edges
