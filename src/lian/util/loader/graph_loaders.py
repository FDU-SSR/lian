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

from lian.config.constants import IMPORT_GRAPH_EDGE_KIND, SFG_NODE_KIND
from lian.util import util
from lian.util.data_model import DataModel, Row
from lian.common_structs import (
    AccessPoint,
    BasicGraph,
    CallGraph,
    CallPath,
    CallSite,
    ControlFlowGraph,
    FastDiGraph,
    SFGEdge,
    SFGNode,
    StateFlowGraph,
    SymbolDefNode,
    SymbolGraph,
    SymbolNodeInImportGraph,
    TypeGraphEdge,
)
from lian.util.loader.base import GeneralLoader, MethodLevelAnalysisResultLoader, _iter_loader_columns
from lian.util.loader.metadata_store import clean_val, to_int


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
    def __init__(self, path, metadata_store=None, phase=None):
        self.path = path
        self.metadata_store = metadata_store
        self.phase = phase or os.path.basename(path)
        self.call_graph = None
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False

    def mark_lazy_restore(self):
        self._dirty = False
        self._lazy_db = True
        self._fully_restored = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def save(self, basic_call_graph: CallGraph):
        self.call_graph = basic_call_graph
        self._dirty = True
        self._lazy_db = False
        self._fully_restored = True

    def get(self):
        self._ensure_restored()
        return self.call_graph

    def get_caller_ids(self, method_id) -> set[int]:
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if isinstance(method_id, bool) or not isinstance(method_id, (int, numpy.integer)):
                return set()
            conn = self.metadata_store.query_conn()
            if conn is None:
                return set()
            rows = conn.execute(
                "SELECT DISTINCT source_method_id FROM call_graph_edges WHERE phase = ? AND target_method_id = ?",
                (self.phase, int(method_id)),
            ).fetchall()
            return {int(r[0]) for r in rows}
        cg = self.get()
        if cg is None:
            return set()
        return set(util.graph_predecessors(cg.graph, method_id))

    def get_callee_ids(self, method_id) -> set[int]:
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if isinstance(method_id, bool) or not isinstance(method_id, (int, numpy.integer)):
                return set()
            conn = self.metadata_store.query_conn()
            if conn is None:
                return set()
            rows = conn.execute(
                "SELECT DISTINCT target_method_id FROM call_graph_edges WHERE phase = ? AND source_method_id = ?",
                (self.phase, int(method_id)),
            ).fetchall()
            return {int(r[0]) for r in rows}
        cg = self.get()
        if cg is None:
            return set()
        return set(util.graph_successors(cg.graph, method_id))

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute(
                        "SELECT source_method_id, target_method_id, stmt_id FROM call_graph_edges WHERE phase = ?",
                        (self.phase,),
                    ).fetchall()
                    self.call_graph = CallGraph()
                    for src, dst, stmt_id in rows:
                        self.call_graph.add_edge(src, dst, stmt_id)
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    return
        df = DataModel().load(self.path)
        self.call_graph = CallGraph()
        for row in df:
            self.call_graph.add_edge(row.source_method_id, row.target_method_id, row.stmt_id)
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True

    def export(self):
        if not self._dirty or util.is_empty(self.call_graph):
            return

        if self.metadata_store is not None:
            rows = [
                (self.phase, to_int(u), to_int(v), clean_val(w))
                for u, v, w in self.call_graph.graph.edges(data="weight")
            ]
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM call_graph_edges WHERE phase = ?", (self.phase,))
                if rows:
                    conn.executemany(
                        "INSERT INTO call_graph_edges(phase, source_method_id, target_method_id, stmt_id) VALUES (?, ?, ?, ?)",
                        rows,
                    )
            self._dirty = False
            return

        results = []
        for edge in self.call_graph.graph.edges(data='weight'):
            results.append({
                "source_method_id": edge[0],
                "target_method_id": edge[1],
                "stmt_id": edge[2]
            })
        DataModel(results).save(self.path)
        self._dirty = False


class CallPathLoader:
    def __init__(self, file_path, metadata_store=None):
        self.path = file_path
        self.metadata_store = metadata_store
        self.all_paths = set()
        self._lazy_db = False
        self._fully_restored = False

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    @staticmethod
    def _decode_path_json(path_json: str) -> CallPath:
        items = json.loads(path_json)
        return CallPath(tuple(CallSite(int(a), int(b), int(c)) for a, b, c in items))

    def save(self, all_paths: set):
        self.all_paths = all_paths
        self._lazy_db = False
        self._fully_restored = True

    def get_all(self):
        self._ensure_restored()
        return self.all_paths

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute("SELECT path_json FROM call_paths_p3").fetchall()
                    self._lazy_db = False
                    self._fully_restored = True
                    if not rows:
                        return
                    for (path_json,) in rows:
                        self.all_paths.add(self._decode_path_json(path_json))
                    return
        df = DataModel().load(self.path)
        for row in df:
            path_tuple = row.call_path
            callsite_list = []
            if util.is_available(path_tuple):
                for item in path_tuple:
                    callsite_list.append(CallSite(item[0], item[1], item[2]))

            path = CallPath(tuple(callsite_list))
            self.all_paths.add(path)
        self._lazy_db = False
        self._fully_restored = True

    def export(self):
        if len(self.all_paths) == 0:
            return

        if self.metadata_store is not None:
            path_rows = []
            site_rows = []
            for path_id, path in enumerate(self.all_paths):
                callsite_list = [[int(cs.caller_id), int(cs.call_stmt_id), int(cs.callee_id)] for cs in path]
                entry_point_id = callsite_list[0][0] if callsite_list else -1
                path_rows.append((path_id, entry_point_id, json.dumps(callsite_list, separators=(",", ":"))))
                for step_idx, (caller_id, call_stmt_id, callee_id) in enumerate(callsite_list):
                    site_rows.append((path_id, step_idx, entry_point_id, caller_id, call_stmt_id, callee_id))
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM call_paths_p3")
                conn.execute("DELETE FROM call_path_sites")
                conn.executemany(
                    "INSERT INTO call_paths_p3(path_id, entry_point_id, path_json) VALUES (?, ?, ?)",
                    path_rows,
                )
                if site_rows:
                    conn.executemany(
                        "INSERT INTO call_path_sites(path_id, step_idx, entry_point_id, caller_id, call_stmt_id, callee_id) VALUES (?, ?, ?, ?, ?, ?)",
                        site_rows,
                    )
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
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if method_id == 0 or isinstance(method_id, bool) or not isinstance(method_id, (int, numpy.integer)):
                return set()
            conn = self.metadata_store.query_conn()
            if conn is None:
                return set()
            if entry_point > 0:
                rows = conn.execute(
                    "SELECT DISTINCT caller_id FROM call_path_sites WHERE callee_id = ? AND entry_point_id = ?",
                    (int(method_id), int(entry_point)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT DISTINCT caller_id FROM call_path_sites WHERE callee_id = ?",
                    (int(method_id),),
                ).fetchall()
            return {int(r[0]) for r in rows}
        self._ensure_restored()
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
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if isinstance(method_id, bool) or not isinstance(method_id, (int, numpy.integer)):
                return set()
            conn = self.metadata_store.query_conn()
            if conn is None:
                return set()
            if entry_point > 0:
                rows = conn.execute(
                    "SELECT DISTINCT callee_id FROM call_path_sites WHERE caller_id = ? AND callee_id != 0 AND entry_point_id = ?",
                    (int(method_id), int(entry_point)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT DISTINCT callee_id FROM call_path_sites WHERE caller_id = ? AND callee_id != 0",
                    (int(method_id),),
                ).fetchall()
            return {int(r[0]) for r in rows}
        self._ensure_restored()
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

    def get_call_sites_by_caller(self, caller_id) -> set[tuple[int, int, int]]:
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if isinstance(caller_id, bool) or not isinstance(caller_id, (int, numpy.integer)):
                return set()
            conn = self.metadata_store.query_conn()
            if conn is None:
                return set()
            rows = conn.execute(
                "SELECT DISTINCT caller_id, call_stmt_id, callee_id FROM call_path_sites WHERE caller_id = ?",
                (int(caller_id),),
            ).fetchall()
            return {(int(a), int(b), int(c)) for a, b, c in rows}
        self._ensure_restored()
        return {
            (s.caller_id, s.call_stmt_id, s.callee_id)
            for path in self.all_paths
            for s in path
            if s.caller_id == caller_id
        }

    def get_call_sites_by_callee(self, callee_id) -> set[tuple[int, int, int]]:
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if isinstance(callee_id, bool) or not isinstance(callee_id, (int, numpy.integer)):
                return set()
            conn = self.metadata_store.query_conn()
            if conn is None:
                return set()
            rows = conn.execute(
                "SELECT DISTINCT caller_id, call_stmt_id, callee_id FROM call_path_sites WHERE callee_id = ?",
                (int(callee_id),),
            ).fetchall()
            return {(int(a), int(b), int(c)) for a, b, c in rows}
        self._ensure_restored()
        return {
            (s.caller_id, s.call_stmt_id, s.callee_id)
            for path in self.all_paths
            for s in path
            if s.callee_id == callee_id
        }

    def get_call_path_between_two_methods(self, src_method, dst_method):
        """if dst_method is None, return all call_path from src to end"""
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None:
            if isinstance(src_method, bool) or not isinstance(src_method, (int, numpy.integer)):
                return []
            conn = self.metadata_store.query_conn()
            if conn is None:
                return []
            if dst_method:
                rows = conn.execute(
                    "SELECT DISTINCT p.path_json FROM call_paths_p3 p "
                    "JOIN call_path_sites s ON s.path_id = p.path_id "
                    "WHERE s.caller_id = ? AND EXISTS ("
                    "  SELECT 1 FROM call_path_sites s2 WHERE s2.path_id = p.path_id AND s2.callee_id = ?"
                    ")",
                    (int(src_method), int(dst_method)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT DISTINCT p.path_json FROM call_paths_p3 p "
                    "JOIN call_path_sites s ON s.path_id = p.path_id "
                    "WHERE s.caller_id = ?",
                    (int(src_method),),
                ).fetchall()
            candidate_paths = [self._decode_path_json(r[0]) for r in rows]
        else:
            self._ensure_restored()
            candidate_paths = self.all_paths
        call_paths_between_two_methods = []
        for path in candidate_paths:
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
        if self._lazy_db and not self._fully_restored and self.metadata_store is not None and entry_point > 0:
            conn = self.metadata_store.query_conn()
            if conn is None:
                return []
            rows = conn.execute(
                "SELECT path_json FROM call_paths_p3 WHERE entry_point_id = ?",
                (int(entry_point),),
            ).fetchall()
            return [self._decode_path_json(r[0]) for r in rows]
        self._ensure_restored()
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
        for path in self.get_call_path_by_entry_point(entry_point):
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
    def __init__(self, path, metadata_store=None):
        self.path = path
        self.metadata_store = metadata_store
        self.import_graph = None
        self.import_graph_nodes = []
        self.import_deps = None
        self.symbol_id_to_import_node = {}
        self.import_graph_nodes_save_path = self.path + "_nodes"

        dir_path = os.path.dirname(self.path)
        new_save_path = os.path.join(dir_path, "import_deps")
        self.import_deps_save_path = new_save_path

        self.EdgeNodePair = namedtuple("EdgeNodePair", ["edge", "node"])
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = False
        self._node_real_name_index = {}
        self._indexed_graph_id = None

    def _invalidate_edge_indexes(self):
        self._node_real_name_index = {}
        self._indexed_graph_id = None

    def _get_node_real_name_index(self, node_id):
        g = self.import_graph
        if g is None:
            return None
        g_id = id(g)
        if self._indexed_graph_id != g_id:
            self._node_real_name_index = {}
            self._indexed_graph_id = g_id
        adj = g._adj.get(node_id) if hasattr(g, "_adj") else (g[node_id] if node_id in g else None)
        if not adj:
            return None
        deg = len(adj)
        cached = self._node_real_name_index.get(node_id)
        if cached is not None and cached[0] == deg:
            return cached[1]
        by_name = {}
        for child_id, edge_data in adj.items():
            rn = edge_data.get("real_name")
            if rn is not None:
                by_name.setdefault(rn, []).append((edge_data, child_id))
        self._node_real_name_index[node_id] = (deg, by_name)
        return by_name

    def mark_lazy_restore(self):
        self._dirty = False
        self._lazy_db = True
        self._fully_restored = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def save(self, import_graph):
        self._ensure_restored()
        self.import_graph = import_graph
        self._invalidate_edge_indexes()
        self._dirty = True
        self._lazy_db = False
        self._fully_restored = True

    def get(self):
        self._ensure_restored()
        return self.import_graph

    def save_nodes(self, symbol_id_to_symbol_node):
        self._ensure_restored()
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
        self._invalidate_edge_indexes()
        self._dirty = True

    def save_deps(self, import_deps):
        self._ensure_restored()
        self.import_deps = import_deps
        self._dirty = True

    def get_deps(self):
        self._ensure_restored()
        return self.import_deps

    def get_successor_nodes_from_ids(self, successor_ids):
        self._ensure_restored()
        result = []
        if isinstance(successor_ids, int):
            successor_ids = [successor_ids]
        for each_succ in successor_ids:
            import_node = self.symbol_id_to_import_node.get(each_succ)
            if import_node:
                result.append(import_node)
        return result

    def get_edges_and_nodes_with_edge_attrs(self, node_id, attr_dict: dict):
        """attr可以是：real_name, weight(edge_kind), site(import_stmt_id), symbol_type(该Node type)"""
        self._ensure_restored()
        if self.import_graph is None:
            return []
        if attr_dict and "real_name" in attr_dict:
            by_name = self._get_node_real_name_index(node_id)
            if not by_name:
                return []
            candidates = by_name.get(attr_dict["real_name"])
            if not candidates:
                return []
            if len(attr_dict) == 1:
                return [
                    self.EdgeNodePair(edge, self.get_successor_nodes_from_ids(child_id))
                    for edge, child_id in candidates
                ]
            extra_items = tuple((k, v) for k, v in attr_dict.items() if k != "real_name")
            results = []
            for edge, child_id in candidates:
                if all(edge.get(k) == v for k, v in extra_items):
                    results.append(self.EdgeNodePair(edge, self.get_successor_nodes_from_ids(child_id)))
            return results
        edge_node_list = util.graph_successors_with_edge_attrs(self.import_graph, node_id, attr_dict)
        return [self.EdgeNodePair(edge, self.get_successor_nodes_from_ids(node_index)) for edge, node_index in edge_node_list]

    def get_import_node_with_name(self, unit_id, import_name):
        """在unit中给定import_name，找到被import的节点，没有则返回None"""
        self._ensure_restored()
        by_name = self._get_node_real_name_index(unit_id)
        if not by_name:
            return None
        entries = by_name.get(import_name)
        if not entries:
            return None
        for _edge, child_id in entries:
            node = self.symbol_id_to_import_node.get(child_id)
            if node is not None:
                return node
        return None

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    edge_rows = conn.execute(
                        "SELECT parent_node, child_node, edge_type, real_name, site, symbol_type FROM import_graph_edges"
                    ).fetchall()
                    node_rows = conn.execute(
                        "SELECT symbol_id, unit_id, scope_id, symbol_type, symbol_name FROM import_graph_nodes"
                    ).fetchall()
                    dep_rows = conn.execute(
                        "SELECT unit_id, imported_unit_id FROM import_deps"
                    ).fetchall()
                    self.import_graph = nx.DiGraph()
                    for parent_node, child_node, edge_type, real_name, site, symbol_type in edge_rows:
                        attrs = {"weight": edge_type}
                        if real_name is not None:
                            attrs["real_name"] = real_name
                        if site is not None:
                            attrs["site"] = site
                        if symbol_type is not None:
                            attrs["symbol_type"] = symbol_type
                        self.import_graph.add_edge(parent_node, child_node, **attrs)
                    self.import_graph_nodes = []
                    self.symbol_id_to_import_node = {}
                    for symbol_id, unit_id, scope_id, symbol_type, symbol_name in node_rows:
                        node = SymbolNodeInImportGraph(
                            scope_id=scope_id,
                            symbol_type=symbol_type,
                            symbol_id=symbol_id,
                            symbol_name=symbol_name,
                            unit_id=-1 if unit_id is None else unit_id,
                        )
                        self.import_graph_nodes.append(node)
                        self.symbol_id_to_import_node[symbol_id] = node
                    self.import_deps = nx.DiGraph()
                    for unit_id, imported_unit_id in dep_rows:
                        self.import_deps.add_edge(unit_id, imported_unit_id)
                    self._dirty = False
                    self._lazy_db = False
                    self._fully_restored = True
                    self._invalidate_edge_indexes()
                    return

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
        self.symbol_id_to_import_node = {}
        for each_node in self.import_graph_nodes:
            self.symbol_id_to_import_node[each_node.symbol_id] = each_node

        df = DataModel().load(self.import_deps_save_path)
        self.import_deps = nx.DiGraph()
        for row in df:
            self.import_deps.add_edge(row.unit_id, row.imported_unit_id)
        self._dirty = False
        self._lazy_db = False
        self._fully_restored = True
        self._invalidate_edge_indexes()

    def export(self):
        if not self._dirty or util.is_empty(self.import_graph):
            return

        if self.metadata_store is not None:
            edge_rows = [
                (
                    to_int(u),
                    to_int(v),
                    clean_val(data.get("weight", None)),
                    data.get("real_name", ""),
                    to_int(data.get("site", -1)),
                    to_int(data.get("symbol_type", -1)),
                )
                for u, v, data in self.import_graph.edges(data=True)
            ]
            node_rows = [
                (
                    to_int(node.symbol_id),
                    to_int(node.unit_id) if node.unit_id is not None and node.unit_id > 0 else None,
                    to_int(node.scope_id),
                    to_int(node.symbol_type),
                    str(node.symbol_name) if node.symbol_name is not None else "",
                )
                for node in self.import_graph_nodes
            ]
            dep_rows = (
                [(to_int(u), to_int(v)) for u, v in self.import_deps.edges]
                if self.import_deps is not None
                else []
            )
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM import_graph_edges")
                conn.execute("DELETE FROM import_graph_nodes")
                conn.execute("DELETE FROM import_deps")
                if edge_rows:
                    conn.executemany(
                        "INSERT INTO import_graph_edges(parent_node, child_node, edge_type, real_name, site, symbol_type) VALUES (?, ?, ?, ?, ?, ?)",
                        edge_rows,
                    )
                if node_rows:
                    conn.executemany(
                        "INSERT OR REPLACE INTO import_graph_nodes(symbol_id, unit_id, scope_id, symbol_type, symbol_name) VALUES (?, ?, ?, ?, ?)",
                        node_rows,
                    )
                if dep_rows:
                    conn.executemany(
                        "INSERT INTO import_deps(unit_id, imported_unit_id) VALUES (?, ?)",
                        dep_rows,
                    )
            self._dirty = False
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
        self._dirty = False

class TypeGraphLoader:
    def __init__(self, path, metadata_store=None):
        self.path = path
        self.metadata_store = metadata_store
        self.type_graph = None
        self._lazy_db = False
        self._fully_restored = False

    def mark_lazy_restore(self):
        self._lazy_db = True
        self._fully_restored = False

    def _ensure_restored(self):
        if self._lazy_db and not self._fully_restored:
            self.restore()

    def save(self, type_graph):
        self.type_graph = type_graph
        self._lazy_db = False
        self._fully_restored = True

    def get(self):
        self._ensure_restored()
        return self.type_graph

    def restore(self):
        if self.metadata_store is not None and self.metadata_store.exists():
            with self.metadata_store.read_session() as conn:
                if conn is not None:
                    rows = conn.execute(
                        "SELECT type_id, parent_type_id, name, parent_pos, parent_name FROM type_graph_edges"
                    ).fetchall()
                    self._lazy_db = False
                    self._fully_restored = True
                    if not rows:
                        return
                    self.type_graph = BasicGraph()
                    for type_id, parent_type_id, name, parent_pos, parent_name in rows:
                        edge = TypeGraphEdge(
                            name=name,
                            parent_pos=parent_pos,
                            parent_name=parent_name,
                        )
                        self.type_graph.add_edge(type_id, parent_type_id, edge)
                    return
        df = DataModel().load(self.path)
        self.type_graph = BasicGraph()
        for row in df:
            edge = TypeGraphEdge(
                name=row.name,
                parent_pos=row.parent_pos,
                parent_name=row.parent_name,
            )
            self.type_graph.add_edge(row.type_id, row.parent_type_id, edge)
        self._lazy_db = False
        self._fully_restored = True

    def export(self):
        if util.is_empty(self.type_graph):
            return

        if self.metadata_store is not None:
            rows = [
                (to_int(u), to_int(v), edge.name, to_int(edge.parent_pos), edge.parent_name)
                for u, v, edge in self.type_graph.graph.edges(data="weight")
            ]
            with self.metadata_store.write_session() as sess:
                conn = sess.conn()
                conn.execute("DELETE FROM type_graph_edges")
                if rows:
                    conn.executemany(
                        "INSERT INTO type_graph_edges(type_id, parent_type_id, name, parent_pos, parent_name) VALUES (?, ?, ?, ?, ?)",
                        rows,
                    )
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
        add_edge = symbol_graph.graph.add_edge
        if isinstance(item_df, list):
            if not item_df:
                return symbol_graph.graph
            if type(item_df[0]) is tuple:
                for (
                    _mid,
                    used_stmt_id,
                    used_index,
                    used_sym_id,
                    stmt_id,
                    def_stmt_id,
                    def_index,
                    def_sym_id,
                    edge_type,
                ) in item_df:
                    if def_stmt_id is not None and def_stmt_id == def_stmt_id:
                        add_edge(int(stmt_id), SymbolDefNode(int(def_index), int(def_sym_id), int(def_stmt_id)), edge_type)
                    else:
                        add_edge(SymbolDefNode(int(used_index), int(used_sym_id), int(used_stmt_id)), int(stmt_id), edge_type)
                return symbol_graph.graph
            for row in item_df:
                def_stmt_id = row.get("defined_symbol_stmt_id")
                if def_stmt_id is not None and def_stmt_id == def_stmt_id:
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
        cols = (
            "stmt_id",
            "defined_symbol_stmt_id",
            "defined_symbol_index",
            "defined_symbol_id",
            "used_symbol_stmt_id",
            "used_symbol_index",
            "used_symbol_id",
            "edge_type",
        )
        for (
            stmt_id,
            def_stmt_id,
            def_index,
            def_sym_id,
            used_stmt_id,
            used_index,
            used_sym_id,
            edge_type,
        ) in _iter_loader_columns(item_df, cols):
            if def_stmt_id is not None and def_stmt_id == def_stmt_id:
                add_edge(int(stmt_id), SymbolDefNode(int(def_index), int(def_sym_id), int(def_stmt_id)), edge_type)
            else:
                add_edge(SymbolDefNode(int(used_index), int(used_sym_id), int(used_stmt_id)), int(stmt_id), edge_type)
        return symbol_graph.graph

    @staticmethod
    def _iter_edges(symbol_graph):
        if type(symbol_graph) is FastDiGraph:
            for src_node, nbrs in symbol_graph._succ.items():
                for dst_node, w in nbrs.items():
                    yield src_node, dst_node, 0 if w is None else w
        else:
            for src_node, dst_node, w in symbol_graph.edges(data="weight", default=0):
                yield src_node, dst_node, w

    def _flatten_for_active_bundle(self, _id, symbol_graph):
        method_id = _id
        edges = []
        append = edges.append
        is_empty = util.is_empty
        int64_t = numpy.int64
        for src_node, dst_node, w in self._iter_edges(symbol_graph):
            edge_type = 0 if (w is None or (type(w) is not int and is_empty(w))) else w
            if type(src_node) is int or isinstance(src_node, int64_t):
                append((
                    method_id,
                    None,
                    None,
                    None,
                    int(src_node),
                    int(dst_node.stmt_id),
                    int(dst_node.index),
                    int(dst_node.symbol_id),
                    edge_type,
                ))
            else:
                append((
                    method_id,
                    int(src_node.stmt_id),
                    int(src_node.index),
                    int(src_node.symbol_id),
                    int(dst_node),
                    None,
                    None,
                    None,
                    edge_type,
                ))
        return edges

    def flatten_item_when_saving(self, _id, symbol_graph):
        method_id = _id
        edges = []
        append = edges.append
        is_empty = util.is_empty
        int64_t = numpy.int64
        for src_node, dst_node, w in self._iter_edges(symbol_graph):
            edge_type = 0 if (w is None or (type(w) is not int and is_empty(w))) else w
            if type(src_node) is int or isinstance(src_node, int64_t):
                # defined node
                append({
                    "method_id": method_id,
                    "stmt_id": int(src_node),
                    "defined_symbol_stmt_id": int(dst_node.stmt_id),
                    "defined_symbol_index": int(dst_node.index),
                    "defined_symbol_id": int(dst_node.symbol_id),
                    "edge_type": edge_type
                })
            else:
                # used node
                append({
                    "method_id": method_id,
                    "used_symbol_stmt_id": int(src_node.stmt_id),
                    "used_symbol_index": int(src_node.index),
                    "used_symbol_id": int(src_node.symbol_id),
                    "stmt_id": int(dst_node),
                    "edge_type": edge_type
                })
        return edges


class StateFlowGraphLoader(MethodLevelAnalysisResultLoader):
    supports_active_unflatten = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._stmt_json_cache = util.LRUCache(4096)
        self._entry_sfg_summary = {}

    def begin_worker_shard(self, worker_idx, num_workers):
        super().begin_worker_shard(worker_idx, num_workers)
        self._entry_sfg_summary = {}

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

    def _deserialize_node_fast(self, raw_node, stmt_cache, ap_cache):
        if isinstance(raw_node, str):
            raw_node = json.loads(raw_node)
        node = SFGNode.__new__(SFGNode)
        node.from_tuple(tuple(raw_node))
        stmt = node.stmt
        if isinstance(stmt, dict):
            sid = stmt.get("stmt_id")
            if sid is not None:
                cached_stmt = stmt_cache.get(sid)
                if cached_stmt is None:
                    cached_stmt = types.SimpleNamespace(**stmt)
                    stmt_cache[sid] = cached_stmt
                node.stmt = cached_stmt
            else:
                node.stmt = types.SimpleNamespace(**stmt)
        ap_list = node.access_path
        if isinstance(ap_list, list) and ap_list:
            new_ap = []
            for item in ap_list:
                if isinstance(item, dict):
                    k = item.get("key")
                    if type(k) is str or type(k) is int:
                        ap_key = (item.get("kind"), k, item.get("state_id"))
                        cached_ap = ap_cache.get(ap_key)
                        if cached_ap is None:
                            cached_ap = AccessPoint(**item)
                            ap_cache[ap_key] = cached_ap
                        new_ap.append(cached_ap)
                    else:
                        new_ap.append(AccessPoint(**item))
                else:
                    new_ap.append(item)
            node.access_path = new_ap
        return node

    def _deserialize_edge_fast(self, raw_edge):
        if raw_edge is None:
            return None
        if isinstance(raw_edge, str):
            raw_edge = json.loads(raw_edge)
        if raw_edge is None:
            return None
        if len(raw_edge) == 5:
            return SFGEdge(*raw_edge)
        return SFGEdge().from_tuple(tuple(raw_edge))

    def unflatten_item_dataframe_when_loading(self, method_id, item_df):
        graph = nx.DiGraph()
        node_cache = {}
        edge_cache = {}
        stmt_cache = {}
        ap_cache = {}

        def _load_node(raw_node):
            if isinstance(raw_node, str):
                node = node_cache.get(raw_node)
                if node is None:
                    node = self._deserialize_node_fast(raw_node, stmt_cache, ap_cache)
                    node_cache[raw_node] = node
                return node
            return self._deserialize_node_fast(raw_node, stmt_cache, ap_cache)

        def _load_edge(raw_edge):
            if isinstance(raw_edge, str):
                edge = edge_cache.get(raw_edge)
                if edge is None:
                    edge = self._deserialize_edge_fast(raw_edge)
                    edge_cache[raw_edge] = edge
                return edge
            return self._deserialize_edge_fast(raw_edge)

        if isinstance(item_df, list):
            nodes = {}
            edges = []
            for row in item_df:
                if not row:
                    continue
                if isinstance(row, tuple):
                    _, n_idx, n_data, s_idx, d_idx, e_raw = row
                else:
                    n_idx = row["node_idx"]
                    n_data = row["node_data"]
                    s_idx = row["src_idx"]
                    d_idx = row["dst_idx"]
                    e_raw = row["edge"]
                if n_idx is not None and int(n_idx) >= 0:
                    nodes[int(n_idx)] = self._deserialize_node_fast(n_data, stmt_cache, ap_cache)
                else:
                    src = nodes.get(int(s_idx))
                    dst = nodes.get(int(d_idx))
                    if src is not None and dst is not None:
                        edges.append((src, dst, {"weight": _load_edge(e_raw)}))
            if edges:
                graph.add_edges_from(edges)
            return graph

        schema_map = getattr(item_df, "_schema", None)
        is_compact_named = schema_map is not None and "node_idx" in schema_map
        is_compact_positional = (
            schema_map is not None
            and not is_compact_named
            and len(schema_map) == 6
            and all(i in schema_map for i in range(6))
        )
        if is_compact_named or is_compact_positional:
            nodes = {}
            df = getattr(item_df, "_data", None)
            if df is not None and hasattr(df, "columns") and (
                "node_idx" in df.columns or (is_compact_positional and 1 in df.columns and 5 in df.columns)
            ):
                if "node_idx" in df.columns:
                    n_idx_col = df["node_idx"].to_numpy()
                    n_data_col = df["node_data"].to_numpy()
                    src_col = df["src_idx"].to_numpy()
                    dst_col = df["dst_idx"].to_numpy()
                    edge_col = df["edge"].to_numpy()
                else:
                    n_idx_col = df[1].to_numpy()
                    n_data_col = df[2].to_numpy()
                    src_col = df[3].to_numpy()
                    dst_col = df[4].to_numpy()
                    edge_col = df[5].to_numpy()
                edges = []
                for n_idx, n_data, s_idx, d_idx, e_raw in zip(
                    n_idx_col, n_data_col, src_col, dst_col, edge_col
                ):
                    if n_idx is not None and int(n_idx) >= 0:
                        nodes[int(n_idx)] = self._deserialize_node_fast(n_data, stmt_cache, ap_cache)
                    else:
                        src = nodes.get(int(s_idx))
                        dst = nodes.get(int(d_idx))
                        if src is not None and dst is not None:
                            edges.append((src, dst, {"weight": _load_edge(e_raw)}))
                if edges:
                    graph.add_edges_from(edges)
                return graph

            edges = []
            for row in item_df:
                if not row:
                    continue
                if is_compact_named:
                    n_idx, n_data, s_idx, d_idx, e_raw = (
                        row.node_idx, row.node_data, row.src_idx, row.dst_idx, row.edge
                    )
                else:
                    raw = getattr(row, "_row", row)
                    n_idx, n_data, s_idx, d_idx, e_raw = raw[1], raw[2], raw[3], raw[4], raw[5]
                if n_idx is not None and int(n_idx) >= 0:
                    nodes[int(n_idx)] = self._deserialize_node_fast(n_data, stmt_cache, ap_cache)
                else:
                    src = nodes.get(int(s_idx))
                    dst = nodes.get(int(d_idx))
                    if src is not None and dst is not None:
                        edges.append((src, dst, {"weight": _load_edge(e_raw)}))
            if edges:
                graph.add_edges_from(edges)
            return graph

        edges = []
        for row in item_df:
            if not row or not row.source_node or not row.dest_node:
                continue
            edges.append((
                _load_node(row.source_node),
                _load_node(row.dest_node),
                {"weight": _load_edge(row.edge)},
            ))
        if edges:
            graph.add_edges_from(edges)
        return graph

    def flatten_item_when_saving(self, method_id, state_flow_graph: nx.DiGraph):
        node_rows = []
        edge_rows = []
        node_to_idx = {}
        edge_cache = {}
        serialize_node = self._serialize_node
        serialize_edge = self._serialize_edge
        summary_ops = set()
        summary_tokens = set()
        stmt_kind = SFG_NODE_KIND.STMT
        state_kind = SFG_NODE_KIND.STATE

        def _node_idx(node):
            nid = id(node)
            idx = node_to_idx.get(nid)
            if idx is None:
                idx = len(node_rows)
                node_to_idx[nid] = idx
                ntype = node.node_type
                if ntype == stmt_kind:
                    op = node.name
                    if isinstance(op, str):
                        summary_ops.add(op)
                        stmt = node.stmt
                        if stmt is not None:
                            if op in ("call_stmt", "object_call_stmt"):
                                sname = stmt.get("name") if isinstance(stmt, dict) else getattr(stmt, "name", None)
                                if isinstance(sname, str) and sname:
                                    summary_tokens.add(sname)
                                    if "." in sname:
                                        summary_tokens.add(sname.rsplit(".", 1)[-1])
                            elif op == "new_object":
                                raw_dt = stmt.get("data_type") if isinstance(stmt, dict) else getattr(stmt, "data_type", None)
                                dt = util.read_stmt_field(raw_dt)
                                if isinstance(dt, str) and dt:
                                    summary_tokens.add(dt)
                                    if "." in dt:
                                        summary_tokens.add(dt.rsplit(".", 1)[-1])
                            elif op == "record_write":
                                rk = stmt.get("key") if isinstance(stmt, dict) else getattr(stmt, "key", None)
                                if isinstance(rk, str) and rk:
                                    summary_tokens.add(rk)
                elif ntype == state_kind:
                    ap_list = node.access_path
                    if isinstance(ap_list, list):
                        for ap in ap_list:
                            k = ap.get("key") if isinstance(ap, dict) else getattr(ap, "key", None)
                            if isinstance(k, str) and k:
                                summary_tokens.add(k)
                node_rows.append((method_id, idx, serialize_node(node), -1, -1, ""))
            return idx

        for src_node, dst_node, edge in state_flow_graph.edges(data='weight', default=None):
            edge_s = edge_cache.get(edge)
            if edge_s is None:
                edge_s = edge_cache[edge] = serialize_edge(edge)
            edge_rows.append((method_id, -1, "", _node_idx(src_node), _node_idx(dst_node), edge_s))
        self._entry_sfg_summary[method_id] = (frozenset(summary_ops), frozenset(summary_tokens))
        node_rows.extend(edge_rows)
        return node_rows
