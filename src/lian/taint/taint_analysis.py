#! /usr/bin/env python3
import json
import math
import os, re, sys
from collections import deque

import lian.config.config as config
import networkx as nx

from lian.util import util
from lian.util.readable_gir import get_gir_str
from lian.taint.rule_manager import RuleManager, Rule
from lian.taint.guard_analysis import (
    _AMBIGUOUS_SQL_METHODS,
    _DB_CONTEXT_RE,
    _DB_RECEIVER_RE,
    _SHELL_INTERP_EXEC_RE,
    _SQL_FRAGMENT_RE,
)
from lian.core.sfg_dumper import SFGDumper
from lian.config.constants import (
    ANALYSIS_PHASE_ID,
    SFG_NODE_KIND,
    SFG_EDGE_KIND,
    TAG_KEYWORD
)
from lian.taint.taint_structs import (
    TaintEnv,
    Flow,
)
from pyarrow.lib import ArrowInvalid
import traceback

_AUTO_SKIP_PARAMS = frozenset({"self", "cls", "this", "%this", ""})


class PathFinder:
    """
    负责污点传播与路径重建的辅助类。
    将传播逻辑和路径查找从 TaintAnalysis 中拆分出来，保持主流程简洁。
    """

    def __init__(self, taint_analysis):
        self.ta = taint_analysis
        self._state_id_index = {}
        self._symbol_def_index = {}
        self._symbol_undef_index = {}
        self._symbol_def_stmt_ids = {}
        self._sanitized_stmt_ids = set()
        self._sanitized_symbol_keys = set()
        self._resolved_call_stmt_ids = set()
        self._taint_source = None
        self._indexed_sfg_key = None

    def invalidate_index(self):
        self._state_id_index = {}
        self._symbol_def_index = {}
        self._symbol_undef_index = {}
        self._symbol_def_stmt_ids = {}
        self._sanitized_stmt_ids = set()
        self._sanitized_symbol_keys = set()
        self._resolved_call_stmt_ids = set()
        self._taint_source = None
        self._indexed_sfg_key = None

    def _ensure_node_id_index(self):
        sfg = self.sfg
        rule_applier = getattr(self.ta, "rule_applier", None)
        prop_count = len(
            getattr(getattr(rule_applier, "rule_manager", None), "all_propagations", None) or ()
        )
        key = None if sfg is None else (id(sfg), sfg.number_of_nodes(), sfg.number_of_edges(), prop_count)
        if self._indexed_sfg_key == key:
            return
        state_index = {}
        sym_def_index = {}
        sym_undef_index = {}
        sym_def_stmt_ids = {}
        sanitized_stmt_ids = set()
        sanitized_symbol_keys = set()
        resolved_call_stmt_ids = getattr(self.ta, "_cached_resolved_call_stmt_ids", None)
        if resolved_call_stmt_ids is None:
            resolved_call_stmt_ids = set()
            loader = getattr(self.ta, "loader", None)
            get_paths = getattr(loader, "get_call_paths_p3", None)
            if callable(get_paths):
                try:
                    for path in (get_paths() or ()):
                        for cs in path:
                            sid = getattr(cs, "call_stmt_id", None)
                            if sid is not None:
                                resolved_call_stmt_ids.add(int(sid))
                except Exception:
                    pass
            try:
                self.ta._cached_resolved_call_stmt_ids = resolved_call_stmt_ids
            except Exception:
                pass
        if sfg is not None:
            def_sid_sets = {}
            for _u, v, d in sfg.edges(data="weight"):
                if d is not None and d.edge_type == SFG_EDGE_KIND.SYMBOL_IS_DEFINED and v.node_type == SFG_NODE_KIND.SYMBOL:
                    nid = getattr(v, "node_id", None)
                    if nid is not None and nid >= 0:
                        def_sid_sets.setdefault(nid, set()).add(v.def_stmt_id)
            rule_applier = getattr(self.ta, "rule_applier", None)
            has_sanitizers = bool(
                rule_applier is not None
                and any(
                    r.unset
                    for r in (getattr(getattr(rule_applier, "rule_manager", None), "all_propagations", None) or ())
                )
            )
            for node in sfg.nodes():
                if has_sanitizers and node.node_type == SFG_NODE_KIND.STMT:
                    if rule_applier.is_sanitizer_stmt(node):
                        sanitized_stmt_ids.add(node.def_stmt_id)
                        for succ in sfg.successors(node):
                            edata = sfg.get_edge_data(node, succ)
                            if edata and any(
                                d is not None and d.edge_type == SFG_EDGE_KIND.SYMBOL_IS_DEFINED
                                for d in edata.values()
                            ):
                                sanitized_symbol_keys.add(TaintEnv.symbol_node_key(succ))
                node_id = getattr(node, "node_id", None)
                if node_id is None or node_id < 0:
                    continue
                if node.node_type == SFG_NODE_KIND.STATE:
                    state_index.setdefault(node_id, []).append(node)
                elif node.node_type == SFG_NODE_KIND.SYMBOL:
                    sym_def_index.setdefault((node.def_stmt_id, node_id), []).append(node)
                    if node.def_stmt_id not in def_sid_sets.get(node_id, ()):
                        sym_undef_index.setdefault(node_id, []).append(node)
            sym_def_stmt_ids = {nid: sorted(sids) for nid, sids in def_sid_sets.items()}
        self._state_id_index = state_index
        self._symbol_def_index = sym_def_index
        self._symbol_undef_index = sym_undef_index
        self._symbol_def_stmt_ids = sym_def_stmt_ids
        self._sanitized_stmt_ids = sanitized_stmt_ids
        self._sanitized_symbol_keys = sanitized_symbol_keys
        self._resolved_call_stmt_ids = resolved_call_stmt_ids
        self._indexed_sfg_key = key

    @property
    def sfg(self):
        return self.ta.sfg

    @property
    def taint_manager(self):
        return self.ta.taint_manager

    @property
    def rule_applier(self):
        return self.ta.rule_applier

    def _get_node_tag(self, u):
        """获取节点的污点标记。对于 STMT 节点，其标记来源于它所使用的 SYMBOL。"""
        if u.node_type == SFG_NODE_KIND.SYMBOL:
            return self.taint_manager.get_symbol_node_tag(u)
        elif u.node_type == SFG_NODE_KIND.STATE:
            return self.taint_manager.get_state_tag(u.node_id)
        elif u.node_type == SFG_NODE_KIND.STMT:
            u_tag = 0
            for pred in self.sfg.predecessors(u):
                edge_data = self.sfg.get_edge_data(pred, u)
                if edge_data:
                    for data in edge_data.values():
                        if data.edge_type == SFG_EDGE_KIND.SYMBOL_IS_USED:
                            u_tag |= self.taint_manager.get_symbol_node_tag(pred)
            return u_tag
        return 0

    def _enqueue(self, worklist, in_worklist, node):
        """将 node 放入 worklist（去重）。"""
        if node in in_worklist:
            return
        worklist.append(node)
        in_worklist.add(node)

    def _record_parent(self, child, parent):
        parents = getattr(self, "_taint_parents", None)
        src = getattr(self, "_taint_source", None)
        if (
            parents is not None
            and child != parent
            and child != src
            and child not in parents
            and (src is None or parent == src or parent in parents)
        ):
            parents[child] = parent

    def _taint_symbol_node(self, node, tag, parent, worklist, in_worklist, full=False):
        key = TaintEnv.symbol_node_key(node)
        if key in self._sanitized_symbol_keys or getattr(node, "context_id", -1) in self._sanitized_stmt_ids:
            return False
        cur = self.taint_manager.get_symbol_node_tag(node)
        new_tag = cur | tag
        full_syms = getattr(self, "_full_tainted_symbols", None)
        newly_full = bool(full and full_syms is not None and key not in full_syms)
        if new_tag != cur or newly_full:
            self.taint_manager.set_symbol_node_tag(node, new_tag)
            if newly_full:
                full_syms.add(key)
            if parent is not None:
                self._record_parent(node, parent)
            self._enqueue(worklist, in_worklist, node)
            return True
        return False

    def _taint_state_node(self, node, tag, parent, worklist, in_worklist, full=False):
        if getattr(node, "context_id", -1) in self._sanitized_stmt_ids:
            return False
        cur = self.taint_manager.get_state_tag(node.node_id)
        new_tag = cur | tag
        full_states = getattr(self, "_full_tainted_states", None)
        newly_full = bool(full and full_states is not None and node.node_id not in full_states)
        if new_tag != cur or newly_full:
            self.taint_manager.set_states_tag([node.node_id], new_tag)
            if newly_full:
                full_states.add(node.node_id)
            if parent is not None:
                self._record_parent(node, parent)
            self._enqueue(worklist, in_worklist, node)
            return True
        return False

    def _init_source_contamination(self, source, tag, worklist, in_worklist):
        """对初始 source 节点进行污染标记"""
        if source.node_type == SFG_NODE_KIND.SYMBOL:
            self._taint_symbol_node(source, tag, None, worklist, in_worklist, full=True)
            # 污染变量对应的初始状态
            for v in self.sfg.successors(source):
                edge_data = self.sfg.get_edge_data(source, v)
                if edge_data:
                    for data in edge_data.values():
                        if data.edge_type == SFG_EDGE_KIND.SYMBOL_STATE:
                            self._taint_state_node(v, tag, source, worklist, in_worklist, full=True)
        elif source.node_type == SFG_NODE_KIND.STATE:
            self._taint_state_node(source, tag, None, worklist, in_worklist, full=True)
        elif source.node_type == SFG_NODE_KIND.STMT:
            self._enqueue(worklist, in_worklist, source)

    def _node_family(self, node):
        """按节点语义聚合关联实例：
        - STATE 按 state_id 聚合（兼容带/不带 context_id 的双实例）；
        - SYMBOL 按 (def_stmt_id, symbol_id) 聚合，避免跨重赋值串染，同时桥接
          同一次定义后未被重新定义覆盖的无定义占位节点（如 JS const 的 decl 节点）。
        """
        node_id = getattr(node, "node_id", None)
        if node_id is None or node_id < 0:
            return [node]
        if node.node_type == SFG_NODE_KIND.STATE:
            family = self._state_id_index.get(node_id)
            return family if family else [node]
        if node.node_type == SFG_NODE_KIND.SYMBOL:
            result = list(self._symbol_def_index.get((node.def_stmt_id, node_id)) or [node])
            undef_nodes = self._symbol_undef_index.get(node_id)
            if undef_nodes:
                def_sids = self._symbol_def_stmt_ids.get(node_id, ())
                src_sid = node.def_stmt_id
                for w in undef_nodes:
                    w_sid = w.def_stmt_id
                    if w_sid == src_sid or w_sid <= src_sid:
                        continue
                    if any(src_sid < d <= w_sid for d in def_sids):
                        continue
                    result.append(w)
            return result
        return [node]

    def _propagate_from_symbol(self, u, u_tag, worklist, in_worklist):
        """处理从 SYMBOL 节点向下的传播"""
        full_syms = getattr(self, "_full_tainted_symbols", None)
        u_is_full = True if full_syms is None else (TaintEnv.symbol_node_key(u) in full_syms)
        for instance in self._node_family(u):
            if instance != u:
                self._record_parent(instance, u)
                cur_i = self.taint_manager.get_symbol_node_tag(instance)
                new_i = cur_i | u_tag
                key_i = TaintEnv.symbol_node_key(instance)
                newly_full_i = bool(u_is_full and full_syms is not None and key_i not in full_syms)
                if new_i != cur_i or newly_full_i:
                    self.taint_manager.set_symbol_node_tag(instance, new_i)
                    if newly_full_i:
                        full_syms.add(key_i)
            for v in self.sfg.successors(instance):
                edge_data = self.sfg.get_edge_data(instance, v)
                if edge_data:
                    for data in edge_data.values():
                        etype = data.edge_type
                        # 传播到状态或使用该变量的语句（保留整对象/部分污染标记，避免串染兄弟字段）
                        if etype == SFG_EDGE_KIND.SYMBOL_STATE:
                            self._taint_state_node(v, u_tag, instance, worklist, in_worklist, full=u_is_full)
                        elif etype == SFG_EDGE_KIND.SYMBOL_IS_USED:
                            # STMT 的 tag 来自其 use 的 SYMBOL；当 SYMBOL 的 tag 发生变化时，重新处理该 STMT。
                            self._record_parent(v, instance)
                            self._enqueue(worklist, in_worklist, v)
                        elif etype in (SFG_EDGE_KIND.SYMBOL_FLOW, SFG_EDGE_KIND.INDIRECT_SYMBOL_FLOW):
                            # SYMBOL -> SYMBOL 的数据流传播
                            if v.node_type != SFG_NODE_KIND.SYMBOL:
                                continue
                            self._taint_symbol_node(v, u_tag, instance, worklist, in_worklist, full=u_is_full)

    def _propagate_from_state(self, u, u_tag, worklist, in_worklist):
        """处理从 STATE 节点向下的传播"""
        full_states = getattr(self, "_full_tainted_states", None)
        u_is_full = True if full_states is None else (u.node_id in full_states)
        # 1. 传播到指向该值的变量及父容器 (逆向回溯；父容器只记部分污染，避免扩散到兄弟字段)
        for v in self.sfg.predecessors(u):
            edge_data = self.sfg.get_edge_data(v, u)
            if edge_data:
                for data in edge_data.values():
                    if data.edge_type == SFG_EDGE_KIND.SYMBOL_STATE and v.node_type == SFG_NODE_KIND.SYMBOL:
                        self._taint_symbol_node(v, u_tag, u, worklist, in_worklist, full=u_is_full)
                    elif data.edge_type == SFG_EDGE_KIND.STATE_INCLUSION and v.node_type == SFG_NODE_KIND.STATE:
                        self._taint_state_node(v, u_tag, u, worklist, in_worklist, full=False)

        # 2. 仅当当前 state 本身是被整对象污染时，才向下传播到其包含的子状态 (inclusion)
        if not u_is_full:
            return
        for instance in self._node_family(u):
            if instance != u:
                self._record_parent(instance, u)
            for v in self.sfg.successors(instance):
                if v.node_type == SFG_NODE_KIND.STATE:
                    edge_data = self.sfg.get_edge_data(instance, v)
                    if edge_data:
                        for data in edge_data.values():
                            if data.edge_type in (SFG_EDGE_KIND.STATE_INCLUSION,
                                                  SFG_EDGE_KIND.INDIRECT_STATE_INCLUSION):
                                self._taint_state_node(v, u_tag, instance, worklist, in_worklist, full=True)

    def _propagate_from_stmt(self, u, u_tag, worklist, in_worklist):
        """处理从 STMT 节点向下的传播"""
        # 根据规则判断语句是否传播污点
        if not self.rule_applier.apply_propagation_rules(u):
            return

        full_syms = getattr(self, "_full_tainted_symbols", None)
        full_used_tag = 0
        recv_is_full = False
        for pred in self.sfg.predecessors(u):
            if pred.node_type != SFG_NODE_KIND.SYMBOL:
                continue
            edge_data = self.sfg.get_edge_data(pred, u)
            if not edge_data:
                continue
            for data in edge_data.values():
                if data is None or data.edge_type != SFG_EDGE_KIND.SYMBOL_IS_USED:
                    continue
                pred_tag = self.taint_manager.get_symbol_node_tag(pred)
                if pred_tag == 0:
                    continue
                pred_full = True if full_syms is None else (TaintEnv.symbol_node_key(pred) in full_syms)
                if pred_full:
                    full_used_tag |= pred_tag
                    if getattr(data, "pos", -1) == 0:
                        recv_is_full = True

        op = getattr(u, "name", None)
        used_state_ids = None
        if op in ("field_read", "array_read"):
            if full_used_tag == 0:
                return
            prop_tag = full_used_tag
            defined_is_full = True
        elif op in ("field_write", "record_write", "array_write", "array_append"):
            prop_tag = u_tag
            defined_is_full = recv_is_full
        elif op == "assign_stmt":
            stmt_obj = getattr(u, "stmt", None)
            has_op = bool(
                stmt_obj is not None
                and (
                    util.is_available(getattr(stmt_obj, "operator", None))
                    or util.is_available(getattr(stmt_obj, "operand2", None))
                )
            )
            prop_tag = u_tag
            defined_is_full = True if has_op else (full_used_tag != 0)
        elif op == "forin_stmt":
            prop_tag = u_tag
            defined_is_full = True
        else:
            prop_tag = u_tag
            if full_used_tag != 0:
                defined_is_full = True
            else:
                defined_is_full = None
                used_state_ids = set()
                for pred in self.sfg.predecessors(u):
                    if pred.node_type != SFG_NODE_KIND.SYMBOL:
                        continue
                    edata = self.sfg.get_edge_data(pred, u)
                    if not edata or not any(d is not None and d.edge_type == SFG_EDGE_KIND.SYMBOL_IS_USED for d in edata.values()):
                        continue
                    for st in self.sfg.successors(pred):
                        if st.node_type != SFG_NODE_KIND.STATE:
                            continue
                        st_edata = self.sfg.get_edge_data(pred, st)
                        if st_edata and any(d is not None and d.edge_type == SFG_EDGE_KIND.SYMBOL_STATE for d in st_edata.values()):
                            used_state_ids.add(st.node_id)

        processed = getattr(self, "_processed_nodes", None)
        for v in self.sfg.successors(u):
            edge_data = self.sfg.get_edge_data(u, v)
            if edge_data:
                for data in edge_data.values():
                    # 传播到该语句定义的变量
                    if data.edge_type == SFG_EDGE_KIND.SYMBOL_IS_DEFINED:
                        v_full = defined_is_full
                        if v_full is None:
                            v_state_ids = set()
                            for st in self.sfg.successors(v):
                                if st.node_type != SFG_NODE_KIND.STATE:
                                    continue
                                st_edata = self.sfg.get_edge_data(v, st)
                                if st_edata and any(d is not None and d.edge_type == SFG_EDGE_KIND.SYMBOL_STATE for d in st_edata.values()):
                                    v_state_ids.add(st.node_id)
                            v_full = not bool(used_state_ids and (used_state_ids & v_state_ids))
                        changed = self._taint_symbol_node(v, prop_tag, u, worklist, in_worklist, full=v_full)
                        if not changed and processed is not None and v not in processed:
                            self._record_parent(v, u)
                            self._enqueue(worklist, in_worklist, v)
        # object_call_stmt: target = receiver.name(args)
        # 当 args 携带污点时，仅对未解析的外部对象调用传播到非 self/cls 的 receiver（避免串染整个 self 对象）。
        if op == "object_call_stmt" and u.def_stmt_id not in self._resolved_call_stmt_ids:
            for pred in self.sfg.predecessors(u):
                edge_data = self.sfg.get_edge_data(pred, u)
                if not edge_data:
                    continue
                for data in edge_data.values():
                    if not data or data.edge_type != SFG_EDGE_KIND.SYMBOL_IS_USED:
                        continue
                    if getattr(data, "pos", -1) != 0:
                        continue
                    if pred.node_type != SFG_NODE_KIND.SYMBOL:
                        continue
                    if str(getattr(pred, "name", "") or "") in _AUTO_SKIP_PARAMS:
                        break
                    changed = self._taint_symbol_node(pred, u_tag, u, worklist, in_worklist, full=False)
                    if not changed and processed is not None and pred not in processed:
                        self._record_parent(pred, u)
                        self._enqueue(worklist, in_worklist, pred)
                    break


    def propagate_taint(self, source):
        """
        从给定的 source 开始在 SFG 中传播污点。
        返回为该 source 分配的位标记 (tag)。
        """
        tag_info = Rule(name=f"Source_{source.def_stmt_id}", operation="source_propagation", rule_id=id(source))
        tag = self.taint_manager.add_and_update_tag_bv(tag_info, 0)

        worklist = deque()
        in_worklist = set()
        # 记录本轮传播中“已经实际出队并处理过”的节点。
        # 用于修复：某些节点在进入传播前已带有目标 tag，但从未入队，导致其后继语句永远不被处理。
        self._processed_nodes = set()
        self._taint_source = source
        self._taint_parents = {}
        self._full_tainted_states = set()
        self._full_tainted_symbols = set()
        self._ensure_node_id_index()
        self._init_source_contamination(source, tag, worklist, in_worklist)

        # BFS 传播
        while worklist:
            u = worklist.popleft()
            in_worklist.discard(u)
            self._processed_nodes.add(u)
            # 给每个“实际处理过”的节点打标（用于导出 SFG 时染色）
            try:
                self.taint_manager.mark_processed_node(u)
            except Exception:
                pass
            u_tag = self._get_node_tag(u)

            if u_tag == 0:
                continue

            if u.node_type == SFG_NODE_KIND.SYMBOL:
                self._propagate_from_symbol(u, u_tag, worklist, in_worklist)
            elif u.node_type == SFG_NODE_KIND.STATE:
                self._propagate_from_state(u, u_tag, worklist, in_worklist)
            elif u.node_type == SFG_NODE_KIND.STMT:
                self._propagate_from_stmt(u, u_tag, worklist, in_worklist)
        # 清理本轮处理集，保留 _taint_parents 供随后 reconstruct_define_use_path 回溯真实见证路径
        self._processed_nodes = set()
        self._full_tainted_states = set()
        self._full_tainted_symbols = set()
        return tag

    def propagate_taint_batch(self, sources):
        """Sound monotone multi-source reachability pre-filter using distinct bitmasks (1 << idx)."""
        worklist = deque()
        in_worklist = set()
        self._processed_nodes = set()
        self._taint_source = None
        self._taint_parents = None
        self._full_tainted_states = set()
        self._full_tainted_symbols = set()
        self._ensure_node_id_index()
        for idx, source in enumerate(sources):
            self._init_source_contamination(source, 1 << idx, worklist, in_worklist)

        while worklist:
            u = worklist.popleft()
            in_worklist.discard(u)
            self._processed_nodes.add(u)
            u_tag = self._get_node_tag(u)
            if u_tag == 0:
                continue
            if u.node_type == SFG_NODE_KIND.SYMBOL:
                self._propagate_from_symbol(u, u_tag, worklist, in_worklist)
            elif u.node_type == SFG_NODE_KIND.STATE:
                self._propagate_from_state(u, u_tag, worklist, in_worklist)
            elif u.node_type == SFG_NODE_KIND.STMT:
                self._propagate_from_stmt(u, u_tag, worklist, in_worklist)
        self._processed_nodes = set()
        self._full_tainted_states = set()
        self._full_tainted_symbols = set()

    def _trace_parents_path(self, source, sink):
        parents = getattr(self, "_taint_parents", None)
        if not parents:
            return None

        def _walk_to_source(start_node):
            chain = []
            seen = set()
            cur = start_node
            while cur is not None and cur not in seen:
                seen.add(cur)
                chain.append(cur)
                if cur == source:
                    break
                cur = parents.get(cur)
            if not chain or chain[-1] != source:
                return None
            chain.reverse()
            stmts = []
            for node in chain:
                if node.node_type == SFG_NODE_KIND.STMT and (not stmts or stmts[-1] != node):
                    stmts.append(node)
            if source.node_type == SFG_NODE_KIND.STMT and (not stmts or stmts[0] != source):
                stmts.insert(0, source)
            if sink.node_type == SFG_NODE_KIND.STMT and (not stmts or stmts[-1] != sink):
                stmts.append(sink)
            return stmts

        tried = set()

        def _try(node):
            if node in tried:
                return None
            tried.add(node)
            if node == source or node in parents:
                return _walk_to_source(node)
            return None

        res = _try(sink)
        if res is not None:
            return res

        if sink.node_type == SFG_NODE_KIND.STMT:
            for pred in self.sfg.predecessors(sink):
                edge_data = self.sfg.get_edge_data(pred, sink)
                if not edge_data or not any(d.edge_type == SFG_EDGE_KIND.SYMBOL_IS_USED for d in edge_data.values()):
                    continue
                res = _try(pred)
                if res is not None:
                    return res
                for fam in self._node_family(pred):
                    res = _try(fam)
                    if res is not None:
                        return res

            state_queue = deque()
            state_visited = set()
            for pred in self.sfg.predecessors(sink):
                edge_data = self.sfg.get_edge_data(pred, sink)
                if not edge_data or not any(d.edge_type == SFG_EDGE_KIND.SYMBOL_IS_USED for d in edge_data.values()):
                    continue
                for sym_inst in self._node_family(pred):
                    for st in self.sfg.successors(sym_inst):
                        if st.node_type != SFG_NODE_KIND.STATE or st in state_visited:
                            continue
                        st_edata = self.sfg.get_edge_data(sym_inst, st)
                        if st_edata and any(d is not None and d.edge_type == SFG_EDGE_KIND.SYMBOL_STATE for d in st_edata.values()):
                            state_visited.add(st)
                            state_queue.append(st)
            state_candidates = []
            while state_queue:
                st = state_queue.popleft()
                for cand in self._node_family(st):
                    if cand == source or cand in parents:
                        state_candidates.append(cand)
                for next_st in self.sfg.successors(st):
                    if next_st.node_type != SFG_NODE_KIND.STATE or next_st in state_visited:
                        continue
                    s_edata = self.sfg.get_edge_data(st, next_st)
                    if s_edata and any(
                        d is not None and d.edge_type in (SFG_EDGE_KIND.STATE_INCLUSION, SFG_EDGE_KIND.INDIRECT_STATE_INCLUSION)
                        for d in s_edata.values()
                    ):
                        state_visited.add(next_st)
                        state_queue.append(next_st)
            earlier = [c for c in state_candidates if getattr(c, "def_stmt_id", -1) <= sink.def_stmt_id]
            later = [c for c in state_candidates if getattr(c, "def_stmt_id", -1) > sink.def_stmt_id]
            for cand in earlier + later:
                res = _try(cand)
                if res is not None:
                    return res

        return None

    def reconstruct_define_use_path(self, source, sink):
        """
        优先依据传播期间记录的真实父节点映射回溯污点见证路径；
        若未执行 propagate_taint，则回退为前向可达搜索。不可达时返回 None，严禁伪造路径。
        """
        final_path = self._trace_parents_path(source, sink)
        if final_path is None:
            if getattr(self, "_taint_parents", None):
                return None
            visited = {source}
            init_path = [source] if source.node_type == SFG_NODE_KIND.STMT else []
            stack = [(source, init_path)]
            while stack:
                u, path_stmts = stack.pop()
                if u == sink:
                    final_path = path_stmts
                    break
                for v in reversed(list(self.sfg.successors(u))):
                    if v in visited:
                        continue
                    visited.add(v)
                    if v.node_type == SFG_NODE_KIND.STMT and (not path_stmts or path_stmts[-1] != v):
                        next_path = path_stmts + [v]
                    else:
                        next_path = path_stmts
                    stack.append((v, next_path))
            if final_path is None:
                return None

        flow = Flow()
        flow.source_stmt_id = source.def_stmt_id
        flow.sink_stmt_id = sink.def_stmt_id
        flow.parent_to_sink = final_path
        return flow


class TaintRuleApplier:
    def __init__(self, taint_analysis):
        self.taint_analysis = taint_analysis
        self.loader = taint_analysis.loader
        self.sfg = taint_analysis.sfg
        self.rule_manager = taint_analysis.rule_manager
        self._code_rule_index_cache = {}
        self._sink_name_index_cache = None
        self._unset_rules_cache = None
        self._src_lines_cache = {}

    def _get_unset_rules(self):
        props = self.rule_manager.all_propagations
        key = len(props)
        if self._unset_rules_cache is not None and self._unset_rules_cache[0] == key:
            return self._unset_rules_cache[1]
        unset_rules = [r for r in props if r.unset]
        self._unset_rules_cache = (key, unset_rules)
        return unset_rules

    def _get_sink_name_index(self):
        key = len(self.rule_manager.all_sinks)
        if self._sink_name_index_cache is not None and self._sink_name_index_cache[0] == key:
            return self._sink_name_index_cache[1]
        by_op = {}
        for rule in self.rule_manager.all_sinks:
            op = rule.operation
            if op in ("object_call_stmt", "object_call", None):
                bucket_op = "object_call_stmt"
            else:
                bucket_op = op
            name = rule.name
            if not name:
                by_op.setdefault((bucket_op, None), []).append(rule)
            else:
                by_op.setdefault((bucket_op, name), []).append(rule)
        self._sink_name_index_cache = (key, by_op)
        return by_op

    def _get_source_line(self, stmt_id):
        unit_path, _ = self._get_unit_path_and_name(stmt_id)
        if not unit_path:
            return ""
        stmt = self.loader.get_stmt_gir(stmt_id)
        row = getattr(stmt, "start_row", None) if stmt is not None else None
        if row is None or not isinstance(row, (int, float)) or not math.isfinite(row) or row < 0:
            return ""
        lines = self._src_lines_cache.get(unit_path)
        if lines is None:
            try:
                if os.path.isfile(unit_path):
                    with open(unit_path, "r", encoding="utf-8", errors="replace") as fh:
                        lines = fh.read().splitlines()
                else:
                    lines = []
            except OSError:
                lines = []
            self._src_lines_cache[unit_path] = lines
        target_ln = int(row) + 1
        return lines[target_ln - 1].strip() if 1 <= target_ln <= len(lines) else ""

    @staticmethod
    def _parse_arg_pos(norm_target):
        if isinstance(norm_target, str) and norm_target.startswith("%arg") and norm_target[4:].isdigit():
            return int(norm_target[4:]) + 1
        if norm_target in ("%receiver", "%target"):
            return 0
        return -1

    def _receiver_excluded(self, node, rule):
        excluded = {str(r).strip().lower() for r in (getattr(rule, "exclude_receivers", None) or ()) if str(r).strip()}
        if not excluded:
            return False
        stmt = node.stmt
        recv = str(getattr(stmt, "receiver", "") or "").strip()
        if recv and recv.split(".")[0].lower() in excluded:
            return True
        if recv.lower() in excluded:
            return True
        _, recv_states = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
        for st in (recv_states or ()):
            ap = util.access_path_formatter(st.access_path) if getattr(st, "access_path", None) else ""
            if ap:
                ap_low = ap.lower()
                if ap_low in excluded or ap_low.split(".")[0] in excluded or ap_low.split(".")[-1] in excluded:
                    return True
            def_stmt = self.loader.get_stmt_gir(st.def_stmt_id) if getattr(st, "def_stmt_id", -1) > 0 else None
            if def_stmt is not None:
                dtype = str(getattr(def_stmt, "data_type", "") or "").strip().lower()
                dname = str(getattr(def_stmt, "name", "") or "").strip().lower()
                if dtype in excluded or dname in excluded:
                    return True
        return False

    @staticmethod
    def _looks_dynamic_arg_expr(arg_text):
        if not arg_text:
            return True
        txt = arg_text.strip()
        # Reject template strings / interpolation / concatenation / formatting
        if any(tok in txt for tok in ("${", "f\"", "f'", ".format(", ".Format", "Sprintf", "Concat", " + ", "+=", "%s", "%(", "%v")):
            if re.search(r"""['"][^'"]*%[sv][^'"]*['"]\s*%""", txt) or ("f\"" in txt) or ("f'" in txt) or ("${" in txt) or (".format(" in txt) or ("Sprintf" in txt) or (" + " in txt):
                return True
        # Plain single- or double-quoted or backtick literal without inner quotes, concat, or interpolation
        if len(txt) >= 2 and txt[0] in ("'", '"', "`") and txt[-1] == txt[0]:
            inner = txt[1:-1]
            if re.search(rf"""(?<!\\){re.escape(txt[0])}""", inner):
                return True
            if txt[0] == "`" and "${" in inner:
                return True
            if txt[0] == '"' and (re.search(r"""(?<!\\)\$[A-Za-z_]""", inner) or "#{" in inner):
                return True
            return False
        return True

    def _is_arg_pure_constant(self, node, norm_target):
        if node.node_type != SFG_NODE_KIND.STMT:
            return False
        target_pos = self._parse_arg_pos(norm_target)
        if target_pos < 0:
            return False
        operation = node.name
        arg_syms = []
        for pred in self.sfg.predecessors(node):
            if pred.node_type != SFG_NODE_KIND.SYMBOL:
                continue
            edge_data = self.sfg.get_edge_data(pred, node)
            if not edge_data:
                continue
            for data in edge_data.values():
                if data is None or data.edge_type != SFG_EDGE_KIND.SYMBOL_IS_USED:
                    continue
                weight_pos = data.pos
                if operation == "object_call_stmt" and target_pos != 0:
                    weight_pos -= 1
                if weight_pos == target_pos:
                    arg_syms.append(pred)
        # Verify SFG defining statements / GIR literalness for each reaching symbol
        const_ok = bool(arg_syms)
        for sym in arg_syms:
            if self.taint_analysis.taint_manager is not None and self.taint_analysis.get_symbol_with_states_tag(sym) != 0:
                return False
            def_stmts = [
                p for p in self.sfg.predecessors(sym)
                if p.node_type == SFG_NODE_KIND.STMT
            ]
            if not def_stmts:
                # Inline literal symbols (e.g. quoted strings or %string/%int constants)
                sname = str(getattr(sym, "name", "") or "").strip()
                if not (len(sname) >= 2 and sname[0] in ("'", '"', "`") and sname[-1] == sname[0]):
                    const_ok = False
                continue
            for ds in def_stmts:
                d_op = str(getattr(ds, "name", "") or "")
                d_gir = getattr(ds, "stmt", None)
                if d_op == "assign_stmt" and d_gir is not None:
                    has_binop = util.is_available(getattr(d_gir, "operator", None)) or util.is_available(getattr(d_gir, "operand2", None))
                    op1 = str(getattr(d_gir, "operand1", "") or "").strip()
                    is_lit = bool(
                        op1
                        and (
                            (len(op1) >= 2 and op1[0] in ("'", '"', "`") and op1[-1] == op1[0] and not (op1[0] == "`" and "${" in op1))
                            or op1.lower() in ("true", "false", "null", "none")
                            or re.fullmatch(r"-?\d+(?:\.\d+)?", op1)
                        )
                    )
                    if has_binop or not is_lit:
                        const_ok = False
                else:
                    const_ok = False
        if const_ok:
            # Double-check source line to ensure a Go raw/SQL call isn't concatenating or formatting in-place
            line = self._get_source_line(node.def_stmt_id)
            if line and re.search(r"""\b(?:fmt\.Sprintf|Sprintf|format\s*\(|f["']|\$\{)""", line):
                return False
            if line and re.search(r"""["'`][^"'`]*["'`]\s*\+|\+\s*["'`]""", line):
                return False
            return True
        # Fallback: check source line literal when GIR wraps a literal in a temporary variable on the same call line
        line = self._get_source_line(node.def_stmt_id)
        if not line:
            return False
        arg_idx = int(norm_target[4:]) if isinstance(norm_target, str) and norm_target.startswith("%arg") and norm_target[4:].isdigit() else -1
        if arg_idx < 0:
            return False
        m_call = re.search(r"""\((.*)\)""", line)
        if not m_call:
            return False
        raw_args = []
        buf, depth, quote = [], 0, ""
        for ch in m_call.group(1):
            if quote:
                buf.append(ch)
                if ch == quote and (len(buf) < 2 or buf[-2] != "\\"):
                    quote = ""
            elif ch in ("'", '"', "`"):
                quote = ch
                buf.append(ch)
            elif ch in ("(", "[", "{"):
                depth += 1
                buf.append(ch)
            elif ch in (")", "]", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                raw_args.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        if buf:
            raw_args.append("".join(buf).strip())
        if arg_idx < len(raw_args):
            if not self._looks_dynamic_arg_expr(raw_args[arg_idx]):
                return True
        return False

    def _has_safe_flag(self, node, rule):
        flags = list(getattr(rule, "safe_flags", None) or ())
        if not flags:
            return False
        line = self._get_source_line(node.def_stmt_id)
        if not line:
            return False
        for flag in flags:
            if flag == "shell=False":
                # Safe only when shell=True is absent and command is not an explicit shell/interpreter wrapper (-c/-e)
                if re.search(r"""\bshell\s*=\s*True\b""", line):
                    continue
                if _SHELL_INTERP_EXEC_RE.search(line):
                    continue
                if re.search(r"""\bshell\s*=\s*False\b""", line):
                    return True
                if re.search(r"""\(\s*\[['"][^'"]+['"][^\]]*\]\s*\)""", line):
                    return True
            elif flag == "O_NOFOLLOW":
                # O_NOFOLLOW mitigates symlink following (CWE-59), not arbitrary '../' traversal
                # when the path itself is tainted; guard_analysis marks it as a guard on sink scans.
                continue
            elif re.search(rf"""\b{re.escape(str(flag))}\b""", line):
                return True
        return False

    def _unit_has_db_context(self, stmt_id):
        unit_path, _unit_name = self._get_unit_path_and_name(stmt_id)
        if not unit_path:
            return False
        cache = getattr(self, "_unit_db_context_cache", None)
        if cache is None:
            cache = {}
            self._unit_db_context_cache = cache
        if unit_path not in cache:
            try:
                with open(unit_path, "r", encoding="utf-8", errors="replace") as fh:
                    cache[unit_path] = bool(_DB_CONTEXT_RE.search(fh.read()))
            except OSError:
                cache[unit_path] = False
        return cache[unit_path]

    def _is_sink_rule_suppressed(self, node, rule):
        if self._receiver_excluded(node, rule):
            return True
        if self._has_safe_flag(node, rule):
            return True
        rule_name = str(getattr(rule, "name", "") or "")
        if getattr(rule, "vuln_type", "") == "sql_injection" and rule_name.startswith("%anyname."):
            short = rule_name.split(".", 1)[1]
            if short in _AMBIGUOUS_SQL_METHODS:
                stmt = node.stmt
                recv = str(getattr(stmt, "receiver", "") or "").strip()
                line = (self._get_source_line(node.def_stmt_id) or "") if hasattr(self.loader, "get_stmt_gir") else ""
                self_call = bool(line and re.search(rf"\bself\.{re.escape(short)}\s*\(", line))
                is_db_recv = bool(
                    recv and recv not in ("self", "cls", "this", "%this")
                    and not recv.startswith("%") and _DB_RECEIVER_RE.search(recv)
                )
                ctx_ok = bool(
                    self._unit_has_db_context(node.def_stmt_id) and not self_call and (
                        not recv or recv.startswith("%") or _DB_RECEIVER_RE.search(recv)
                        or _SQL_FRAGMENT_RE.search(line)
                    )
                )
                if not is_db_recv and not ctx_ok:
                    return True
        const_args = list(getattr(rule, "safe_if_const_args", None) or ())
        if const_args and all(self._is_arg_pure_constant(node, a) for a in const_args):
            if getattr(rule, "vuln_type", "") == "command_injection":
                line = self._get_source_line(node.def_stmt_id)
                if line and (
                    re.search(r"""\bshell\s*[:=]\s*[Tt]rue\b""", line)
                    or re.search(
                        r"""['"](?:(?:/[^\s'"]*/)?(?:sh|bash|dash|zsh|ksh|python3?|perl|ruby|node)|cmd(?:\.exe)?|powershell|pwsh)['"]""",
                        line,
                    )
                ):
                    return False
            return True
        return False
    def _get_unit_path_and_name(self, stmt_id):
        unit_id = self.loader.convert_stmt_id_to_unit_id(stmt_id)
        unit_info = self.loader.convert_module_id_to_module_info(unit_id)
        unit_path = getattr(unit_info, "original_path", None) if unit_info is not None else None
        if not isinstance(unit_path, str) or not unit_path:
            return None, None
        return unit_path, os.path.basename(unit_path)

    def _get_unit_lang(self, stmt_id):
        fn = getattr(self.loader, "convert_unit_id_to_lang_name", None)
        if fn is None:
            return None
        unit_id = self.loader.convert_stmt_id_to_unit_id(stmt_id)
        if unit_id is None or unit_id < 0:
            return None
        return fn(unit_id)

    @staticmethod
    def _safe_line_num(node):
        raw = getattr(node, "line_no", None)
        if raw is None or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            return None
        return int(raw) + 1

    @staticmethod
    def _rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
        if rule.lang and rule.lang != config.ANY_LANG and lang and rule.lang != lang:
            return False
        if rule.unit_path and (not unit_path or rule.unit_path != unit_path):
            return False
        if rule.unit_name and (not unit_name or rule.unit_name != unit_name):
            return False
        if rule.line_num and (line_num is None or rule.line_num != line_num):
            return False
        return True

    def _match_sanitizer_rule(self, node, rule):
        stmt = node.stmt
        operation = node.name
        rule_op = rule.operation
        if rule_op == "object_call":
            rule_op = "object_call_stmt"
        if rule_op != operation:
            return False
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)
        if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
            return False
        if operation == "call_stmt":
            if not rule.name:
                return False
            _, method_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
            if method_state_nodes and any(self.check_method_name(rule.name, st) for st in method_state_nodes):
                return True
            return getattr(stmt, "name", None) == rule.name
        if operation == "object_call_stmt":
            if not rule.name:
                return False
            _, method_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
            names = []
            stmt_name = getattr(stmt, "name", None)
            if method_state_nodes and util.is_available(stmt_name):
                for st in method_state_nodes:
                    names.append(util.access_path_formatter(st.access_path) + "." + str(stmt_name))
            recv = getattr(stmt, "receiver", None)
            if util.is_available(recv) and util.is_available(stmt_name):
                names.append(str(recv) + "." + str(stmt_name))
            if util.is_available(stmt_name):
                names.append(str(stmt_name))
            return rule.name in names
        if operation == "field_read":
            if hasattr(stmt, "field") and rule.field and stmt.field in rule.field:
                return True
            if rule.target:
                _, state_nodes = self.taint_analysis.get_stmt_define_symbol_and_states_node(node)
                if state_nodes and any(util.access_path_formatter(st.access_path) == rule.target for st in state_nodes):
                    return True
            return False
        return operation == "assign_stmt" and not rule.name

    def apply_parameter_source_rules(self, node):
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "parameter_decl":
            return False
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False
        stmt = node.stmt
        lang = self._get_unit_lang(node.def_stmt_id)
        line_num = int(stmt.start_row + 1) if (stmt is not None and not util.isna(stmt.start_row)) else None
        succs = list(util.graph_successors(self.sfg, node))
        if not succs:
            return False
        parameter_symbol = succs[0]
        for rule in self.rule_manager.all_sources:
            if rule.operation != "parameter_decl":
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue
            if rule.name == parameter_symbol.name:
                return True
        return False

    def apply_field_read_source_rules(self, node):
        # 找到类型为 symbol 的父节点，以及该 symbol 节点的类型为 state 的子节点
        symbol_node, state_nodes = self.taint_analysis.get_stmt_define_symbol_and_states_node(node)
        if not symbol_node or not state_nodes:
            return False
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)

        for rule in self.rule_manager.all_sources:
            if rule.operation != "field_read":
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue

            for state_node in state_nodes:
                # 格式化访问路径
                access_path = util.access_path_formatter(state_node.access_path)
                if access_path in [rule.name, rule.target]:
                    return True

        return False

    def apply_array_read_source_rules(self, node):
        symbol_node, state_nodes = self.taint_analysis.get_stmt_define_symbol_and_states_node(node)
        if not symbol_node:
            return False
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)

        candidates = set()
        arr_name = getattr(node.stmt, "array", None)
        if isinstance(arr_name, str) and arr_name:
            candidates.add(arr_name)
        array_sym_node, array_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
        if array_sym_node is not None and getattr(array_sym_node, "name", None):
            candidates.add(array_sym_node.name)
        for st in (array_state_nodes or ()):
            formatted = util.access_path_formatter(st.access_path)
            if formatted:
                candidates.add(formatted)
        for st in (state_nodes or ()):
            formatted = util.access_path_formatter(st.access_path)
            if formatted:
                candidates.add(formatted)
        if not candidates:
            return False

        for rule in self.rule_manager.all_sources:
            if rule.operation != "array_read":
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue
            if rule.name in candidates or (rule.target and rule.target in candidates):
                return True
        return False

    def apply_call_stmt_source_rules(self, node):
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "call_stmt":
            return False
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)
        method_symbol_node, method_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
        defined_symbol_node, defined_state_nodes = self.taint_analysis.get_stmt_define_symbol_and_states_node(node)
        if not method_symbol_node or not defined_symbol_node:
            return False

        for rule in self.rule_manager.all_sources:
            if rule.operation != "call_stmt":
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue
            name = rule.name
            for state_node in method_state_nodes:
                state_access_path = state_node.access_path
                if isinstance(state_access_path, str):
                    continue
                access_path = util.access_path_formatter(state_access_path)

                if len(access_path) == 0:
                    access_path = method_symbol_node.name
                if access_path == name:
                    return True

        return False

    def apply_object_call_stmt_source_rules(self, node):
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "object_call_stmt":
            return False
        stmt = node.stmt
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)
        method_symbol_node, method_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos = 0)
        names = []
        if method_state_nodes and len(method_state_nodes) > 0:
            for state in method_state_nodes:
                if util.is_available(stmt.name):
                    names.append(util.access_path_formatter(state.access_path) + '.' + str(stmt.name))
        if util.is_available(stmt.receiver) and util.is_available(stmt.name):
            names.append(str(stmt.receiver) + '.' + str(stmt.name))
        for rule in self.rule_manager.all_sources:
            if rule.operation not in ("object_call_stmt", "object_call", None):
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue
            if rule.name in names:
                return True
        return False

    def _object_call_candidate_names(self, node, *, include_bare_name: bool = False) -> set:
        stmt = node.stmt
        names = set()
        if not util.is_available(stmt.name):
            return names
        stmt_name = str(stmt.name)
        _, method_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
        if method_state_nodes:
            for state in method_state_nodes:
                names.add(util.access_path_formatter(state.access_path) + "." + stmt_name)
        if util.is_available(stmt.receiver):
            names.add(str(stmt.receiver) + "." + stmt_name)
        names.add("%anyname." + stmt_name)
        if include_bare_name or stmt_name == "__init__":
            names.add(stmt_name)
        return names

    def should_apply_object_call_stmt_sink_rules(self, node):
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "object_call_stmt":
            return False
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)
        names = self._object_call_candidate_names(node, include_bare_name=False)
        sink_idx = self._get_sink_name_index()
        candidates = list(sink_idx.get(("object_call_stmt", None), ()))
        for cand_name in names:
            rules = sink_idx.get(("object_call_stmt", cand_name))
            if rules:
                candidates.extend(rules)
        for rule in candidates:
            if self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                if self._is_sink_rule_suppressed(node, rule):
                    continue
                return True
        return False

    def should_apply_new_object_sink_rules(self, node):
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "new_object":
            return False
        stmt = node.stmt
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)
        data_type = util.read_stmt_field(stmt.data_type)

        for rule in self.rule_manager.all_sinks:
            if rule.operation != "new_object":
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue
            if rule.name == data_type:
                return True
        return False

    def should_apply_call_stmt_sink_rules(self, node):
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "call_stmt":
            return False
        method_symbol_node, method_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)
        stmt_name = getattr(node.stmt, "name", None)
        for rule in self.rule_manager.all_sinks:
            if rule.operation != "call_stmt":
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue
            if not method_state_nodes:
                if rule.name == stmt_name:
                    if not self._is_sink_rule_suppressed(node, rule):
                        return True
                continue
            for state_node in method_state_nodes:
                # 检查函数名是否符合规则
                if self.check_method_name(rule.name, state_node):
                    if not self._is_sink_rule_suppressed(node, rule):
                        return True
                    break

        return False
    def _get_code_rule_index(self, rules):
        key = (id(rules), len(rules), id(rules[0]) if rules else 0, id(rules[-1]) if rules else 0)
        cached = self._code_rule_index_cache.get(key)
        if cached is not None:
            return cached

        by_path_map = {}
        global_map = {}
        for rule in rules:
            sym = rule.symbol_name
            line_num = rule.line_num
            if not sym or line_num is None:
                continue
            target = global_map if not rule.unit_path else by_path_map.setdefault(rule.unit_path, {})
            syms = target.get(line_num)
            if syms is None:
                target[line_num] = [sym]
            elif sym not in syms:
                syms.append(sym)

        by_unit_path = tuple(
            (rule_path, {ln: tuple(syms) for ln, syms in line_map.items()})
            for rule_path, line_map in by_path_map.items()
        )
        global_by_line = {ln: tuple(syms) for ln, syms in global_map.items()}
        entry = (by_unit_path, global_by_line, {})
        self._code_rule_index_cache[key] = entry
        return entry

    def apply_rules_from_code(self, node, rules):
        if node.node_type != SFG_NODE_KIND.STMT or not rules:
            return False
        unit_path, _ = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False

        by_unit_path, global_by_line, unit_cache = self._get_code_rule_index(rules)
        unit_rules = unit_cache.get(unit_path)
        if unit_rules is None:
            merged = {ln: list(syms) for ln, syms in global_by_line.items()}
            for rule_path, line_map in by_unit_path:
                if rule_path in unit_path:
                    for ln, syms in line_map.items():
                        bucket = merged.get(ln)
                        if bucket is None:
                            merged[ln] = list(syms)
                        else:
                            for sym in syms:
                                if sym not in bucket:
                                    bucket.append(sym)
            unit_rules = {ln: tuple(syms) for ln, syms in merged.items()}
            unit_cache[unit_path] = unit_rules

        symbols = unit_rules.get(self._safe_line_num(node))
        return bool(symbols) and any(sym in node.operation for sym in symbols)

    def apply_record_write_sink_rules(self, node):
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "record_write":
            return False
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)

        for rule in self.rule_manager.all_sinks:
            if rule.operation != "record_write":
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue
            if rule.key and rule.key == node.stmt.key:
                return True

        return False

    def apply_field_write_sink_rules(self, node):
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "field_write":
            return False
        unit_path, unit_name = self._get_unit_path_and_name(node.def_stmt_id)
        if not unit_path:
            return False
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(node.def_stmt_id)

        for rule in self.rule_manager.all_sinks:
            if rule.operation != "field_write":
                continue
            if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                continue
            if rule.name and rule.name in node.operation:
                return True

        return False

    def check_method_name(self, rule_name, method_state):
        if not rule_name:
            return False
        state_access_path = method_state.access_path
        if not state_access_path or isinstance(state_access_path, str):
            return False
        rule_name_parts = rule_name.split('.')
        if len(state_access_path) < len(rule_name_parts):
            return False
        # name匹配上
        for i, item in enumerate(reversed(rule_name_parts)):
            if item in (TAG_KEYWORD.ANYNAME, "%anyname"):
                continue
            if item != getattr(state_access_path[-i - 1], "key", None):
                return False
        return True

    def is_sanitizer_stmt(self, node):
        for rule in self._get_unset_rules():
            if self._match_sanitizer_rule(node, rule):
                return True
        return False

    def apply_propagation_rules(self, node):
        stmt_id = node.def_stmt_id
        stmt = node.stmt
        operation = node.name

        # 优先检查清洗（sanitizer / unset）规则，命中则阻断污点传播
        pf = getattr(self.taint_analysis, "path_finder", None)
        prop_count = len(self.rule_manager.all_propagations)
        if (
            pf is not None
            and pf._indexed_sfg_key is not None
            and len(pf._indexed_sfg_key) == 4
            and pf._indexed_sfg_key[3] == prop_count
        ):
            if stmt_id in pf._sanitized_stmt_ids:
                return False
        elif self.is_sanitizer_stmt(node):
            return False

        # 默认认为赋值语句传播污点
        if operation in ["assign_stmt", "call_stmt", "object_call_stmt", "new_object", "forin_stmt", "field_read","field_write", "record_write","record_extend", "array_write", "array_extend", "array_append", "array_read"] :
            return True

        for rule in self.rule_manager.all_propagations:
            if rule.operation != operation:
                continue

            if operation == "field_read":
                # 1. 检查字段名列表 (field: [split, next, ...])
                if hasattr(stmt, 'field') and rule.field:
                    if stmt.field in rule.field:
                        return True
                # 2. 检查特定 target (target: request.query_string)
                symbol_node, state_nodes = self.taint_analysis.get_stmt_define_symbol_and_states_node(node)
                if state_nodes:
                    for state_node in state_nodes:
                        access_path = util.access_path_formatter(state_node.access_path)
                        if access_path == rule.target:
                            return True
                # 3. 简单的 src/dst 规则 (如 src: receiver)
                if not rule.field and not rule.target:
                    return True

            elif operation == "call_stmt":
                # 检查函数名是否符合规则
                method_symbol_node, method_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
                if method_state_nodes:
                    for state_node in method_state_nodes:
                        if self.check_method_name(rule.name, state_node):
                            return True
                # 如果都没有匹配上，但规则确实是 call_stmt 且没有指定 name（较少见），可以返回 True
                if not rule.name:
                    return True

        return False

    def get_sink_tag_by_rules(self, node):
        sink_tag = 0
        vuln_type = None
        if node.node_type != SFG_NODE_KIND.STMT:
            return sink_tag,  vuln_type

        stmt_id = node.def_stmt_id
        stmt = node.stmt
        operation = node.name
        unit_path, unit_name = self._get_unit_path_and_name(stmt_id)
        line_num = self._safe_line_num(node)
        lang = self._get_unit_lang(stmt_id)

        # 1. 寻找匹配的 sink 规则
        matching_rules = []
        if operation == "call_stmt":
            _, method_state_nodes = self.taint_analysis.get_stmt_used_symbol_and_state_by_pos(node, pos=0)
            for rule in self.rule_manager.all_sinks:
                if rule.operation != "call_stmt":
                    continue
                if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                    continue
                if not method_state_nodes:
                    if rule.name == stmt.name:
                        matching_rules.append(rule)
                    continue
                for state_node in method_state_nodes:
                    if self.check_method_name(rule.name, state_node):
                        matching_rules.append(rule)
                        break
        elif operation == "object_call_stmt":
            candidate_names = self._object_call_candidate_names(node, include_bare_name=True)
            for rule in self.rule_manager.all_sinks:
                if rule.operation not in ("object_call_stmt", "object_call", None):
                    continue
                if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                    continue
                if rule.name is not None and rule.name in candidate_names:
                    matching_rules.append(rule)
        elif operation == "new_object":
            data_type = util.read_stmt_field(stmt.data_type)
            for rule in self.rule_manager.all_sinks:
                if rule.operation != "new_object":
                    continue
                if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                    continue
                if rule.name == data_type:
                    matching_rules.append(rule)
        elif operation == "field_write":
            for rule in self.rule_manager.all_sinks:
                if rule.operation != "field_write":
                    continue
                if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                    continue
                if rule.name and rule.name in node.operation:
                    matching_rules.append(rule)
        elif operation == "record_write":
            for rule in self.rule_manager.all_sinks:
                if rule.operation != "record_write":
                    continue
                if not self._rule_matches_scope(rule, unit_path, unit_name, line_num, lang):
                    continue
                if (rule.key and rule.key == stmt.key) or (rule.name and rule.name in node.operation):
                    matching_rules.append(rule)

        # 2. 根据规则检查对应的 symbol 和 state
        for rule in matching_rules:
            if self._is_sink_rule_suppressed(node, rule):
                continue
            if isinstance(rule.target, list) and len(rule.target) == 0:
                continue
            targets = rule.target if isinstance(rule.target, list) and rule.target else [rule.target]
            rule_tag = 0
            for target in targets:
                norm_target = target.strip().lstrip("\\") if isinstance(target, str) else target
                target_pos = -1
                if isinstance(norm_target, str) and norm_target.startswith("%arg") and norm_target[4:].isdigit():
                    target_pos = int(norm_target[4:]) + 1
                elif norm_target in ("%receiver", "%target"):
                    target_pos = 0

                for pred in self.sfg.predecessors(node):
                    edge_data = self.sfg.get_edge_data(pred, node)
                    if not edge_data:
                        continue
                    for data in edge_data.values():
                        if data.edge_type != SFG_EDGE_KIND.SYMBOL_IS_USED:
                            continue

                        weight_pos = data.pos
                        if operation == "object_call_stmt" and target_pos != 0:
                            weight_pos -= 1

                        # 匹配位置或者目标是通配符
                        if (target_pos != -1 and weight_pos == target_pos) or \
                            (norm_target == "%target") or \
                            (not norm_target):
                            rule_tag |= self.taint_analysis.get_symbol_with_states_tag(pred)
            sink_tag |= rule_tag
            if rule_tag != 0 and rule.vuln_type:
                vuln_type = rule.vuln_type

        # 应用代码行号规则（复用路径+行号索引，避免忽略 unit_path/lang 导致跨项目误命中）
        if self.apply_rules_from_code(node, self.rule_manager.all_sinks_from_code):
            for pred in self.sfg.predecessors(node):
                sink_tag |= self.taint_analysis.get_symbol_with_states_tag(pred)
        return sink_tag, vuln_type


def build_sarif_report(flow_json: list[dict]) -> dict:
    rules_by_id = {}
    results = []
    seen_results = set()
    for flow in flow_json:
        rule_id = flow.get("vuln_type") or "TAINT_FLOW"
        source_file = flow.get("source_file_path") or ""
        sink_file = flow.get("sink_file_path") or ""
        source_line = max(1, int(flow.get("source_line") or 1))
        sink_line = max(1, int(flow.get("sink_line") or 1))
        dedup_key = (
            rule_id,
            source_file,
            source_line,
            sink_file,
            sink_line,
            flow.get("source_stmt_id"),
            flow.get("sink_stmt_id"),
        )
        if dedup_key in seen_results:
            continue
        seen_results.add(dedup_key)
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": rule_id},
            }
        thread_locations = []
        for step in flow.get("data_flow") or ():
            step_line = max(1, int(step.get("start_line") or 1))
            thread_locations.append({
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {"uri": step.get("file_path") or sink_file},
                        "region": {"startLine": step_line},
                    },
                    "message": {"text": str(step.get("gir") or "")},
                }
            })
        result = {
            "ruleId": rule_id,
            "level": "error",
            "message": {"text": f"Taint flow from {source_file}:{source_line} to {sink_file}:{sink_line}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": sink_file},
                    "region": {"startLine": sink_line},
                }
            }],
        }
        if thread_locations:
            result["codeFlows"] = [{"threadFlows": [{"locations": thread_locations}]}]
        results.append(result)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "Lian", "rules": list(rules_by_id.values())}},
            "results": results,
        }],
    }


class TaintAnalysis:
    def __init__(self, lian, options):
        self.lian = lian
        self.loader = self.lian.loader
        self.options = options
        self.default_settings = options.default_settings
        self.taint_manager: TaintEnv = None
        self.rule_manager = RuleManager(
            options.default_settings,
            additional_settings=getattr(options, "additional_settings", ""),
        )
        self.current_entry_point = -1
        self.sfg = None
        self.flows = []
        self.flow_json = []
        self.rule_applier = TaintRuleApplier(self)
        self.path_finder = PathFinder(self)

    def _update_sfg(self, sfg):
        self.sfg = sfg
        self.rule_applier.sfg = sfg
        self.path_finder.ta = self
        self.path_finder.invalidate_index()

    def get_stmt_used_symbol_and_state_by_pos(self, node, pos = -1):
        if node.node_type != SFG_NODE_KIND.STMT:
            return None, None
        state_nodes = []
        predecessors = list(util.graph_predecessors(self.sfg, node))
        name_symbol_node = None
        if len(predecessors) == 0:
            return None, None
        for predecessor in predecessors:
            edge = self.sfg.get_edge_data(predecessor, node)

            if edge and edge['weight'].pos == pos:
                name_symbol_node = predecessor
        name_symbol_successors = list(util.graph_successors(self.sfg, name_symbol_node))
        for successor in name_symbol_successors:
            if successor.node_type == SFG_NODE_KIND.STATE:
                state_nodes.append(successor)
        return name_symbol_node, state_nodes

    def get_stmt_define_symbol_and_states_node(self, node):
        if node.node_type != SFG_NODE_KIND.STMT:
            return None, None
        successors = list(util.graph_successors(self.sfg, node))
        define_symbol_node = None
        for successor in successors:
            if successor.node_id == -1 or successor.name == "":
                continue
            edge = self.sfg.get_edge_data(node, successor)
            if edge and edge['weight'].edge_type == SFG_EDGE_KIND.SYMBOL_IS_DEFINED:
                define_symbol_node = successor
        define_symbol_successors = list(util.graph_successors(self.sfg, define_symbol_node))
        define_state_list = []
        for successor in define_symbol_successors:
            edge = self.sfg.get_edge_data(define_symbol_node, successor)
            if edge and edge['weight'].edge_type == SFG_EDGE_KIND.SYMBOL_STATE:
                define_state_list.append(successor)
        return define_symbol_node, define_state_list

    def _is_auto_entry_param_source(self, node) -> bool:
        if not getattr(self.options, "taint_entry_params", False):
            return False
        if node.node_type != SFG_NODE_KIND.STMT or node.name != "parameter_decl":
            return False
        if self.loader.convert_stmt_id_to_method_id(node.def_stmt_id) != self.current_entry_point:
            return False
        defined_symbol_node, _ = self.get_stmt_define_symbol_and_states_node(node)
        if defined_symbol_node is None:
            return False
        pname = str(getattr(defined_symbol_node, "name", "") or "")
        if pname in _AUTO_SKIP_PARAMS or pname.startswith("%v"):
            return False
        stmt = getattr(node, "stmt", None)
        dtype = str(getattr(stmt, "data_type", "") or "").strip().lower()
        if dtype in ("bool", "int", "float", "none", "nonetype"):
            return False
        default_val = str(getattr(stmt, "default_value", "") or "").strip().lower()
        if default_val in ("true", "false"):
            return False
        # Guard against missing GIR data_type on Python annotated/defaulted boolean/numeric flags.
        try:
            uid = self.loader.convert_stmt_id_to_unit_id(node.def_stmt_id)
            mod = self.loader.convert_module_id_to_module_info(uid)
            src_path = getattr(mod, "original_path", "") or getattr(mod, "unit_path", "")
            row = getattr(stmt, "start_row", None)
            if src_path and row is not None:
                line_cache = getattr(self, "_src_lines_cache", None)
                if line_cache is None:
                    line_cache = {}
                    self._src_lines_cache = line_cache
                lines = line_cache.get(src_path)
                if lines is None:
                    if os.path.isfile(src_path):
                        with open(src_path, "r", encoding="utf-8", errors="replace") as fh:
                            lines = fh.read().splitlines()
                    else:
                        lines = []
                    line_cache[src_path] = lines
                target_ln = int(row) + 1
                if 1 <= target_ln <= len(lines):
                    stripped = lines[target_ln - 1].strip()
                    if re.search(
                        rf"(?<![\w]){re.escape(pname)}\s*(?::\s*(?:bool|int|float)\b|=\s*(?:True|False)\b)",
                        stripped,
                    ):
                        return False
        except (OSError, ValueError, TypeError):
            pass
        return True

    def find_sources(self):
        node_list = []
        # 应该包括所有的可能symbol和state节点作为sources
        # 这里应该应用source的规则
        # 遍历sfg
        for node in self.sfg.nodes:
            if node.node_type != SFG_NODE_KIND.STMT:
                continue
            if node.name == "call_stmt" and self.rule_applier.apply_call_stmt_source_rules(node):
                defined_symbol_node, defined_state_nodes = self.get_stmt_define_symbol_and_states_node(node)
                if defined_symbol_node is not None:
                    node_list.append(defined_symbol_node)
            elif node.name == "object_call_stmt" and self.rule_applier.apply_object_call_stmt_source_rules(node):
                defined_symbol_node, defined_state_nodes = self.get_stmt_define_symbol_and_states_node(node)
                if defined_symbol_node is not None:
                    node_list.append(defined_symbol_node)
            elif node.name == "parameter_decl" and (
                self.rule_applier.apply_parameter_source_rules(node)
                or self._is_auto_entry_param_source(node)
            ):
                defined_symbol_node, defined_state_nodes = self.get_stmt_define_symbol_and_states_node(node)
                if defined_symbol_node is not None:
                    node_list.append(defined_symbol_node)
            elif node.name == "field_read" and self.rule_applier.apply_field_read_source_rules(node):
                defined_symbol_node, defined_state_nodes = self.get_stmt_define_symbol_and_states_node(node)
                if defined_symbol_node is not None:
                    node_list.append(defined_symbol_node)
            elif node.name == "array_read" and self.rule_applier.apply_array_read_source_rules(node):
                defined_symbol_node, defined_state_nodes = self.get_stmt_define_symbol_and_states_node(node)
                if defined_symbol_node is not None:
                    node_list.append(defined_symbol_node)
            # 为了兼容codeql规则
            else:
                rules = self.rule_manager.all_sources_from_code
                if self.rule_applier.apply_rules_from_code(node, rules):
                    defined_symbol_node, defined_state_nodes = self.get_stmt_define_symbol_and_states_node(node)
                    if defined_symbol_node is not None:
                        node_list.append(defined_symbol_node)

        return node_list

    def find_sinks(self):
        # 找到所有的sink函数或者语句
        # 这里应该应用sink的规则
        node_list = []
        for node in self.sfg.nodes:
            if node.node_type != SFG_NODE_KIND.STMT:
                continue
            if self.rule_applier.should_apply_call_stmt_sink_rules(
                node) or self.rule_applier.should_apply_object_call_stmt_sink_rules(node):
                node_list.append(node)
            elif self.rule_applier.should_apply_new_object_sink_rules(node):
                node_list.append(node)
            elif self.rule_applier.apply_record_write_sink_rules(node):
                node_list.append(node)
            elif self.rule_applier.apply_field_write_sink_rules(node):
                node_list.append(node)
            else:
                rules = self.rule_manager.all_sinks_from_code
                if self.rule_applier.apply_rules_from_code(node, rules):
                    node_list.append(node)
        return node_list

    def get_state_with_inclusion_tag(self, state_node):
        """获取 state 节点及其所有通过 inclusion 关系包含的子 state 节点的污点标记总和"""
        tag = 0
        state_worklist = deque([state_node])
        state_visited = {state_node}
        while state_worklist:
            curr_state = state_worklist.popleft()
            tag |= self.taint_manager.get_state_tag(curr_state.node_id)

            for next_state in self.sfg.successors(curr_state):
                if next_state.node_type == SFG_NODE_KIND.STATE and next_state not in state_visited:
                    s_edge_data = self.sfg.get_edge_data(curr_state, next_state)
                    if s_edge_data:
                        for s_data in s_edge_data.values():
                            if s_data.edge_type in (
                                    SFG_EDGE_KIND.STATE_INCLUSION,
                                    SFG_EDGE_KIND.INDIRECT_STATE_INCLUSION):
                                state_visited.add(next_state)
                                state_worklist.append(next_state)
                                break
        return tag

    def get_symbol_with_states_tag(self, symbol_node):
        """获取 symbol 节点及其指向的所有 state 节点的污点标记总和"""
        path_finder = getattr(self, "path_finder", None)
        if path_finder is not None and TaintEnv.symbol_node_key(symbol_node) in path_finder._sanitized_symbol_keys:
            return 0
        tag = self.taint_manager.get_symbol_node_tag(symbol_node)
        for v in self.sfg.successors(symbol_node):
            v_edge_data = self.sfg.get_edge_data(symbol_node, v)
            if v_edge_data:
                for v_data in v_edge_data.values():
                    if v_data.edge_type == SFG_EDGE_KIND.SYMBOL_STATE:
                        tag |= self.get_state_with_inclusion_tag(v)
        return tag

    def find_flows(self, sources, sinks):
        # 找到所有的taint flow
        flow_list = []
        dumped_sources = set()
        graph_dump = bool(
            getattr(self.options, "graph", False) or getattr(self.options, "complete_graph", False)
        )
        if len(sources) > 1 and not graph_dump:
            original_manager = self.taint_manager
            self.taint_manager = TaintEnv()
            try:
                self.path_finder.propagate_taint_batch(sources)
                reachable_bits = 0
                for sink in sinks:
                    sink_tag, _ = self.rule_applier.get_sink_tag_by_rules(sink)
                    reachable_bits |= sink_tag
            finally:
                self.taint_manager = original_manager
            sources = [src for idx, src in enumerate(sources) if reachable_bits & (1 << idx)]
            if not sources:
                return flow_list

        for source in sources:
            # 1. 污点传播 (针对单一 Source；同一 source 的传播结果不依赖 sink)
            original_manager = self.taint_manager
            self.taint_manager = TaintEnv()
            try:
                tag = self.path_finder.propagate_taint(source)

                source_key = (self.current_entry_point, source.node_type, source.node_id, source.def_stmt_id)
                if source_key not in dumped_sources:
                    dumped_sources.add(source_key)
                    self.save_graph_to_dot(
                        graph=self.sfg,
                        entry_point=f"{self.current_entry_point}_taint_{source.def_stmt_id}",
                        phase_id=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS,
                        taint_manager=self.taint_manager
                    )
                    self.dump_tainted_sfg_by_method(
                        source=source,
                        phase_id=ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS,
                        taint_manager=self.taint_manager
                    )

                # 2. Sink 检查 (针对当前 source 的每个 Sink)
                for sink in sinks:
                    sink_tag, vuln_type = self.rule_applier.get_sink_tag_by_rules(sink)
                    if (sink_tag & tag) != 0:
                        flow = self.path_finder.reconstruct_define_use_path(source, sink)
                        if flow is not None:
                            flow.vuln_type = vuln_type
                            flow_list.append(flow)
            finally:
                self.taint_manager = original_manager

        return flow_list
    def save_graph_to_dot(self, graph, entry_point, phase_id, taint_manager=None):
        # 仅在用户开启 graph 输出时导出
        if not (getattr(self.options, "graph", False) or getattr(self.options, "complete_graph", False)):
            return

        if graph is None or len(graph) == 0:
            return

        dumper = SFGDumper(
            loader=self.loader,
            options=self.options,
            phase_id=phase_id,
            entry_point=entry_point,
            symbol_state_space=None,
            graph=graph,
            taint_manager=taint_manager
        )

        try:
            file_name = dumper.dump_to_file()
            if self.options.debug:
                util.debug(">>> Write state flow graph to dot file: ", file_name)
        except Exception:
            if not self.options.quiet:
                util.error("An error occurred while writing state flow graph to dot file.")
                traceback.print_exc()

    def _get_node_method_id(self, node):
        """
        尝试将 SFGNode 映射到其所属 method_id。
        优先使用 node.def_stmt_id -> method_id；无法映射时返回 -1。
        """
        try:
            if getattr(node, "def_stmt_id", -1) is None or node.def_stmt_id < 0:
                return -1
            return self.loader.convert_stmt_id_to_method_id(node.def_stmt_id)
        except Exception:
            return -1

    def split_sfg_by_method(self, graph):
        """
        将一个 entrypoint 的 SFG 按 method_id 拆分成多个子图。
        规则：
        - 节点归属：method_id = convert_stmt_id_to_method_id(node.def_stmt_id)
        - 边保留：仅保留两端节点属于同一 method_id 的边
        - 无法映射的节点（method_id == -1）归入 -1 组
        """
        method_to_nodes = {}
        for n in graph.nodes():
            mid = self._get_node_method_id(n)
            method_to_nodes.setdefault(mid, set()).add(n)

        method_to_subgraph = {}
        for mid, nodes in method_to_nodes.items():
            sg = nx.MultiDiGraph()
            sg.add_nodes_from(nodes)
            method_to_subgraph[mid] = sg

        for u, v, data in graph.edges( data=True):
            mu = self._get_node_method_id(u)
            mv = self._get_node_method_id(v)
            if mu != mv:
                continue
            method_to_subgraph[mu].add_edge(u, v, **data)

        return method_to_subgraph

    def dump_tainted_sfg_by_method(self, source, phase_id, taint_manager):
        """
        在污点传播完成后，将当前 entrypoint 的 SFG 按函数拆分并分别导出 dot。
        """
        if not (getattr(self.options, "graph", False) or getattr(self.options, "complete_graph", False)):
            return

        method_to_graph = self.split_sfg_by_method(self.sfg)
        for method_id, sub_g in method_to_graph.items():
            # method_id == -1 表示无法映射的“未知归属”节点集合
            if method_id >= 0:
                method_name = self.loader.convert_method_id_to_method_name(method_id)
                method_suffix = f"m{method_id}_{method_name}"
            else:
                method_suffix = "m_unknown"

            self.save_graph_to_dot(
                graph=sub_g,
                entry_point=f"{self.current_entry_point}_taint_{source.def_stmt_id}_{method_suffix}",
                phase_id=phase_id,
                taint_manager=taint_manager,
            )

    def _resolve_report_file_path(self, unit_id):
        unit_info = self.loader.convert_module_id_to_module_info(unit_id)
        orig_path = getattr(unit_info, "original_path", None) if unit_info is not None else None
        if isinstance(orig_path, str) and orig_path:
            return orig_path
        return self.loader.convert_unit_id_to_unit_path(unit_id)

    def _format_display_path(self, path: str) -> str:
        if not path:
            return "<unknown>"
        workspace = getattr(self.options, "workspace", "") or ""
        src_root = os.path.join(workspace, config.SOURCE_CODE_DIR)
        try:
            abs_path = os.path.abspath(path)
            if workspace and os.path.commonpath([os.path.abspath(src_root), abs_path]) == os.path.abspath(src_root):
                return os.path.relpath(abs_path, src_root)
            if workspace and os.path.commonpath([os.path.abspath(workspace), abs_path]) == os.path.abspath(workspace):
                return os.path.relpath(abs_path, workspace)
            in_paths = getattr(self.options, "in_path", None) or ()
            if isinstance(in_paths, str):
                in_paths = (in_paths,)
            for in_path in in_paths:
                if not in_path:
                    continue
                abs_in = os.path.abspath(in_path)
                in_dir = os.path.dirname(abs_in) if os.path.isfile(abs_in) else abs_in
                if os.path.commonpath([in_dir, abs_path]) == in_dir:
                    return os.path.relpath(abs_path, in_dir)
        except ValueError:
            pass
        return os.path.basename(path) or path

    def print_and_write_flows(self, flows):
        quiet = getattr(self.options, "quiet", False)
        output_format = getattr(self.options, "output_format", "text")
        flow_json = []
        summary_entries = []
        for each_flow in flows:
            source_stmt = self.loader.get_stmt_gir(each_flow.source_stmt_id)
            source_gir = get_gir_str(source_stmt) if source_stmt is not None else ""
            source_method_id = self.loader.convert_stmt_id_to_method_id(each_flow.source_stmt_id)
            source_method_name = self.loader.convert_method_id_to_method_name(source_method_id)

            sink_stmt = self.loader.get_stmt_gir(each_flow.sink_stmt_id)
            sink_gir = get_gir_str(sink_stmt) if sink_stmt is not None else ""
            sink_row = getattr(sink_stmt, "start_row", None)
            src_row = getattr(source_stmt, "start_row", None)
            sink_line_no = int(sink_row) if isinstance(sink_row, (int, float)) and math.isfinite(sink_row) else -1
            source_line_no = int(src_row) if isinstance(src_row, (int, float)) and math.isfinite(src_row) else -1

            source_unit_id = self.loader.convert_stmt_id_to_unit_id(each_flow.source_stmt_id)
            source_file_path = self._resolve_report_file_path(source_unit_id)
            sink_unit_id = self.loader.convert_stmt_id_to_unit_id(each_flow.sink_stmt_id)
            sink_file_path = self._resolve_report_file_path(sink_unit_id)

            line_no = -1
            path_parent_source_file_node_list = []
            for node in reversed(each_flow.parent_to_source):
                stmt_id = node.def_stmt_id
                stmt = self.loader.get_stmt_gir(stmt_id)
                if stmt is None or not isinstance(stmt.start_row, (int, float)) or not math.isfinite(stmt.start_row):
                    continue
                if stmt.start_row == line_no:
                    continue
                line_no = stmt.start_row
                gir_str = get_gir_str(stmt)
                unit_id = self.loader.convert_stmt_id_to_unit_id(stmt_id)
                file_path = self._resolve_report_file_path(unit_id)
                path_parent_source_file_node_list.append({
                    "start_line": int(stmt.start_row + 1),
                    "end_line": int(stmt.end_row + 1) if isinstance(stmt.end_row, (int, float)) and math.isfinite(stmt.end_row) else int(stmt.start_row + 1),
                    "file_path": file_path,
                    "gir": gir_str,
                    "stmt_id": int(stmt_id),
                })

            last_loc = None
            path_parent_sink_file_node_list = []
            for node in each_flow.parent_to_sink:
                stmt_id = node.def_stmt_id
                stmt = self.loader.get_stmt_gir(stmt_id)
                if stmt is None or not isinstance(stmt.start_row, (int, float)) or not math.isfinite(stmt.start_row):
                    continue
                unit_id = self.loader.convert_stmt_id_to_unit_id(stmt_id)
                file_path = self._resolve_report_file_path(unit_id)
                loc = (file_path, stmt.start_row)
                if loc == last_loc:
                    continue
                last_loc = loc
                gir_str = get_gir_str(stmt)
                path_parent_sink_file_node_list.append({
                    "start_line": int(stmt.start_row + 1),
                    "end_line": int(stmt.end_row + 1) if isinstance(stmt.end_row, (int, float)) and math.isfinite(stmt.end_row) else int(stmt.start_row + 1),
                    "file_path": file_path,
                    "gir": gir_str,
                    "stmt_id": int(stmt_id),
                })

            if not self.is_sublist(path_parent_source_file_node_list, path_parent_sink_file_node_list):
                path_parent_sink_file_node_list = path_parent_source_file_node_list + path_parent_sink_file_node_list

            item = {
                "source_stmt_id": int(each_flow.source_stmt_id),
                "sink_stmt_id": int(each_flow.sink_stmt_id),
                "source": source_gir,
                "sink": sink_gir,
                "source_line": source_line_no + 1,
                "sink_line": sink_line_no + 1,
                "source_file_path": source_file_path,
                "sink_file_path": sink_file_path,
                "data_flow": path_parent_sink_file_node_list,
                "vuln_type": each_flow.vuln_type,
            }
            try:
                from lian.taint.guard_analysis import enrich_flow_with_guards
                item = enrich_flow_with_guards(self.loader, item)
            except Exception:
                item["guards_on_path"] = []
                item["unguarded"] = True
            flow_json.append(item)
            summary_entries.append((item, source_method_name))

        self.flow_json = flow_json
        output_dir = os.path.join(self.options.workspace, config.TAINT_OUTPUT_DIR)
        os.makedirs(output_dir, exist_ok=True)
        output_file = os.path.join(output_dir, "taint_data_flow.json")
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(flow_json, f, ensure_ascii=False, indent=2)
        sarif_file = None
        if getattr(self.options, "sarif", False):
            sarif_file = os.path.join(output_dir, "taint_results.sarif")
            with open(sarif_file, "w", encoding="utf-8") as f:
                json.dump(build_sarif_report(flow_json), f, ensure_ascii=False, indent=2)

        if output_format == "json":
            print(json.dumps(flow_json, ensure_ascii=False, indent=2))
            return
        if output_format == "sarif":
            print(json.dumps(build_sarif_report(flow_json), ensure_ascii=False, indent=2))
            return
        if quiet:
            return

        print(f"\nFound {len(flow_json)} taint finding(s):")
        for idx, (item, source_method_name) in enumerate(summary_entries, start=1):
            vuln_label = item["vuln_type"] or "TAINT_FLOW"
            src_rel = self._format_display_path(item["source_file_path"])
            sink_rel = self._format_display_path(item["sink_file_path"])
            print(f"  [{idx}] [{vuln_label}] {src_rel}:{item['source_line']} -> {sink_rel}:{item['sink_line']}")
            print(f"      Source: {item['source']} (in {source_method_name})")
            print(f"      Sink  : {item['sink']}")
            steps = [
                f"{os.path.basename(step['file_path'])}:{step['start_line']}"
                for step in item["data_flow"]
                if step.get("file_path")
            ]
            if steps:
                print(f"      Path  : {' -> '.join(steps)}")
        print(f"Results written to: {output_file}")
        if sarif_file:
            print(f"SARIF written to: {sarif_file}")

    def is_sublist(self, sub, lst):
        return str(sub)[1:-1] in str(lst)[1:-1]

    def _build_sfg_sink_prefilter(self):
        if self.rule_manager.all_sinks_from_code:
            return (False, set(), {})
        need_ops = set()
        sink_tokens_by_op = {}
        for rule in self.rule_manager.all_sinks:
            op = rule.operation
            if op == "record_write":
                tok = str(rule.key or "").strip()
                if not tok:
                    return (False, set(), {})
                need_ops.add("record_write")
                sink_tokens_by_op.setdefault("record_write", set()).add(tok)
                continue
            if op is None:
                target_ops = ("object_call_stmt", "call_stmt", "new_object")
            elif op in ("object_call_stmt", "object_call"):
                target_ops = ("object_call_stmt",)
            elif op in ("call_stmt", "new_object"):
                target_ops = (op,)
            else:
                return (False, set(), {})
            raw_name = str(rule.name or "").strip()
            if not raw_name:
                return (False, set(), {})
            parts = [
                p for p in raw_name.split(".")
                if p and p not in (TAG_KEYWORD.ANYNAME, "%anyname")
            ]
            if not parts:
                return (False, set(), {})
            tail = parts[-1]
            for top in target_ops:
                need_ops.add(top)
                sink_tokens_by_op.setdefault(top, set()).add(tail)
        return (True, need_ops, sink_tokens_by_op)

    def run(self):
        output_format = getattr(self.options, "output_format", "text")
        if not self.options.quiet and output_format == "text":
            print("\n########### # Phase IV: Taint Analysis # ##########")

        all_flows = []
        skipped_entry_points = []
        sfg_loader = getattr(self.loader, "_state_flow_graph_p3_loader", None)
        bundle_map = getattr(sfg_loader, "item_id_to_bundle_id", None) if sfg_loader is not None else None
        summary_map = getattr(sfg_loader, "_entry_sfg_summary", None) if sfg_loader is not None else None
        can_prefilter, need_ops, sink_tokens_by_op = self._build_sfg_sink_prefilter()
        if not summary_map:
            can_prefilter = False
        entry_candidates = sorted(bundle_map.keys()) if bundle_map else self.loader.get_all_method_ids()
        for method_id in entry_candidates:
            if can_prefilter:
                summary = summary_map.get(method_id)
                if summary is not None:
                    entry_ops, entry_tokens = summary
                    if not (entry_ops & need_ops) or not any(
                        (op in entry_ops) and bool(entry_tokens & toks)
                        for op, toks in sink_tokens_by_op.items()
                    ):
                        continue
            self.current_entry_point = method_id
            try:
                self.sfg = self.loader.get_global_sfg_by_entry_point(method_id)
                self._update_sfg(self.sfg)
            except (ArrowInvalid, OSError, FileNotFoundError) as exc:
                skipped_entry_points.append(method_id)
                print(f"[WARNING] Skip taint entry point {method_id}: {exc}", file=sys.stderr)
                continue
            if not self.sfg:
                continue
            sinks = self.find_sinks()
            if not sinks:
                continue
            self.taint_manager = TaintEnv()
            sources = self.find_sources()
            if not sources:
                continue

            flows = self.find_flows(sources, sinks)
            all_flows.extend(flows)

        if all_flows:
            deduped = {}
            for flow in all_flows:
                key = (flow.source_stmt_id, flow.sink_stmt_id, flow.vuln_type or "")
                prev = deduped.get(key)
                if prev is None:
                    deduped[key] = flow
                else:
                    prev_len = len(prev.parent_to_source) + len(prev.parent_to_sink)
                    cur_len = len(flow.parent_to_source) + len(flow.parent_to_sink)
                    if cur_len > prev_len:
                        deduped[key] = flow
            all_flows = list(deduped.values())

        self.flows = all_flows
        if len(all_flows) == 0:
            self.flow_json = []
            workspace = getattr(self.options, "workspace", None)
            if workspace:
                output_dir = os.path.join(workspace, config.TAINT_OUTPUT_DIR)
                os.makedirs(output_dir, exist_ok=True)
                with open(os.path.join(output_dir, "taint_data_flow.json"), "w", encoding="utf-8") as f:
                    json.dump([], f)
                if getattr(self.options, "sarif", False):
                    with open(os.path.join(output_dir, "taint_results.sarif"), "w", encoding="utf-8") as f:
                        json.dump(build_sarif_report([]), f, ensure_ascii=False, indent=2)
            if output_format == "json":
                print("[]")
            elif output_format == "sarif":
                print(json.dumps(build_sarif_report([]), ensure_ascii=False, indent=2))
            elif not self.options.quiet:
                print("No taint findings found.")
        else:
            self.print_and_write_flows(all_flows)

        if skipped_entry_points:
            print(f"Skipped {len(skipped_entry_points)} entry points due to unreadable SFG bundles.", file=sys.stderr)
        return self
