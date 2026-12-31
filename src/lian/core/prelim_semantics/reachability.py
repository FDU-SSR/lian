#!/usr/bin/env python3

import networkx as nx
import numpy

from lian.config import config
from lian.config.constants import (
    ANALYSIS_PHASE_ID,
    CONTROL_FLOW_KIND,
    LIAN_INTERNAL,
    LOOP_OPERATIONS,
    RETURN_STMT_OPERATION,
    SFG_EDGE_KIND,
    SFG_NODE_KIND,
    STATE_TYPE_KIND,
    SYMBOL_DEPENDENCY_GRAPH_EDGE_KIND,
)
from lian.util import util
from lian.common_structs import (
    ComputeFrame,
    P2ResultFlag,
    SFGEdge,
    SFGNode,
    State,
    StateDefNode,
    StmtStatus,
    Symbol,
    SymbolDefNode,
)


_IMMUTABLE_PRIMITIVE_TYPES = frozenset({
    LIAN_INTERNAL.BOOL,
    LIAN_INTERNAL.INT,
    LIAN_INTERNAL.FLOAT,
    LIAN_INTERNAL.STRING,
    LIAN_INTERNAL.NULL,
    LIAN_INTERNAL.UNDEFINED,
    LIAN_INTERNAL.TRUE,
    LIAN_INTERNAL.FALSE,
    LIAN_INTERNAL.I8,
    LIAN_INTERNAL.I16,
    LIAN_INTERNAL.I32,
    LIAN_INTERNAL.I64,
    LIAN_INTERNAL.U8,
    LIAN_INTERNAL.U16,
    LIAN_INTERNAL.U32,
    LIAN_INTERNAL.U64,
    LIAN_INTERNAL.F32,
    LIAN_INTERNAL.F64,
    LIAN_INTERNAL.F128,
    LIAN_INTERNAL.METHOD_DECL,
    LIAN_INTERNAL.CLASS_DECL,
    LIAN_INTERNAL.UNIT,
})

_RECEIVER_ONLY_OPS = frozenset({
    "field_write",
    "array_write",
    "map_write",
    "record_write",
    "field_read",
    "array_read",
})


def _tarjan_scc_ranks(cfg):
    adj = getattr(cfg, "_succ", None)
    if adj is None:
        adj = {n: cfg[n] for n in cfg}
    index_map = {}
    lowlink = {}
    on_stack = set()
    tarjan_stack = []
    next_index = 0
    sccs = []
    call_stack = []
    for source in adj:
        if source in index_map:
            continue
        index_map[source] = next_index
        lowlink[source] = next_index
        next_index += 1
        tarjan_stack.append(source)
        on_stack.add(source)
        call_stack.append((source, iter(adj[source])))
        while call_stack:
            v, nbr_iter = call_stack[-1]
            try:
                w = next(nbr_iter)
            except StopIteration:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == index_map[v]:
                    scc = []
                    while True:
                        u = tarjan_stack.pop()
                        on_stack.discard(u)
                        scc.append(u)
                        if u == v:
                            break
                    sccs.append(scc)
                continue
            if w not in index_map:
                index_map[w] = next_index
                lowlink[w] = next_index
                next_index += 1
                tarjan_stack.append(w)
                on_stack.add(w)
                call_stack.append((w, iter(adj.get(w, ()))))
            elif w in on_stack and index_map[w] < lowlink[v]:
                lowlink[v] = index_map[w]

    node_rank = {}
    node_trivial = {}
    max_rank = len(sccs) - 1
    for scc_idx, scc in enumerate(sccs):
        rank = max_rank - scc_idx
        if len(scc) == 1:
            n = scc[0]
            node_rank[n] = rank
            nbrs = adj.get(n)
            node_trivial[n] = not nbrs or n not in nbrs
        else:
            for n in scc:
                node_rank[n] = rank
                node_trivial[n] = False
    return node_rank, node_trivial


class ReachabilityMixin:
    def adjust_defined_symbols_and_init_bit_vector(self, frame: ComputeFrame, method_id):
        symbol_id_to_stmt_ids = self.loader.get_method_defined_symbols_p1(method_id)
        if util.is_empty(symbol_id_to_stmt_ids):
            return

        all_symbol_defs = set()
        defined_symbols = {}

        for each_index, item in enumerate(frame.symbol_state_space.space):
            if type(item) is Symbol or isinstance(item, Symbol):
                symbol_id = item.symbol_id
                stmt_ids = symbol_id_to_stmt_ids.get(symbol_id)
                if stmt_ids is not None and item.stmt_id in stmt_ids:
                    if symbol_id not in defined_symbols:
                        defined_symbols[symbol_id] = set()
                    symbol_node = SymbolDefNode(
                        index=each_index, symbol_id=symbol_id, stmt_id=item.stmt_id
                    )
                    defined_symbols[symbol_id].add(symbol_node)
                    all_symbol_defs.add(symbol_node)

        frame.defined_symbols = defined_symbols
        frame.all_symbol_defs = all_symbol_defs
        if config.DEBUG_FLAG:
            frame.symbol_bit_vector_manager.init(all_symbol_defs)

    def adjust_defined_states_and_init_bit_vector(self, frame: ComputeFrame, method_id):
        defined_states = self.loader.get_method_defined_states_p1(method_id)
        if util.is_empty(defined_states):
            frame.defined_states = {}
            frame.all_state_defs = set()
            if config.DEBUG_FLAG:
                frame.state_bit_vector_manager.init(frame.all_state_defs)
            return

        frame.defined_states = defined_states
        all_state_defs = set()
        for state_id, defined_set in frame.defined_states.items():
            if not defined_set:
                continue
            all_state_defs.update(defined_set)

        frame.all_state_defs = all_state_defs
        if config.DEBUG_FLAG:
            frame.state_bit_vector_manager.init(all_state_defs)

    def _compute_dead_temp_pruning_plan(self, frame: ComputeFrame, min_stmts=None):
        """
        Precompute per-statement pruning sets for short-lived `%vv*` compiler
        temporaries so straight-line generated initializers do not propagate
        O(N) dead DefNodes across O(N) statements.
        """
        if min_stmts is None:
            min_stmts = config.DEAD_TEMP_PRUNING_MIN_STMTS
        frame.dead_temp_symbols_after_stmt = {}
        frame.dead_temp_state_owners_after_stmt = {}
        frame.tracked_dead_temp_owners = set()
        frame.temp_owner_to_state_ids = {}

        if util.is_empty(frame.cfg) or len(frame.cfg) < min_stmts or not frame.stmt_id_to_status:
            return

        phase_id = getattr(self, "analysis_phase_id", None)
        use_cache = phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
        cache = getattr(self, "_dead_temp_plan_cache", None)
        if use_cache:
            if cache is None:
                cache = {}
                self._dead_temp_plan_cache = cache
            cache_key = (phase_id, frame.method_id, int(min_stmts))
            cached = cache.get(cache_key)
            if cached is not None:
                (
                    frame.dead_temp_symbols_after_stmt,
                    frame.dead_temp_state_owners_after_stmt,
                    frame.tracked_dead_temp_owners,
                ) = cached
                return

        excluded_symbol_ids = set()
        def_use_summary = getattr(frame, "method_def_use_summary", None)
        if def_use_summary is not None:
            if getattr(def_use_summary, "this_symbol_id", -1) != -1:
                excluded_symbol_ids.add(def_use_summary.this_symbol_id)
            for attr in (
                "used_external_symbol_ids",
                "defined_external_symbol_ids",
                "return_symbol_ids",
            ):
                vals = getattr(def_use_summary, attr, None)
                if vals:
                    excluded_symbol_ids.update(vals)
            for p_entry in getattr(def_use_summary, "parameter_symbol_ids", ()) or ():
                if isinstance(p_entry, (tuple, list)):
                    excluded_symbol_ids.update(x for x in p_entry if isinstance(x, (int, numpy.integer)))
                elif isinstance(p_entry, (int, numpy.integer)):
                    excluded_symbol_ids.add(int(p_entry))

        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        unit_gir = frame.unit_gir
        local_symbol_ids = frame.all_local_symbol_ids or set()
        temp_prefix = LIAN_INTERNAL.VARIABLE_DECL_PREF

        def_stmts_by_sym = {}
        uses_by_sym = {}
        escape_use_stmts = {}
        addr_of_sym_ids = set()

        for stmt_id, status in frame.stmt_id_to_status.items():
            def_sym_id = -1
            def_idx = status.defined_symbol
            if def_idx >= 0:
                def_sym = space_list[def_idx] if (type(def_idx) is int and def_idx < space_len) else space[def_idx]
                if (
                    isinstance(def_sym, Symbol)
                    and def_sym.symbol_id in local_symbol_ids
                    and def_sym.symbol_id not in excluded_symbol_ids
                    and isinstance(def_sym.name, str)
                    and def_sym.name.startswith(temp_prefix)
                ):
                    def_sym_id = def_sym.symbol_id
                    def_stmts_by_sym.setdefault(def_sym_id, set()).add(stmt_id)

            stmt = unit_gir.get_stmt_by_id(stmt_id) if unit_gir is not None else None
            stmt_op = stmt.operation if stmt is not None else None
            is_ret = stmt_op in RETURN_STMT_OPERATION
            is_addr_of = stmt_op == "addr_of"
            is_receiver_op = stmt_op in _RECEIVER_ONLY_OPS

            used_len = len(status.used_symbols)
            for pos, sym_idx in enumerate((*status.used_symbols, *status.implicitly_used_symbols)):
                u_sym = space_list[sym_idx] if (type(sym_idx) is int and 0 <= sym_idx < space_len) else space[sym_idx]
                if isinstance(u_sym, Symbol):
                    u_sym_id = u_sym.symbol_id
                    uses_by_sym.setdefault(u_sym_id, set()).add(stmt_id)
                    if is_ret:
                        excluded_symbol_ids.add(u_sym_id)
                    if is_addr_of:
                        addr_of_sym_ids.add(u_sym_id)
                    if u_sym_id != def_sym_id:
                        is_recv_pos = is_receiver_op and pos == 0 and pos < used_len
                        if not is_recv_pos:
                            escape_use_stmts.setdefault(u_sym_id, set()).add(stmt_id)

        if not def_stmts_by_sym:
            if use_cache and len(cache) < 4096:
                cache[cache_key] = ({}, {}, set())
            return

        node_rank, node_trivial = _tarjan_scc_ranks(frame.cfg)

        for sym_id, def_stmts in def_stmts_by_sym.items():
            if sym_id in excluded_symbol_ids or sym_id not in local_symbol_ids:
                continue
            use_stmts = uses_by_sym.get(sym_id)
            if not use_stmts:
                for d in def_stmts:
                    if node_trivial.get(d, False):
                        frame.dead_temp_symbols_after_stmt.setdefault(d, set()).add(sym_id)
                        if sym_id not in addr_of_sym_ids:
                            frame.dead_temp_state_owners_after_stmt.setdefault(d, set()).add(sym_id)
                            frame.tracked_dead_temp_owners.add(sym_id)
                continue

            if any(u not in node_rank for u in use_stmts):
                continue
            last_use_stmt = max(use_stmts, key=lambda u: node_rank[u])
            max_rank = node_rank[last_use_stmt]
            if not node_trivial.get(last_use_stmt, False):
                continue
            if any((d not in node_rank or node_rank[d] > max_rank) for d in def_stmts):
                continue

            frame.dead_temp_symbols_after_stmt.setdefault(last_use_stmt, set()).add(sym_id)
            esc_stmts = escape_use_stmts.get(sym_id)
            if sym_id not in addr_of_sym_ids and (
                not esc_stmts or (len(esc_stmts) == 1 and next(iter(esc_stmts)) == last_use_stmt)
            ):
                frame.dead_temp_state_owners_after_stmt.setdefault(last_use_stmt, set()).add(sym_id)
                frame.tracked_dead_temp_owners.add(sym_id)

        if use_cache and len(cache) < 4096:
            cache[cache_key] = (
                frame.dead_temp_symbols_after_stmt,
                frame.dead_temp_state_owners_after_stmt,
                frame.tracked_dead_temp_owners,
            )

    def update_current_symbol_bit(self, bit_id: SymbolDefNode, frame: ComputeFrame, current_bits):
        symbol_id = bit_id.symbol_id
        if bit_id not in frame.all_symbol_defs:
            frame.all_symbol_defs.add(bit_id)
            if symbol_id not in frame.defined_symbols:
                frame.defined_symbols[symbol_id] = set()
            frame.defined_symbols[symbol_id].add(bit_id)
            if config.DEBUG_FLAG:
                frame.symbol_bit_vector_manager.add_bit_id(bit_id)
        all_def_stmts = frame.defined_symbols[symbol_id]

        current_bits = frame.symbol_bit_vector_manager.kill_bit_ids(current_bits, all_def_stmts)
        current_bits = frame.symbol_bit_vector_manager.gen_bit_ids(current_bits, [bit_id])

        return current_bits

    def update_current_state_bit(self, bit_id: StateDefNode, frame: ComputeFrame, current_bits, new_defined_state_set: set, live_by_state_id=None):
        state_id = bit_id.state_id
        if bit_id not in frame.all_state_defs:
            frame.all_state_defs.add(bit_id)
            util.add_to_dict_with_default_set(frame.defined_states, state_id, bit_id)
            if config.DEBUG_FLAG:
                frame.state_bit_vector_manager.add_bit_id(bit_id)
        # 由于一条指令可能同时新定义多个state id相同的state，因此不能将同stmt id的state kill掉
        # 每一轮需要将同一语句前面几轮中相同state id的state都kill掉
        # 只杀掉当前 bitset 里仍可达的旧定义。全量历史会随轮次增长，
        # 每条语句都扫一遍就是 O(N^2)，大方法上 P2 跑不完。
        if live_by_state_id is None:
            stale = [
                each_def_state for each_def_state in current_bits
                if isinstance(each_def_state, StateDefNode)
                and each_def_state.state_id == state_id
                and each_def_state.index not in new_defined_state_set
            ]
            if stale:
                current_bits.difference_update(stale)
            current_bits.add(bit_id)
            return current_bits

        candidates = live_by_state_id.pop(state_id, None)
        if candidates:
            stale = [
                each_def_state for each_def_state in candidates
                if each_def_state.index not in new_defined_state_set
            ]
            if stale:
                current_bits.difference_update(stale)
        current_bits.add(bit_id)
        if bit_id.index not in new_defined_state_set:
            live_by_state_id[state_id] = [bit_id]

        return current_bits

    def update_out_states(self, stmt_id, frame: ComputeFrame, status: StmtStatus, old_index_ceiling, old_status_defined_states = set()):
        # 这条语句新产生的状态
        new_defined_state_set = set()
        for index in status.defined_states:
            if index >= old_index_ceiling: # or self.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS: # newly generated states
                new_defined_state_set.add(index)

        if old_status_defined_states:
            defined_states = old_status_defined_states
            if not new_defined_state_set:
                new_defined_state_set = old_status_defined_states
        else:
            defined_states = status.defined_states

        state_current_bits = status.in_state_bits
        defined_state_pairs = []
        target_state_ids = set()
        tracked_owners = getattr(frame, "tracked_dead_temp_owners", None)
        defined_states_map = frame.defined_states
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        for defined_state_index in defined_states:
            defined_state: State = (
                space_list[defined_state_index]
                if (type(defined_state_index) is int and 0 <= defined_state_index < space_len)
                else space[defined_state_index]
            )
            if not isinstance(defined_state, State):
                continue
            state_id = defined_state.state_id
            existing_defs = defined_states_map.get(state_id)
            if (
                (
                    not existing_defs
                    or (len(existing_defs) == 1 and next(iter(existing_defs)).index == defined_state_index)
                )
                and defined_state.state_type == STATE_TYPE_KIND.REGULAR
                and defined_state.data_type in _IMMUTABLE_PRIMITIVE_TYPES
                and not defined_state.fields
                and not defined_state.array
                and not defined_state.tangping_elements
                and not defined_state.tangping_flag
            ):
                continue
            defined_state_pairs.append((defined_state_index, state_id))
            target_state_ids.add(state_id)
            if tracked_owners:
                src_sym = defined_state.source_symbol_id
                if src_sym in tracked_owners:
                    frame.temp_owner_to_state_ids.setdefault(src_sym, set()).add(state_id)

        if defined_state_pairs:
            if state_current_bits is status.in_state_bits:
                state_current_bits = state_current_bits.copy()
            stale_by_state_id = {}
            side_cost = sum(len(defined_states_map.get(sid, ())) for sid in target_state_ids)
            if side_cost < len(state_current_bits):
                for sid in target_state_ids:
                    defs = defined_states_map.get(sid)
                    if not defs:
                        continue
                    for each_bit in defs:
                        if each_bit.index not in new_defined_state_set and each_bit in state_current_bits:
                            stale_by_state_id.setdefault(sid, []).append(each_bit)
            else:
                for each_bit in state_current_bits:
                    if (
                        isinstance(each_bit, StateDefNode)
                        and each_bit.state_id in target_state_ids
                        and each_bit.index not in new_defined_state_set
                    ):
                        stale_by_state_id.setdefault(each_bit.state_id, []).append(each_bit)

            # 为每个defined_state创建一个StateDefNode，并更新out_state_bits
            for defined_state_index, state_id in defined_state_pairs:
                state_node = StateDefNode(index=defined_state_index, state_id=state_id, stmt_id=stmt_id)
                state_current_bits = self.update_current_state_bit(
                    state_node, frame, state_current_bits, new_defined_state_set, stale_by_state_id
                )

        dead_owners_map = getattr(frame, "dead_temp_state_owners_after_stmt", None)
        dead_owners = dead_owners_map.get(stmt_id) if dead_owners_map else None
        if dead_owners:
            kill_sids = set()
            for owner_sym in dead_owners:
                owner_sids = frame.temp_owner_to_state_ids.get(owner_sym)
                if owner_sids:
                    kill_sids.update(owner_sids)
            if kill_sids:
                copied = state_current_bits is not status.in_state_bits
                for sid in kill_sids:
                    defs = frame.defined_states.get(sid)
                    if defs and not state_current_bits.isdisjoint(defs):
                        if not copied:
                            state_current_bits = state_current_bits.copy()
                            copied = True
                        state_current_bits.difference_update(defs)

        status.out_state_bits = state_current_bits

        # 若本句语句的defined_symbol没有被解析出任何状态，生成一个UNSOLVED状态给它。并不加入到out_state_bits
        def_idx = status.defined_symbol
        defined_symbol = space_list[def_idx] if (type(def_idx) is int and 0 <= def_idx < space_len) else space[def_idx]
        if defined_symbol:
            if isinstance(defined_symbol, Symbol) and len(defined_symbol.states) == 0:
                new_state = State(
                    stmt_id = stmt_id,
                    source_symbol_id = defined_symbol.symbol_id,
                    state_type = STATE_TYPE_KIND.UNSOLVED
                )
                defined_symbol.states.add(space.add(new_state))

        return new_defined_state_set

    def update_symbols_if_changed(
        self, stmt_id, stmt, frame: ComputeFrame, status: StmtStatus, old_in_symbol_bits, old_out_symbol_bits, def_changed = False, use_changed = False
    ):
        if use_changed:
            self.update_used_symbols_to_symbol_graph(stmt_id, stmt, frame, only_implicitly_used_symbols = True)
        elif status.in_symbol_bits != old_in_symbol_bits:
            self.update_used_symbols_to_symbol_graph(stmt_id, stmt, frame)

        if status.out_symbol_bits != old_out_symbol_bits or def_changed:
            succ = getattr(frame.cfg, "_succ", None)
            if succ is not None:
                nbrs = succ.get(stmt_id)
                if nbrs:
                    frame.stmts_with_symbol_update.add(nbrs)
            else:
                frame.stmts_with_symbol_update.add(util.graph_successors(frame.cfg, stmt_id))

    def _prune_dead_temp_symbol_bits(self, stmt_id, frame: ComputeFrame, status: StmtStatus, current_bits, copy_on_mutate=True):
        dead_syms_map = getattr(frame, "dead_temp_symbols_after_stmt", None)
        dead_syms = dead_syms_map.get(stmt_id) if dead_syms_map else None
        if dead_syms and current_bits:
            copied = not copy_on_mutate
            for dead_sym_id in dead_syms:
                defs = frame.defined_symbols.get(dead_sym_id)
                if defs and not current_bits.isdisjoint(defs):
                    if not copied:
                        current_bits = current_bits.copy()
                        copied = True
                    current_bits.difference_update(defs)
        return current_bits

    @staticmethod
    def _merge_parent_out_bits(stmt_id_to_status, parent_stmt_ids, use_state_bits=False):
        in_bits = None
        in_copied = False
        for each_parent_stmt_id in parent_stmt_ids:
            parent_status = stmt_id_to_status.get(each_parent_stmt_id)
            if parent_status is None:
                continue
            parent_bits = parent_status.out_state_bits if use_state_bits else parent_status.out_symbol_bits
            if not parent_bits:
                continue
            if in_bits is None:
                in_bits = parent_bits
            elif in_bits is not parent_bits:
                if not in_copied:
                    in_bits = in_bits.copy()
                    in_copied = True
                in_bits |= parent_bits
        return in_bits if in_bits is not None else set()

    @profile
    def analyze_reachable_symbols(self, stmt_id, stmt, frame: ComputeFrame):
        status = frame.stmt_id_to_status[stmt_id]
        old_out_symbol_bits = status.out_symbol_bits
        old_in_symbol_bits = status.in_symbol_bits

        # collect parent stmts
        pred = getattr(frame.cfg, "_pred", None)
        parent_stmt_ids = pred.get(stmt_id, ()) if pred is not None else util.graph_predecessors(frame.cfg, stmt_id)
        if stmt.operation in LOOP_OPERATIONS:
            new_parent_stmt_ids = []
            for each_parent_stmt_id in parent_stmt_ids:
                edge_weight = util.get_graph_edge_weight(frame.cfg, each_parent_stmt_id, stmt_id)
                if frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
                    if edge_weight != CONTROL_FLOW_KIND.LOOP_BACK:
                        new_parent_stmt_ids.append(each_parent_stmt_id)
                else:
                    if edge_weight == CONTROL_FLOW_KIND.LOOP_BACK:
                        new_parent_stmt_ids.append(each_parent_stmt_id)
            parent_stmt_ids = new_parent_stmt_ids

        # collect in symbol bits (share immutable reference on single predecessor)
        status.in_symbol_bits = self._merge_parent_out_bits(
            frame.stmt_id_to_status, parent_stmt_ids, use_state_bits=False
        )

        if self.analysis_phase_id in [ANALYSIS_PHASE_ID.PRELIM_SEMANTICS]:
            if not frame.is_first_round[stmt_id] and status.in_symbol_bits == old_in_symbol_bits:
                return

        current_bits = status.in_symbol_bits
        out_copied = False
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        all_defined_symbols = [status.defined_symbol] + status.implicitly_defined_symbols if status.implicitly_defined_symbols else (status.defined_symbol,)
        for tmp_counter, defined_symbol_index in enumerate(all_defined_symbols):
            defined_symbol = (
                space_list[defined_symbol_index]
                if (type(defined_symbol_index) is int and 0 <= defined_symbol_index < space_len)
                else space[defined_symbol_index]
            )
            if not isinstance(defined_symbol, Symbol):
                continue
            symbol_id = defined_symbol.symbol_id
            key = SymbolDefNode(index = defined_symbol_index, symbol_id = symbol_id, stmt_id = stmt_id)
            if key in current_bits:
                continue
            if not out_copied:
                current_bits = current_bits.copy()
                out_copied = True
            current_bits = self.update_current_symbol_bit(key, frame, current_bits)

            edge_type = SYMBOL_DEPENDENCY_GRAPH_EDGE_KIND.EXPLICITLY_DEFINED
            if tmp_counter != 0:
                edge_type = SYMBOL_DEPENDENCY_GRAPH_EDGE_KIND.IMPLICITLY_DEFINED

            frame.symbol_graph.add_edge(stmt_id, key, edge_type)
            if stmt.operation != "variable_decl" and frame.state_flow_graph:
                tmp_context = frame.get_context() if self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS else None
                frame.state_flow_graph.add_edge(
                    SFGNode(
                        node_type=SFG_NODE_KIND.STMT,
                        def_stmt_id=stmt_id,
                        name=stmt.operation,
                        context=tmp_context,
                        stmt=stmt
                    ),
                    SFGNode(
                        node_type=SFG_NODE_KIND.SYMBOL,
                        index=key.index,
                        def_stmt_id=key.stmt_id,
                        node_id=key.symbol_id,
                        name=defined_symbol.name,
                        context=tmp_context,
                        ),
                    SFGEdge(
                        edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED,
                        stmt_id=stmt_id
                    )
                )

        current_bits = self._prune_dead_temp_symbol_bits(
            stmt_id, frame, status, current_bits, copy_on_mutate=not out_copied
        )
        status.out_symbol_bits = current_bits

        # check if the out bits are changed
        if self.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
            if frame.is_first_round[stmt_id]:
                self.update_used_symbols_to_symbol_graph(stmt_id, stmt, frame)
                succ = getattr(frame.cfg, "_succ", None)
                if succ is not None:
                    nbrs = succ.get(stmt_id)
                    if nbrs:
                        frame.stmts_with_symbol_update.add(nbrs)
                else:
                    frame.stmts_with_symbol_update.add(util.graph_successors(frame.cfg, stmt_id))
            else:
                self.update_symbols_if_changed(stmt_id, stmt, frame, status, old_in_symbol_bits, old_out_symbol_bits)

        elif self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS:
            self.update_symbols_if_changed(stmt_id, stmt, frame, status, old_in_symbol_bits, old_out_symbol_bits)

    def rerun_analyze_reachable_symbols(self, stmt_id, stmt, frame: ComputeFrame, result_flag: P2ResultFlag):
        status = frame.stmt_id_to_status[stmt_id]
        old_out_symbol_bits = status.out_symbol_bits
        current_bits = status.out_symbol_bits
        out_copied = False
        all_defined_symbols = status.implicitly_defined_symbols
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        for defined_symbol_index in all_defined_symbols:
            defined_symbol = (
                space_list[defined_symbol_index]
                if (type(defined_symbol_index) is int and 0 <= defined_symbol_index < space_len)
                else space[defined_symbol_index]
            )
            if not isinstance(defined_symbol, Symbol):
                continue
            symbol_id = defined_symbol.symbol_id
            key = SymbolDefNode(index=defined_symbol_index, symbol_id=symbol_id, stmt_id=stmt_id)
            if key in current_bits:
                continue
            if not out_copied:
                current_bits = current_bits.copy()
                out_copied = True
            current_bits = self.update_current_symbol_bit(key, frame, current_bits)
            frame.symbol_graph.add_edge(stmt_id, key, SYMBOL_DEPENDENCY_GRAPH_EDGE_KIND.IMPLICITLY_DEFINED)
            if frame.state_flow_graph:
                tmp_context = frame.get_context() if self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS else None
                frame.state_flow_graph.add_edge(
                    SFGNode(
                        node_type=SFG_NODE_KIND.STMT,
                        def_stmt_id=stmt_id,
                        name=stmt.operation,
                        context=tmp_context,
                        stmt=stmt
                    ),
                    SFGNode(
                        node_type=SFG_NODE_KIND.SYMBOL,
                        index=key.index,
                        def_stmt_id=key.stmt_id,
                        node_id=key.symbol_id,
                        name=defined_symbol.name,
                        context=tmp_context,
                    ),
                    SFGEdge(
                        edge_type=SFG_EDGE_KIND.SYMBOL_IS_DEFINED,
                        stmt_id=stmt_id
                    )
                )

        current_bits = self._prune_dead_temp_symbol_bits(
            stmt_id, frame, status, current_bits, copy_on_mutate=not out_copied
        )
        status.out_symbol_bits = current_bits

        # check if the out bits are changed
        self.update_symbols_if_changed(
            stmt_id, stmt, frame, status, status.in_symbol_bits, old_out_symbol_bits, result_flag.symbol_def_changed, result_flag.symbol_use_changed
        )

    def check_reachable_symbol_defs(self, stmt_id, frame: ComputeFrame, status, used_symbol_index, used_symbol: Symbol, available_symbol_defs):
        used_symbol_id = used_symbol.symbol_id
        reachable_symbol_defs = set()
        if used_symbol_id in frame.defined_symbols:
            reachable_symbol_defs = available_symbol_defs & frame.defined_symbols[used_symbol_id]
        else:
            if used_symbol_id not in frame.all_local_symbol_ids:
                if used_symbol_id not in frame.method_def_use_summary.used_external_symbol_ids:
                    frame.method_def_use_summary.used_external_symbol_ids.add(used_symbol_id)
                reachable_symbol_defs.add(
                    SymbolDefNode(symbol_id=used_symbol_id, stmt_id=stmt_id, index=used_symbol_index)
                )

        return reachable_symbol_defs

    @profile
    def update_used_symbols_to_symbol_graph(self, stmt_id, stmt, frame: ComputeFrame, only_implicitly_used_symbols=False):
        status = frame.stmt_id_to_status[stmt_id]
        available_defs = frame.symbol_bit_vector_manager.explain(status.in_symbol_bits)
        all_used_symbols = []
        if only_implicitly_used_symbols:
            all_used_symbols = status.implicitly_used_symbols
        else:
            all_used_symbols = status.used_symbols + status.implicitly_used_symbols

        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        for pos, used_symbol_index in enumerate(all_used_symbols):
            used_content = (
                space_list[used_symbol_index]
                if (type(used_symbol_index) is int and 0 <= used_symbol_index < space_len)
                else space[used_symbol_index]
            )
            if isinstance(used_content, State):
                if frame.state_flow_graph:
                    frame.state_flow_graph.add_edge(
                        SFGNode(
                            node_type=SFG_NODE_KIND.STATE,
                            index=used_symbol_index,
                            def_stmt_id=used_content.stmt_id,
                            node_id=used_content.state_id,
                            access_path=used_content.access_path
                        ),
                        SFGNode(
                            node_type=SFG_NODE_KIND.STMT,
                            def_stmt_id=stmt_id,
                            name=stmt.operation,
                            context=frame.get_context(),
                            stmt=stmt
                        ),
                        SFGEdge(
                            edge_type=SFG_EDGE_KIND.STATE_IS_USED,
                            stmt_id=stmt_id,
                            pos=pos
                        )
                    )

            elif isinstance(used_content, Symbol):
                reachable_defs = self.check_reachable_symbol_defs(stmt_id, frame, status, used_symbol_index, used_content, available_defs)
                edge_type = SYMBOL_DEPENDENCY_GRAPH_EDGE_KIND.IMPLICITLY_USED
                if not only_implicitly_used_symbols:
                    if pos < len(status.used_symbols):
                        edge_type = SYMBOL_DEPENDENCY_GRAPH_EDGE_KIND.EXPLICITLY_USED

                for tmp_key in reachable_defs:
                    if frame.symbol_graph.has_edge(tmp_key, stmt_id):
                        continue
                    frame.symbol_graph.add_edge(tmp_key, stmt_id, edge_type)
                    if tmp_key.index <= 0 or not frame.state_flow_graph:
                        continue

                    tmp_context = frame.get_context() if self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS else None
                    frame.state_flow_graph.add_edge(
                        SFGNode(
                            node_type=SFG_NODE_KIND.SYMBOL,
                            index=tmp_key.index,
                            def_stmt_id=tmp_key.stmt_id,
                            node_id=tmp_key.symbol_id,
                            name=used_content.name,
                            context=tmp_context,
                        ),
                        SFGNode(
                            node_type=SFG_NODE_KIND.STMT,
                            def_stmt_id=stmt_id,
                            name=stmt.operation,
                            context=tmp_context,
                            stmt=stmt
                        ),
                        SFGEdge(
                            edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED,
                            stmt_id=stmt_id,
                            pos=pos
                        )
                    )
