#!/usr/bin/env python3

import collections
import json
import networkx as nx

from lian.config import config
from lian.config.constants import (
    ANALYSIS_PHASE_ID,
    CONTROL_FLOW_KIND,
    EVENT_KIND,
    LIAN_INTERNAL,
    LOOP_OPERATIONS,
    SFG_EDGE_KIND,
    SFG_NODE_KIND,
    STATE_TYPE_KIND,
)
from lian.events.handler_template import EventData
from lian.util import util
from lian.util.loader import Loader
from lian.util.parallel import can_fork_parallel, run_fork_dynamic
from lian.common_structs.state_space import (
    configure_state_id_stride,
    get_global_state_id,
)
from lian.core.resolver import Resolver
from lian.core.stmt_states import StmtStates
from lian.common_structs import (
    AccessPoint,
    CallGraph,
    ComputeFrame,
    ComputeFrameStack,
    InterruptionData,
    MethodSummaryTemplate,
    NullStateFlowGraph,
    P2ResultFlag,
    SFGEdge,
    SFGNode,
    SimpleWorkList,
    SimplyGroupedMethodTypes,
    State,
    StateDefNode,
    StmtStatus,
    Symbol,
    SymbolDefNode,
)
from lian.core.prelim_semantics.reachability import ReachabilityMixin
from lian.core.prelim_semantics.summary_builder import SummaryBuilderMixin


_P2_PARALLEL_MIN_METHODS = 64
_P2_SHARDED_LOADERS = (
    "_stmt_status_p2_loader",
    "_symbol_state_space_p2_loader",
    "_symbol_state_space_summary_p2_loader",
    "_symbol_graph_p2_loader",
    "_defined_symbols_p2_loader",
    "_defined_states_p2_loader",
    "_callee_parameter_mapping_p2_loader",
    "_symbol_bit_vector_manager_p2_loader",
    "_state_bit_vector_manager_p2_loader",
)


def _merge_class_member_dicts(existing: dict, incoming: dict) -> dict:
    merged = dict(existing) if existing else {}
    for field_name, inc_val in (incoming or {}).items():
        if field_name not in merged:
            merged[field_name] = inc_val
            continue
        ext_val = merged[field_name]
        if (
            isinstance(ext_val, dict) and "__snapshots__" in ext_val
            and isinstance(inc_val, dict) and "__snapshots__" in inc_val
        ):
            snaps = list(ext_val["__snapshots__"])
            seen = {json.dumps(s, sort_keys=True, default=str) for s in snaps}
            for s in inc_val["__snapshots__"]:
                if len(snaps) >= config.MAX_FIELD_STATES:
                    break
                k = json.dumps(s, sort_keys=True, default=str)
                if k not in seen:
                    seen.add(k)
                    snaps.append(s)
            merged[field_name] = {"__snapshots__": snaps}
        elif isinstance(ext_val, set) and isinstance(inc_val, set):
            merged[field_name] = ext_val | inc_val
        else:
            merged[field_name] = inc_val
    return merged


def _p2_level_worker(p2, worker_idx, num_workers, task_iter):
    configure_state_id_stride(get_global_state_id() + worker_idx, num_workers)
    sharded_loaders = [getattr(p2.loader, name) for name in _P2_SHARDED_LOADERS]
    for loader_obj in sharded_loaders:
        loader_obj.begin_worker_shard(worker_idx, num_workers)
    members_loader = p2.loader._class_id_to_members_loader
    members_loader.begin_worker_shard(worker_idx, num_workers)

    base_analyzed = p2.analyzed_method_list
    p2.analyzed_method_list = set(base_analyzed)
    p2.call_graph = CallGraph()

    for method_ids in task_iter:
        for method_id in method_ids:
            if method_id not in p2.analyzed_method_list:
                p2.analyze_method(method_id)

    new_analyzed = p2.analyzed_method_list - base_analyzed
    tmpl_records = p2.loader._method_summary_template_loader.method_summary_records
    du_records = p2.loader._method_def_use_summary_loader.method_summary_records
    sharded_results = {
        name: loader_obj.finish_worker_shard()
        for name, loader_obj in zip(_P2_SHARDED_LOADERS, sharded_loaders)
    }
    members_shard = members_loader.finish_worker_shard()
    return {
        "sharded_loaders": sharded_results,
        "members_shard": members_shard,
        "new_analyzed": new_analyzed,
        "summary_templates": {mid: tmpl_records[mid] for mid in new_analyzed if mid in tmpl_records},
        "def_use_summaries": {mid: du_records[mid] for mid in new_analyzed if mid in du_records},
        "call_graph_edges": list(p2.call_graph.graph.edges(data="weight")),
        "next_state_id": get_global_state_id(),
    }


class P2PrelimSemanticAnalysis(ReachabilityMixin, SummaryBuilderMixin):
    def __init__(self, lian):
        self.options = lian.options
        self.complete_graph = self.options.complete_graph
        self.event_manager = lian.event_manager
        self.loader:Loader = lian.loader
        self.resolver: Resolver = lian.resolver
        self.call_graph = CallGraph()
        self.analyzed_method_list = set()
        self.analysis_phase_id = ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        self.max_analysis_round = config.MAX_ANALYSIS_ROUND_FOR_PRELIM_ANALYSIS

        # progress info for phase II
        self._p2_total_methods_set: set[int] = set()

    def get_stmt_id_to_callee_info(self, callees):
        results = {}
        for each_callee in callees or ():
            results[each_callee.stmt_id] = each_callee
        return results

    def init_compute_frame(self, frame: ComputeFrame, frame_stack, copy_p1_state_space=False):
        frame.has_been_inited = True
        frame.frame_stack = frame_stack
        method_id = frame.method_id

        if getattr(frame, "cfg", None) is None:
            frame.cfg = self.loader.get_method_cfg(method_id)
        if util.is_empty(frame.cfg):
            return None

        frame.unit_gir = self.loader.get_method_gir_viewer(method_id)

        for stmt_id in frame.unit_gir.get_all_stmt_ids():
            frame.stmt_counters[stmt_id] = config.FIRST_ROUND
            frame.is_first_round[stmt_id] = True

        frame.stmt_state_analysis = StmtStates(
            analysis_phase_id = self.analysis_phase_id,
            event_manager = self.event_manager,
            loader = self.loader,
            resolver = self.resolver,
            compute_frame = frame,
            call_graph = self.call_graph,
            analyzed_method_list = self.analyzed_method_list,
            complete_graph=self.options.complete_graph,
        )

        frame.stmt_worklist = SimpleWorkList(graph = frame.cfg)
        frame.stmt_worklist.add(util.find_cfg_first_nodes(frame.cfg))
        frame.stmts_with_symbol_update.add(util.find_cfg_first_nodes(frame.cfg))

        # avoid changing the content of the loader
        frame.stmt_id_to_status = self.loader.get_stmt_status_p1(method_id)
        if copy_p1_state_space:
            frame.symbol_state_space = self.loader.get_symbol_state_space_p1_copy(
                method_id
            )
        else:
            frame.symbol_state_space = self.loader.get_symbol_state_space_p1(
                method_id
            )
        if util.is_empty(frame.symbol_state_space):
            return None

        frame.stmt_id_to_callee_info = self.get_stmt_id_to_callee_info(
            self.loader.get_method_internal_callees(method_id)
        )
        frame.method_def_use_summary = self.loader.get_method_def_use_summary(method_id)
        frame.all_local_symbol_ids = frame.method_def_use_summary.local_symbol_ids

        self.adjust_defined_symbols_and_init_bit_vector(frame, method_id)
        self.adjust_defined_states_and_init_bit_vector(frame, method_id)
        self._compute_dead_temp_pruning_plan(frame)
        if self.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
            self.loader.evict_p1_decoded_method(method_id)

        return frame

    def get_used_symbol_indexes(self, stmt_id, frame: ComputeFrame, status: StmtStatus):
        available_defs = frame.symbol_bit_vector_manager.explain(status.in_symbol_bits)
        all_used_symbols = status.used_symbols + status.implicitly_used_symbols if status.implicitly_used_symbols else status.used_symbols
        all_reachable_defs = set()
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        for used_symbol_index in all_used_symbols:
            used_symbol = (
                space_list[used_symbol_index]
                if (type(used_symbol_index) is int and 0 <= used_symbol_index < space_len)
                else space[used_symbol_index]
            )
            if not isinstance(used_symbol, Symbol):
                continue
            all_reachable_defs.update(
                self.check_reachable_symbol_defs(stmt_id, frame, status, used_symbol_index, used_symbol, available_defs)
            )

        available_indexes = set()
        for node in all_reachable_defs:
            if not isinstance(node, SymbolDefNode):
                continue
            if node.stmt_id <= 0:
                continue
            available_indexes.add(node.index)

        return available_indexes

    def group_used_symbol_id_to_indexes(self, available_indexes, frame: ComputeFrame):
        result = {}
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        for index in available_indexes:
            used_symbol = space_list[index] if (type(index) is int and 0 <= index < space_len) else space[index]
            if not isinstance(used_symbol, Symbol):
                continue
            symbol_id = used_symbol.symbol_id
            if symbol_id not in result:
                result[symbol_id] = set()
            result[symbol_id].add(index)
        return result

    def collect_in_state_bits(self, stmt_id, stmt, frame: ComputeFrame):
        pred = getattr(frame.cfg, "_pred", None)
        parent_stmt_ids = pred.get(stmt_id, ()) if pred is not None else util.graph_predecessors(frame.cfg, stmt_id)
        if stmt.operation in LOOP_OPERATIONS:
            new_parent_stmt_ids = []
            for each_parent_stmt_id in parent_stmt_ids:
                edge_weight = util.get_graph_edge_weight(frame.cfg, each_parent_stmt_id, stmt_id)
                if frame.stmt_counters[stmt_id] == config.FIRST_ROUND and edge_weight != CONTROL_FLOW_KIND.LOOP_BACK:
                    new_parent_stmt_ids.append(each_parent_stmt_id)
                elif frame.stmt_counters[stmt_id] != config.FIRST_ROUND and edge_weight == CONTROL_FLOW_KIND.LOOP_BACK:
                    new_parent_stmt_ids.append(each_parent_stmt_id)
            parent_stmt_ids = new_parent_stmt_ids

        return self._merge_parent_out_bits(
            frame.stmt_id_to_status, parent_stmt_ids, use_state_bits=True
        )

    def group_in_states(self, stmt_id, stmt, in_symbol_indexes, frame: ComputeFrame, status):
        stmt_sfg_node = None
        stmt_in_symbol_indexes = None
        symbol_id_to_used_positions = None

        # all_in_states are all states of used symbols
        # all_in_states -> align -> status.used_symbols
        symbol_id_to_state_index = {}
        available_state_defs = None
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        for each_in_symbol_index in in_symbol_indexes:
            each_in_symbol = (
                space_list[each_in_symbol_index]
                if (type(each_in_symbol_index) is int and 0 <= each_in_symbol_index < space_len)
                else space[each_in_symbol_index]
            )
            if not isinstance(each_in_symbol, Symbol):
                continue

            symbol_id = each_in_symbol.symbol_id
            if available_state_defs is None:
                available_state_defs = frame.state_bit_vector_manager.explain(status.in_state_bits)
            latest_state_index_set = self.resolver.collect_newest_states_by_state_indexes(
                frame, stmt_id, each_in_symbol.states, available_state_defs
            )
            if latest_state_index_set:
                util.add_to_dict_with_default_set(symbol_id_to_state_index, symbol_id, latest_state_index_set)

                if self.is_global_phase_first_round(stmt_id, frame):
                    tmp_context = frame.get_context()
                    used_symbol_node = SFGNode(
                        node_type=SFG_NODE_KIND.SYMBOL,
                        def_stmt_id=each_in_symbol.stmt_id,
                        index=each_in_symbol_index,
                        node_id=each_in_symbol.symbol_id,
                        name=each_in_symbol.name,
                        context=tmp_context,
                    )
                    symbol_state_sfg_edge = SFGEdge(
                        edge_type=SFG_EDGE_KIND.SYMBOL_STATE,
                        stmt_id=stmt_id,
                    )
                    used_symbol_out_nodes = util.graph_successors(frame.state_flow_graph.graph, used_symbol_node)
                    contain_state_flag = False
                    for each_node in used_symbol_out_nodes:
                        if each_node.node_type == SFG_NODE_KIND.STATE:
                            if each_node.index in latest_state_index_set:
                                contain_state_flag = True
                                break
                    if not contain_state_flag:
                        for state_index in latest_state_index_set:
                            tmp_state = frame.symbol_state_space[state_index]
                            if not isinstance(tmp_state, State):
                                continue

                            frame.state_flow_graph.add_edge(
                                used_symbol_node,
                                SFGNode(
                                    node_type=SFG_NODE_KIND.STATE,
                                    def_stmt_id=tmp_state.stmt_id,
                                    index=state_index,
                                    node_id=tmp_state.state_id,
                                    access_path=tmp_state.access_path,
                                ),
                                symbol_state_sfg_edge
                            )

                    if stmt_sfg_node is None:
                        stmt_sfg_node = SFGNode(
                            node_type=SFG_NODE_KIND.STMT,
                            def_stmt_id=stmt_id,
                            name=stmt.operation,
                            context=frame.get_context(),
                            stmt=stmt
                        )
                    if stmt_in_symbol_indexes is None:
                        stmt_in_symbol_indexes = {
                            each_node.index
                            for each_node in util.graph_predecessors(
                                frame.state_flow_graph.graph, stmt_sfg_node
                            )
                            if each_node.node_type == SFG_NODE_KIND.SYMBOL
                        }
                    if each_in_symbol_index not in stmt_in_symbol_indexes:
                        if symbol_id_to_used_positions is None:
                            symbol_id_to_used_positions = {}
                            for tmp_pos, tmp_used_symbol_index in enumerate(status.used_symbols + status.implicitly_used_symbols):
                                tmp_used_symbol = frame.symbol_state_space[tmp_used_symbol_index]
                                if isinstance(tmp_used_symbol, Symbol):
                                    symbol_id_to_used_positions.setdefault(tmp_used_symbol.symbol_id, []).append(tmp_pos)
                        for tmp_pos in symbol_id_to_used_positions.get(used_symbol_node.node_id, ()):
                            frame.state_flow_graph.add_edge(
                                used_symbol_node,
                                stmt_sfg_node,
                                SFGEdge(
                                    edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED,
                                    stmt_id=stmt_id,
                                    pos=tmp_pos,
                                )
                            )
                            stmt_in_symbol_indexes.add(each_in_symbol_index)

        for symbol_id, each_symbol_in_states in symbol_id_to_state_index.items():
            # 对每个symbol的in_states按state_id合并一次，并将fusion_state添加到status.defined_states中
            state_id_to_indexes = self.group_states_with_state_ids(frame, each_symbol_in_states)
            for state_id, states_with_same_id in state_id_to_indexes.items():
                fusion_state = frame.stmt_state_analysis.fuse_states_to_one_state(states_with_same_id, stmt_id, stmt, status)
                each_symbol_in_states -= states_with_same_id
                each_symbol_in_states |= fusion_state
            if (
                config.MAX_FIELD_STATES > 0
                and len(each_symbol_in_states) > config.MAX_FIELD_STATES
                and hasattr(frame.stmt_state_analysis, "widen_state_indexes")
            ):
                symbol_id_to_state_index[symbol_id] = frame.stmt_state_analysis.widen_state_indexes(
                    each_symbol_in_states, config.MAX_FIELD_STATES, stmt_id, stmt, status
                )
        return symbol_id_to_state_index

    def generate_external_symbol_states(self, frame: ComputeFrame, stmt_id, symbol_id, used_symbol, method_summary):
        if (
            self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
            and used_symbol.name == LIAN_INTERNAL.THIS
            and frame.this_state_set
        ):
            valid = set()
            for idx in frame.this_state_set:
                st = frame.symbol_state_space[idx]
                if isinstance(st, State):
                    valid.add(idx)
                    frame.initial_state_to_external_symbol[st.state_id] = symbol_id
            if valid:
                if len(valid) == 1:
                    frame.external_symbol_id_to_initial_state_index[symbol_id] = next(iter(valid))
                return valid
        if self.loader.is_method_decl(symbol_id):
            new_state = State(
                stmt_id = stmt_id,
                source_symbol_id = symbol_id,
                data_type = LIAN_INTERNAL.METHOD_DECL,
                state_type = STATE_TYPE_KIND.REGULAR,
                value = symbol_id,
            )
            new_state.access_path = [AccessPoint(key=used_symbol.name, state_id=new_state.state_id)]
        elif self.loader.is_class_decl(symbol_id):
            new_state = State(
                stmt_id = stmt_id,
                source_symbol_id = symbol_id,
                data_type = LIAN_INTERNAL.CLASS_DECL,
                state_type = STATE_TYPE_KIND.REGULAR,
                value = symbol_id
            )
            new_state.access_path = [AccessPoint(key=used_symbol.name, state_id=new_state.state_id)]
        elif callable(getattr(self.loader, "is_namespace_decl", None)) and self.loader.is_namespace_decl(symbol_id):
            new_state = State(
                stmt_id = stmt_id,
                source_symbol_id = symbol_id,
                data_type = LIAN_INTERNAL.NAMESPACE_DECL,
                state_type = STATE_TYPE_KIND.REGULAR,
                value = symbol_id,
            )
            new_state.access_path = [AccessPoint(key=used_symbol.name, state_id=new_state.state_id)]
        elif self.loader.is_unit_id(symbol_id):
            new_state = State(
                stmt_id = stmt_id,
                source_symbol_id = symbol_id,
                data_type = LIAN_INTERNAL.UNIT,
                state_type = STATE_TYPE_KIND.REGULAR,
                value = symbol_id
            )
            new_state.access_path = [AccessPoint(key=used_symbol.name, state_id=new_state.state_id)]
        else:
            new_state = State(
                stmt_id = stmt_id,
                source_symbol_id = symbol_id,
                state_type = STATE_TYPE_KIND.ANYTHING
            )
            new_state.access_path = [AccessPoint(key=used_symbol.name, state_id=new_state.state_id)]

        if used_symbol.name == LIAN_INTERNAL.THIS:
            new_state.data_type = LIAN_INTERNAL.THIS

        # util.add_to_dict_with_default_set(frame.used_external_symbol_id_to_state_id_set, symbol_id, new_state.state_id)
        index = frame.symbol_state_space.add(new_state)
        frame.initial_state_to_external_symbol[new_state.state_id] = symbol_id
        frame.external_symbol_id_to_initial_state_index[symbol_id] = index
        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_GENERATE_EXTERNAL_STATES, frame.lang):
            event = EventData(
                frame.lang,
                EVENT_KIND.P2STATE_GENERATE_EXTERNAL_STATES,
                {
                    "stmt_id": stmt_id,
                    "frame": frame,
                    "state_analysis": self,
                    "symbol_id": symbol_id,
                    "new_state": new_state,
                    "external_state_index": index
                }
            )
            self.event_manager.notify(event)

        status = frame.stmt_id_to_status[stmt_id]
        util.add_to_dict_with_default_set(
            frame.defined_states,
            new_state.state_id,
            StateDefNode(index=index, state_id=new_state.state_id, stmt_id=stmt_id)
        )
        status.defined_states.add(index)

        return {index}

    def collect_external_symbol_states(self, frame, stmt_id, stmt, symbol_id, summary_template: MethodSummaryTemplate, old_key_state_indexes: set):
        if symbol_id in summary_template.key_dynamic_content:
            return old_key_state_indexes

        return_indexes = summary_template.used_external_symbols[symbol_id].copy()
        return return_indexes

    def complete_in_states_and_check_continue_flag(self, stmt_id, frame: ComputeFrame, stmt, status, in_states, method_summary: MethodSummaryTemplate):
        if stmt.operation == "parameter_decl":
            return True

        # TODO：暂时注释。global阶段如果一条call语句在这return了，会导致其找不到callee。
        # if stmt_id not in frame.stmts_with_symbol_update:
        #     return False

        # 如果已经达到最大轮数，则不继续分析
        if frame.stmt_counters[stmt_id] >= self.max_analysis_round:
            return False

        change_flag = False
        if frame.is_first_round[stmt_id]:
            change_flag = True

        all_used = status.used_symbols + status.implicitly_used_symbols if status.implicitly_used_symbols else status.used_symbols
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        for used_symbol_pos, used_symbol_index in enumerate(all_used):
            used_symbol = (
                space_list[used_symbol_index]
                if (type(used_symbol_index) is int and 0 <= used_symbol_index < space_len)
                else space[used_symbol_index]
            )
            if not isinstance(used_symbol, Symbol):
                continue

            symbol_id = used_symbol.symbol_id
            # This symbol is from locals
            need_update = False
            if symbol_id in in_states:
                if len(in_states[symbol_id]) == 0:
                    need_update = True
                else:
                    if not change_flag:
                        if used_symbol.states != in_states[symbol_id]:
                            change_flag = True
                    used_symbol.states = in_states[symbol_id]

            if need_update or symbol_id not in in_states:
                if symbol_id not in method_summary.used_external_symbols:
                    change_flag = True
                    state_indexes = self.generate_external_symbol_states(frame, stmt_id, symbol_id, used_symbol, method_summary)
                    method_summary.used_external_symbols[symbol_id] = state_indexes

                    # add one edge from symbol to states
                    if frame.state_flow_graph:
                        tmp_context = None
                        if self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS:
                            tmp_context = frame.get_context()
                        used_symbol_node = SFGNode(
                            node_type=SFG_NODE_KIND.SYMBOL,
                            def_stmt_id=used_symbol.stmt_id,
                            index=used_symbol_index,
                            node_id=used_symbol.symbol_id,
                            name=used_symbol.name,
                            context=tmp_context,
                        )
                        stmt_node = SFGEdge(
                            edge_type=SFG_EDGE_KIND.SYMBOL_STATE,
                            stmt_id=stmt_id,
                        )
                        for state_index in state_indexes:
                            tmp_state = frame.symbol_state_space[state_index]
                            if not isinstance(tmp_state, State):
                                continue

                            frame.state_flow_graph.add_edge(
                                used_symbol_node,
                                SFGNode(
                                    node_type=SFG_NODE_KIND.STATE,
                                    def_stmt_id=tmp_state.stmt_id,
                                    index=state_index,
                                    node_id=tmp_state.state_id,
                                    access_path=tmp_state.access_path,
                                ),
                                stmt_node
                            )

                            frame.state_flow_graph.add_edge(
                                used_symbol_node,
                                SFGNode(
                                    node_type=SFG_NODE_KIND.STMT,
                                    def_stmt_id=stmt_id,
                                    name=stmt.operation,
                                    context=tmp_context,
                                    stmt=stmt,
                                ),
                                SFGEdge(
                                    edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED,
                                    stmt_id=stmt_id,
                                    pos=used_symbol_pos
                                )
                            )

                new_state_indexes = set()
                for index in method_summary.used_external_symbols[symbol_id]:
                    new_state_indexes.add(index)
                in_states[symbol_id] = new_state_indexes
                used_symbol.states = new_state_indexes

        if self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS and stmt.operation in ["call_stmt", "object_call_stmt"]:
            return True
        return change_flag

    def get_next_stmts_for_state_analysis(self, stmt_id, symbol_graph):
        succ = getattr(symbol_graph, "_succ", None)
        if succ is not None:
            nbrs = succ.get(stmt_id)
            if not nbrs:
                return set()
            results = set()
            for tmp_id in nbrs:
                tmp_nbrs = succ.get(tmp_id)
                if tmp_nbrs:
                    results.update(tmp_nbrs)
            return results
        if not symbol_graph.has_node(stmt_id):
            return set()

        results = set()
        for tmp_id in util.graph_successors(symbol_graph, stmt_id):
            for tmp_stmt in util.graph_successors(symbol_graph, tmp_id):
                results.add(tmp_stmt)

        return results

    def unset_states_of_defined_symbol(self, stmt_id, frame: ComputeFrame, status: StmtStatus):
        defined_symbol = frame.symbol_state_space[status.defined_symbol]
        if isinstance(defined_symbol, Symbol):
            defined_symbol.states = set()
        status.implicitly_defined_symbols = []

    def restore_states_of_defined_symbol_and_status(
        self, stmt_id, frame: ComputeFrame, status: StmtStatus, old_defined_symbol_states, old_implicitly_defined_symbols, old_status_defined_states
    ):
        defined_symbol = frame.symbol_state_space[status.defined_symbol]
        if isinstance(defined_symbol, Symbol):
            defined_symbol.states = old_defined_symbol_states
        status.implicitly_defined_symbols = old_implicitly_defined_symbols
        status.defined_states = old_status_defined_states

    def adjust_computation_results(self, stmt_id, frame, status: StmtStatus, old_index_ceiling):
        available_state_defs = frame.state_bit_vector_manager.explain(status.in_state_bits)
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        def_syms = [status.defined_symbol, *status.implicitly_defined_symbols] if status.implicitly_defined_symbols else (status.defined_symbol,)
        for defined_symbol_index in def_syms:
            defined_symbol = (
                space_list[defined_symbol_index]
                if (type(defined_symbol_index) is int and 0 <= defined_symbol_index < space_len)
                else space[defined_symbol_index]
            )
            if not isinstance(defined_symbol, Symbol):
                continue
            adjusted_states = self.resolver.collect_newest_states_by_state_indexes(
                frame, stmt_id, defined_symbol.states, available_state_defs, old_index_ceiling
            )

            defined_symbol.states = adjusted_states

        adjusted_states = self.resolver.collect_newest_states_by_state_indexes(
            frame, stmt_id, status.defined_states, available_state_defs, old_index_ceiling
        )

        status.defined_states = adjusted_states

    @profile
    def add_sfg_edge_of_defined_symbol_to_state(self, stmt_id, stmt, status, frame:ComputeFrame, old_defined_symbol_states):
        if not frame.state_flow_graph or stmt.operation == "variable_decl":
            return
        for each_symbol_index in [status.defined_symbol, *status.implicitly_defined_symbols]:
            defined_symbol = frame.symbol_state_space[each_symbol_index]
            if not isinstance(defined_symbol, Symbol):
                continue
            for each_state_index in defined_symbol.states:
                if each_state_index == -1:
                    continue
                
                if each_state_index in old_defined_symbol_states:
                    continue

                state = frame.symbol_state_space[each_state_index]
                if not isinstance(state, State):
                    continue
                tmp_context = None
                if self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS:
                    tmp_context = frame.get_context()

                frame.state_flow_graph.add_edge(
                    SFGNode(
                        node_type=SFG_NODE_KIND.SYMBOL,
                        def_stmt_id=defined_symbol.stmt_id,
                        index=each_symbol_index,
                        node_id=defined_symbol.symbol_id,
                        name=defined_symbol.name,
                        context=tmp_context,
                    ),
                    SFGNode(
                        node_type=SFG_NODE_KIND.STATE,
                        def_stmt_id=state.stmt_id,
                        index=each_state_index,
                        node_id=state.state_id,
                        access_path=state.access_path,
                    ),
                    SFGEdge(
                        edge_type=SFG_EDGE_KIND.SYMBOL_STATE,
                        stmt_id=stmt_id,
                    )
                )

    def is_global_phase_first_round(self, stmt_id, frame):
        if self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS:
            if frame.is_first_round[stmt_id]:
                return True
        return False

    @profile
    def compute_stmt_states(self, stmt_id, stmt, frame: ComputeFrame):
        status = frame.stmt_id_to_status[stmt_id]
        in_states = {}
        symbol_graph = frame.symbol_graph.graph

        frame.latest_source_cache = {}

        if not symbol_graph.has_node(stmt_id) :
            status.in_state_bits = self.collect_in_state_bits(stmt_id, stmt, frame)
            status.out_state_bits = status.in_state_bits
            return P2ResultFlag()

        # collect in state bits
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        old_defined_symbol_states = set()
        def_idx = status.defined_symbol
        defined_symbol = space_list[def_idx] if (type(def_idx) is int and 0 <= def_idx < space_len) else space[def_idx]
        if isinstance(defined_symbol, Symbol):
            old_defined_symbol_states = defined_symbol.states
        old_status_defined_states = status.defined_states
        old_in_state_bits = status.in_state_bits
        old_index_ceiling = space_len
        old_implicitly_defined_symbols = status.implicitly_defined_symbols.copy()
        old_implicitly_used_symbols = status.implicitly_used_symbols.copy()
        status.in_state_bits = self.collect_in_state_bits(stmt_id, stmt, frame)
        # reset defined_states
        status.defined_states = set()
        # collect in state

        in_symbol_indexes = self.get_used_symbol_indexes(stmt_id, frame, status)
        used_symbol_id_to_indexes = self.group_used_symbol_id_to_indexes(in_symbol_indexes, frame)
        in_states = self.group_in_states(stmt_id, stmt, in_symbol_indexes, frame, status)
        method_summary = frame.method_summary_template
        continue_flag = self.complete_in_states_and_check_continue_flag(stmt_id, frame, stmt, status, in_states, method_summary)
        if not continue_flag:
            self.restore_states_of_defined_symbol_and_status(stmt_id, frame, status, old_defined_symbol_states, old_implicitly_defined_symbols, old_status_defined_states)
            if status.in_state_bits != old_in_state_bits:
                if old_status_defined_states or getattr(frame, "dead_temp_state_owners_after_stmt", None):
                    self.update_out_states(stmt_id, frame, status, old_index_ceiling, old_status_defined_states)
                else:
                    status.out_state_bits = status.in_state_bits
            return P2ResultFlag()

        self.unset_states_of_defined_symbol(stmt_id, frame, status)
        util.debug("before stmt_state_analysis")
        change_flag: P2ResultFlag = frame.stmt_state_analysis.run(stmt_id, stmt, status, in_states, used_symbol_id_to_indexes)
        if change_flag is None:
            change_flag = P2ResultFlag()

        self.adjust_computation_results(stmt_id, frame, status, old_index_ceiling)
        self._fuse_duplicate_defined_states(stmt_id, stmt, frame, status)
        util.debug("after adjust_computation_results")
        new_out_states = self.update_out_states(stmt_id, frame, status, old_index_ceiling)

        new_defined_symbol_states = set()
        cur_def_idx = status.defined_symbol
        cur_len = len(space_list)
        defined_symbol = space_list[cur_def_idx] if (type(cur_def_idx) is int and 0 <= cur_def_idx < cur_len) else space[cur_def_idx]
        if isinstance(defined_symbol, Symbol):
            new_defined_symbol_states = defined_symbol.states

        if new_out_states:
            change_flag.state_changed = True

        if new_defined_symbol_states != old_defined_symbol_states:
            change_flag.state_changed = True

        if status.implicitly_defined_symbols != old_implicitly_defined_symbols:
            change_flag.symbol_def_changed = True

        if status.implicitly_used_symbols != old_implicitly_used_symbols:
            change_flag.symbol_use_changed = True

        if change_flag.state_changed:
            frame.stmts_with_symbol_update.add(
                self.get_next_stmts_for_state_analysis(stmt_id, symbol_graph)
            )

        if frame.state_flow_graph and (change_flag.state_changed or change_flag.symbol_def_changed):
            self.add_sfg_edge_of_defined_symbol_to_state(stmt_id, stmt, status, frame, old_defined_symbol_states)

        return change_flag

    @profile
    def analyze_stmts(self, frame: ComputeFrame):
        # perf counters (debug only)
        check_budget = (
            self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
            and config.MAX_ENTRY_SECONDS > 0
            and hasattr(self, "_entry_budget_exhausted")
        )
        step_counter = 0
        while len(frame.stmt_worklist) != 0:
            if check_budget:
                step_counter += 1
                if (step_counter & 0x3F) == 0 and self._entry_budget_exhausted(
                    frame.method_id, frame.symbol_state_space
                ):
                    break
            stmt_id = frame.stmt_worklist.peek()
            if stmt_id <= 0 or stmt_id not in frame.stmt_counters:
                frame.stmt_worklist.pop()
                continue

            stmt = frame.unit_gir.get_stmt_by_id(stmt_id)
            if stmt is None:
                frame.stmt_worklist.pop()
                continue
            if stmt_id in frame.loop_total_rounds:
                if frame.stmt_counters[stmt_id] <= frame.loop_total_rounds[stmt_id]:
                    frame.stmts_with_symbol_update.add(stmt_id)
                else:
                    frame.stmt_worklist.pop()
                    continue
            else:
                if frame.stmt_counters[stmt_id] >= self.max_analysis_round:
                    frame.stmt_worklist.pop()
                    continue

            if self.options.debug:
                util.debug(f"-----analyzing stmt <{stmt_id}> of method <{frame.method_id}> operation is {stmt.operation}-----")

            if frame.interruption_flag:
                frame.interruption_flag = False
            else:
                # compute in/out bits
                self.analyze_reachable_symbols(stmt_id, stmt, frame)

            # according to symbol_graph, compute the state flow of current statement
            result_flag = self.compute_stmt_states(stmt_id, stmt, frame)
            frame.stmts_with_symbol_update.remove(stmt_id)
            # check if interruption is enabled
            if result_flag.interruption_flag:
                return result_flag

            # re-analyze def/use
            if result_flag.symbol_def_changed or result_flag.symbol_use_changed:
                # change out_bit to reflect implicitly_defined_symbols
                self.rerun_analyze_reachable_symbols(stmt_id, stmt, frame, result_flag)
                # update method def/use
                self.update_method_def_use_summary(stmt_id, frame)

            frame.stmt_worklist.pop()
            succ = getattr(frame.cfg, "_succ", None)
            if succ is not None:
                nbrs = succ.get(stmt_id)
                if nbrs:
                    frame.stmt_worklist.add(nbrs)
            else:
                frame.stmt_worklist.add(util.graph_successors(frame.cfg, stmt_id))
            frame.stmt_counters[stmt_id] += 1
            frame.is_first_round[stmt_id] = False

    def _make_p2_sfg(self, method_id):
        options = getattr(self, "options", None)
        if options is not None and (
            getattr(options, "debug", False)
            or getattr(options, "complete_graph", False)
            or getattr(options, "graph", False)
        ):
            return None
        return NullStateFlowGraph(method_id)

    @profile
    def analyze_method(self, method_id):
        current_frame = ComputeFrame(method_id=method_id, loader=self.loader, state_flow_graph=self._make_p2_sfg(method_id))
        frame_stack = ComputeFrameStack().add(current_frame)
        while len(frame_stack) != 0:
            frame = frame_stack.peek()


            if not frame.has_been_inited:
                if not self.options.quiet and getattr(self.options, "output_format", "text") == "text":
                    print(f"Analyzing <method {frame.method_id}>")
                if self.init_compute_frame(frame, frame_stack) is None:
                    self.analyzed_method_list.add(frame.method_id)
                    frame_stack.pop()
                    continue

            result: P2ResultFlag = self.analyze_stmts(frame)
            if result is not None and result.interruption_flag and result.interruption_data:
                # here an interruption is faced
                # create a new frame and add it to the stack
                frame.interruption_flag = True
                data:InterruptionData = result.interruption_data
                if not self.options.quiet and getattr(self.options, "output_format", "text") == "text":
                    print(f"Interrupt! Now handle unsolved_callee_ids: {data.callee_ids}")
                if len(data.callee_ids) != 0:
                    frame.stmts_with_symbol_update.add(data.call_stmt_id)
                    for callee_id in data.callee_ids:
                        if callee_id not in self.analyzed_method_list:
                            new_frame = ComputeFrame(
                                method_id = callee_id,
                                caller_id = data.caller_id,
                                call_stmt_id = data.call_stmt_id,
                                loader = self.loader,
                                state_flow_graph = self._make_p2_sfg(callee_id),
                            )
                            frame_stack.add(new_frame)
                # new_frame = ComputeFrame(method_id = data.method_id, caller_id = data.caller_id, call_stmt_id = data.call_stmt_id, loader = self.loader)
                # frame_stack.add(new_frame)
                continue

            # Current frame is done, pop it
            # save the result
            self.analyzed_method_list.add(frame.method_id)

            self.generate_and_save_analysis_summary(frame, frame.method_summary_template)
            self.loader.save_stmt_status_p2(frame.method_id, frame.stmt_id_to_status)
            if self.options.debug:
                self.loader.save_symbol_bit_vector_p2(frame.method_id, frame.symbol_bit_vector_manager)
                self.loader.save_state_bit_vector_p2(frame.method_id, frame.state_bit_vector_manager)
            self.loader.save_symbol_state_space_p2(frame.method_id, frame.symbol_state_space)
            self.loader.save_method_symbol_graph_p2(frame.method_id, frame.symbol_graph.graph)
            self.loader.save_method_defined_symbols_p2(frame.method_id, frame.defined_symbols)
            self.loader.save_method_defined_states_p2(frame.method_id, frame.defined_states)
            self.loader.save_method_def_use_summary(frame.method_id, frame.method_def_use_summary)
            if frame.state_flow_graph:
                self.save_graph_to_dot(frame.state_flow_graph.graph, frame.method_id, self.analysis_phase_id, frame.symbol_state_space)

            if frame.method_id not in self._p2_total_methods_set:
                self._p2_total_methods_set.add(frame.method_id)

            frame_stack.pop()
            frame.stmt_state_analysis = None
            frame.frame_stack = None

    def sort_methods_by_unit_id(self, methods):
        return sorted(methods, key=lambda method: (self.loader.convert_method_id_to_unit_id(method), method))

    def reversed_methods_by_unit_id(self, methods):
        return reversed(self.sort_methods_by_unit_id(methods))

    def _build_unit_scc_levels(self, methods, num_workers):
        unit_to_methods = collections.defaultdict(list)
        orphan_methods = []
        for mid in methods:
            uid = self.loader.convert_method_id_to_unit_id(mid)
            if uid > 0:
                unit_to_methods[uid].append(mid)
            else:
                orphan_methods.append(mid)

        orphan_methods.sort(reverse=True)
        for uid in unit_to_methods:
            unit_to_methods[uid].sort(reverse=True)

        method_to_unit = {
            mid: uid for uid, mids in unit_to_methods.items() for mid in mids
        }
        bcg_unit_graph = nx.DiGraph()
        bcg_unit_graph.add_nodes_from(unit_to_methods.keys())
        bcg = self.loader.get_classified_method_call()
        if bcg is not None and bcg.graph is not None:
            for u, v in bcg.graph.edges():
                uu = method_to_unit.get(u)
                uv = method_to_unit.get(v)
                if uu is not None and uv is not None and uu != uv:
                    bcg_unit_graph.add_edge(uu, uv)

        def _condense_levels(g):
            if g.number_of_nodes() == 0:
                return [], 0
            cond = nx.condensation(g)
            scc_level = {}
            for scc_id in reversed(list(nx.topological_sort(cond))):
                succs = list(cond.successors(scc_id))
                scc_level[scc_id] = 0 if not succs else 1 + max(scc_level[s] for s in succs)
            max_lvl = max(scc_level.values()) if scc_level else -1
            levels = [[] for _ in range(max_lvl + 1)]
            max_scc_methods = 0
            for scc_id, lvl in scc_level.items():
                members = tuple(sorted(cond.nodes[scc_id]["members"], reverse=True))
                scc_m = sum(len(unit_to_methods[u]) for u in members)
                if scc_m > max_scc_methods:
                    max_scc_methods = scc_m
                levels[lvl].append(members)
            return levels, max_scc_methods

        chosen_levels, _ = _condense_levels(bcg_unit_graph)
        imp_deps = self.loader.get_import_deps()
        if imp_deps is not None and imp_deps.number_of_edges() > 0:
            comb = bcg_unit_graph.copy()
            for uu, uv in imp_deps.edges():
                if uu in unit_to_methods and uv in unit_to_methods and uu != uv:
                    comb.add_edge(uu, uv)
            comb_levels, comb_max_scc = _condense_levels(comb)
            if comb_max_scc <= max(512, len(methods) // (num_workers * 2)) and len(comb_levels) <= 6:
                chosen_levels = comb_levels

        split_limit = max(512, len(methods) // 2)
        final_levels = []
        for lvl_tasks in chosen_levels:
            expanded = []
            for scc_units in lvl_tasks:
                if len(scc_units) > 1 and sum(len(unit_to_methods[u]) for u in scc_units) > split_limit:
                    expanded.extend((u,) for u in scc_units)
                else:
                    expanded.append(scc_units)
            final_levels.append(expanded)

        max_levels = 6
        if len(final_levels) > max_levels:
            lvl_counts = [
                sum(len(unit_to_methods[u]) for scc in lvl for u in scc)
                for lvl in final_levels
            ]
            while len(final_levels) > max_levels:
                best_i = min(
                    range(len(final_levels) - 1),
                    key=lambda i: lvl_counts[i] + lvl_counts[i + 1],
                )
                final_levels[best_i] = final_levels[best_i] + final_levels[best_i + 1]
                lvl_counts[best_i] += lvl_counts[best_i + 1]
                del final_levels[best_i + 1]
                del lvl_counts[best_i + 1]

        return orphan_methods, final_levels, unit_to_methods

    def _merge_p2_worker_results(self, results):
        members_loader = self.loader._class_id_to_members_loader
        tmpl_loader = self.loader._method_summary_template_loader
        if hasattr(tmpl_loader, "_ensure_restored"):
            tmpl_loader._ensure_restored()
        tmpl_records = tmpl_loader.method_summary_records
        du_loader = self.loader._method_def_use_summary_loader
        if hasattr(du_loader, "_ensure_restored"):
            du_loader._ensure_restored()
        du_records = du_loader.method_summary_records
        for ldr in (tmpl_loader, du_loader):
            cache = getattr(ldr, "_normalized_summary_cache", None)
            if hasattr(cache, "clean"):
                cache.clean()
            elif isinstance(cache, dict):
                cache.clear()

        written_class_ids_so_far = set()
        merged_conflicts = {}
        max_next_state_id = get_global_state_id()

        for res in results:
            for name in _P2_SHARDED_LOADERS:
                written, next_bundle_id = res["sharded_loaders"][name]
                getattr(self.loader, name).merge_worker_shard(written, next_bundle_id)

            written_members, members_next_bid = res["members_shard"]
            if written_members:
                conflicts = [cid for cid in written_members if cid in written_class_ids_so_far]
                prev_snapshots = {}
                for cid in conflicts:
                    prev_val = merged_conflicts.get(cid)
                    if prev_val is None:
                        prev_val = members_loader.get_item_by_id(cid) or {}
                    prev_snapshots[cid] = dict(prev_val)

                members_loader.merge_worker_shard(written_members, members_next_bid)
                for cid in conflicts:
                    incoming = members_loader.get_item_by_id(cid) or {}
                    merged_conflicts[cid] = _merge_class_member_dicts(prev_snapshots[cid], incoming)
                written_class_ids_so_far.update(written_members.keys())

            self.analyzed_method_list.update(res["new_analyzed"])
            self._p2_total_methods_set.update(res["new_analyzed"])
            if res["summary_templates"]:
                tmpl_records.update(res["summary_templates"])
                tmpl_loader._missing_ids.difference_update(res["summary_templates"].keys())
                tmpl_loader._dirty = True
            if res["def_use_summaries"]:
                du_records.update(res["def_use_summaries"])
                du_loader._missing_ids.difference_update(res["def_use_summaries"].keys())
                du_loader._dirty = True
            for u, v, w in res["call_graph_edges"]:
                self.call_graph.add_edge(u, v, w)
            if res["next_state_id"] > max_next_state_id:
                max_next_state_id = res["next_state_id"]

        for cid, merged_dict in merged_conflicts.items():
            members_loader.save(cid, merged_dict)

        du_loader._normalized_summary_cache.clean()
        configure_state_id_stride(max_next_state_id, 1)

    def _run_methods_parallel(self, methods, num_workers):
        if not methods:
            return
        orphan_methods, levels, unit_to_methods = self._build_unit_scc_levels(methods, num_workers)
        for method_id in orphan_methods:
            if method_id not in self.analyzed_method_list:
                self.analyze_method(method_id)

        members_loader = self.loader._class_id_to_members_loader
        for level_tasks in levels:
            task_method_lists = []
            for scc_units in level_tasks:
                mids = [
                    mid
                    for uid in scc_units
                    for mid in unit_to_methods[uid]
                    if mid not in self.analyzed_method_list
                ]
                if not mids:
                    continue
                stmt_weight = sum(len(self.loader.convert_unit_id_to_stmt_ids(uid)) for uid in scc_units)
                task_method_lists.append((stmt_weight, scc_units[0], mids))

            rem_count = sum(len(mids) for _, _, mids in task_method_lists)
            if rem_count == 0:
                continue

            if len(task_method_lists) < 2 or rem_count < _P2_PARALLEL_MIN_METHODS:
                for _, _, mids in sorted(task_method_lists, key=lambda item: -item[1]):
                    for method_id in mids:
                        if method_id not in self.analyzed_method_list:
                            self.analyze_method(method_id)
                continue

            for name in _P2_SHARDED_LOADERS:
                getattr(self.loader, name).export()
            members_loader.export()

            task_method_lists.sort(key=lambda item: (-item[0], -item[1]))
            worker_count = min(num_workers, len(task_method_lists))
            self.loader.close()
            results = run_fork_dynamic(
                self,
                [mids for _, _, mids in task_method_lists],
                _p2_level_worker,
                worker_count,
            )
            self._merge_p2_worker_results(results)

    def run(self):
        if not self.options.quiet and getattr(self.options, "output_format", "text") == "text":
            print("\n############ # Phase II: Preliminary (Bottom-up) Analysis # ##########")

        # analyze all methods
        grouped_methods:SimplyGroupedMethodTypes = self.loader.get_grouped_methods()
        direct_methods = grouped_methods.get_methods_with_direct_call()
        dynamic_methods = grouped_methods.get_methods_with_dynamic_call()
        # initialize total method set for progress printing
        self._p2_total_methods_set = set(direct_methods) | set(dynamic_methods)
        num_workers = can_fork_parallel(
            self.options.cores, max(len(direct_methods), len(dynamic_methods))
        )
        if num_workers > 1:
            self._run_methods_parallel(direct_methods, num_workers)
            self._run_methods_parallel(dynamic_methods, num_workers)
        else:
            for method_id in self.reversed_methods_by_unit_id(direct_methods):
                if method_id not in self.analyzed_method_list:
                    self.analyze_method(method_id)

            # in every round only analyze the stmts once
            for method_id in self.reversed_methods_by_unit_id(dynamic_methods):
                if method_id not in self.analyzed_method_list:
                    self.analyze_method(method_id)

        # save all results here
        self.loader.save_call_graph_p2(self.call_graph)

        return self
