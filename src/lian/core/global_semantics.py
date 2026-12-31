#!/usr/bin/env python3

import gc
import time

import networkx as nx
from lian.core.prelim_semantics import P2PrelimSemanticAnalysis
from lian.core.prelim_semantics.analyzer import _merge_class_member_dicts
from lian.util import util
from lian.config import config
from lian.config.constants import (
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
    SYMBOL_OR_STATE,
    ANALYSIS_PHASE_ID,
    CALL_OPERATION,
)
from lian.common_structs import (
    BitVectorManager,
    FastDiGraph,
    MetaComputeFrame,
    P2ResultFlag,
    Symbol,
    State,
    ComputeFrame,
    ComputeFrameStack,
    SimpleWorkList,
    InterruptionData,
    MethodSummaryTemplate,
    SymbolDefNode,
    SymbolStateSpace,
    PathManager,
    StateDefNode,
    StateFlowGraph,
    StmtStatus,
    CallSite,
)
from lian.core.global_stmt_states import GlobalStmtStates
from lian.common_structs.state_space import (
    configure_state_id_stride,
    get_global_state_id,
)
from lian.taint.guard_analysis import loader_get, resolve_file_path
from lian.util.parallel import can_fork_parallel, run_fork_dynamic


_P3_SHARDED_LOADERS = (
    "_state_flow_graph_p3_loader",
    "_callee_parameter_mapping_p3_loader",
    "_symbol_state_space_p3_loader",
)

_P3_SEED_METHOD_NAMES = frozenset({
    "__init__",
    "__new__",
    "constructor",
    "%class_sinit",
    "%unit_init",
})


def _field_snap_count(val):
    if isinstance(val, dict) and "__snapshots__" in val:
        return len(val["__snapshots__"])
    if isinstance(val, (set, list, tuple)):
        return len(val)
    return 1 if val is not None else 0


def _p3_entry_worker(p3, worker_idx, num_workers, entry_iter):
    configure_state_id_stride(get_global_state_id() + worker_idx, num_workers)
    sharded_loaders = [getattr(p3.loader, name) for name in _P3_SHARDED_LOADERS]
    for loader_obj in sharded_loaders:
        loader_obj.begin_worker_shard(worker_idx, num_workers)
    members_loader = p3.loader._class_id_to_members_loader
    members_loader.begin_worker_shard(worker_idx, num_workers)

    p3.path_manager = PathManager()
    p3.caller_unknown_callee_edge = {}
    p3.loader._method_summary_instance_loader.method_summary_records = {}
    p3.loader._state_flow_graph_p3_loader._entry_sfg_summary = {}
    read_class_fields = {}

    for entry_point in entry_iter:
        if p3._global_budget_exhausted():
            break
        p3._analyze_single_entry(entry_point)
        if p3._last_entry_read_class_fields:
            read_class_fields[entry_point] = p3._last_entry_read_class_fields

    sharded_results = {
        name: loader_obj.finish_worker_shard()
        for name, loader_obj in zip(_P3_SHARDED_LOADERS, sharded_loaders)
    }
    return {
        "sharded_loaders": sharded_results,
        "members_shard": members_loader.finish_worker_shard(),
        "read_class_fields": read_class_fields,
        "sfg_entry_summaries": dict(p3.loader._state_flow_graph_p3_loader._entry_sfg_summary),
        "paths": list(p3.path_manager.iter_paths()),
        "caller_unknown_callee_edge": p3.caller_unknown_callee_edge,
        "summary_instances": p3.loader._method_summary_instance_loader.method_summary_records,
        "next_state_id": get_global_state_id(),
    }


class P3GlobalSemanticAnalysis(P2PrelimSemanticAnalysis):
    def __init__(self, lian, analyzed_method_list):
        super().__init__(lian)
        self.max_analysis_round = config.MAX_ANALYSIS_ROUND_FOR_GLOBAL_ANALYSIS
        self.path_manager = PathManager()
        self.analyzed_method_list = analyzed_method_list
        self.analysis_phase_id = ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
        self.caller_unknown_callee_edge = {}
        self.call_site_analyze_counter = {}
        self.context_analyze_counter = {}
        self.entry_summary_instances = {}
        self.entry_last_summary = {}
        self.entry_context_memo = {}
        self._mutable_external_symbol_ids = set()
        self._callee_memo_safe_cache = {}
        self._global_start_time = time.monotonic()
        self._global_budget_reported = False
        self._entry_start_time = 0.0
        self._entry_budget_reported = False
        self._global_start_time = 0.0
        self._global_budget_reported = False
        self._last_entry_read_class_fields = set()

    def _global_budget_exhausted(self):
        limit = getattr(config, "MAX_GLOBAL_ANALYSIS_SECONDS", 0)
        if limit <= 0 or self._global_start_time <= 0.0:
            return False
        elapsed = time.monotonic() - self._global_start_time
        if elapsed <= limit:
            return False
        if not self._global_budget_reported:
            self._global_budget_reported = True
            util.warn(
                f"[GlobalCap] Phase III analysis exceeded {limit}s ({elapsed:.1f}s elapsed); "
                f"stopping remaining entries gracefully"
            )
        return True

    def _entry_budget_exhausted(self, entry_point, global_space):
        if self._global_budget_exhausted():
            return True
        if config.MAX_ENTRY_SECONDS <= 0 or self._entry_start_time <= 0.0:
            return False
        elapsed = time.monotonic() - self._entry_start_time
        if elapsed <= config.MAX_ENTRY_SECONDS:
            return False
        if not self._entry_budget_reported:
            self._entry_budget_reported = True
            util.warn(
                f"[EntryCap] entry={entry_point} exceeded {config.MAX_ENTRY_SECONDS}s, "
                f"truncating remaining frames ({len(global_space)} space items produced so far)"
            )
        return True

    def _describe_method_context(self, method_id):
        name = loader_get(self.loader, "convert_method_id_to_method_name", method_id)
        unit_id = loader_get(self.loader, "convert_method_id_to_unit_id", method_id)
        unit_path = resolve_file_path(self.loader, unit_id) if unit_id is not None else ""
        return (name or "<unknown>"), (unit_path or "<unknown>")

    def get_stmt_id_to_callee_info(self, callees):
        results = {}
        for each_callee in callees or ():
            results[each_callee.stmt_id] = each_callee
        return results

    def adjust_index_of_status_space(
        self, baseline_index, frame, status, space, defined_symbols,
        symbol_bit_vector, state_bit_vector, method_summary_template,
    ):
        b = baseline_index
        _SymDef = SymbolDefNode
        _StDef = StateDefNode
        shifted_node_cache = {}
        cache_get = shifted_node_cache.get
        shifted_set_cache = {}
        seen_sets = []

        def shift_index(index):
            return index if index == -1 else index + b

        def shift_definition(node):
            if b == 0:
                return node
            nt = type(node)
            if nt is _SymDef:
                cached = cache_get(node)
                if cached is not None:
                    return cached
                idx = node.index
                shifted = _SymDef(
                    index=idx if idx == -1 else idx + b,
                    symbol_id=node.symbol_id,
                    stmt_id=node.stmt_id,
                )
                shifted_node_cache[node] = shifted
                return shifted
            if nt is _StDef:
                cached = cache_get(node)
                if cached is not None:
                    return cached
                idx = node.index
                shifted = _StDef(
                    index=idx if idx == -1 else idx + b,
                    state_id=node.state_id,
                    stmt_id=node.stmt_id,
                )
                shifted_node_cache[node] = shifted
                return shifted
            return node

        def shift_definitions(nodes):
            if not nodes:
                return set()
            nodes_id = id(nodes)
            cached = shifted_set_cache.get(nodes_id)
            if cached is not None:
                return cached.copy()
            if b == 0:
                res = set(nodes)
            else:
                res = set()
                add_res = res.add
                for node in nodes:
                    c = cache_get(node)
                    if c is not None:
                        add_res(c)
                        continue
                    nt = type(node)
                    if nt is _SymDef:
                        idx = node.index
                        c = _SymDef(
                            index=idx if idx == -1 else idx + b,
                            symbol_id=node.symbol_id,
                            stmt_id=node.stmt_id,
                        )
                        shifted_node_cache[node] = c
                    elif nt is _StDef:
                        idx = node.index
                        c = _StDef(
                            index=idx if idx == -1 else idx + b,
                            state_id=node.state_id,
                            stmt_id=node.stmt_id,
                        )
                        shifted_node_cache[node] = c
                    else:
                        c = node
                    add_res(c)
            seen_sets.append(nodes)
            shifted_set_cache[nodes_id] = res
            return res.copy()

        def shift_bit_vector(manager):
            if manager is None or not manager.bit_pos_to_id:
                return
            if b == 0:
                return
            manager.bit_pos_to_id = {
                position: shift_definition(node)
                for position, node in manager.bit_pos_to_id.items()
            }
            manager.id_to_bit_pos = {
                node: position
                for position, node in manager.bit_pos_to_id.items()
            }

        if method_summary_template:
            if b != 0:
                for content_record in method_summary_template.get_important_symbol_records():
                    for symbol_id, indexes in content_record.items():
                        content_record[symbol_id] = {
                            i if i == -1 else i + b for i in indexes
                        }
                method_summary_template.external_symbol_to_state = {
                    symbol_id: (index if index == -1 else index + b)
                    for symbol_id, index
                    in method_summary_template.external_symbol_to_state.items()
                }
                method_summary_template.raw_to_new_index = {
                    (raw_index if raw_index == -1 else raw_index + b): compact_index
                    for raw_index, compact_index
                    in method_summary_template.raw_to_new_index.items()
                }
                method_summary_template.index_to_default_value = {
                    (raw_index if raw_index == -1 else raw_index + b): default_symbol_id
                    for raw_index, default_symbol_id
                    in method_summary_template.index_to_default_value.items()
                }

        shift_bit_vector(symbol_bit_vector)
        shift_bit_vector(state_bit_vector)

        if defined_symbols is not None:
            for stmt_id, definitions in defined_symbols.items():
                defined_symbols[stmt_id] = shift_definitions(definitions)
        if hasattr(frame, "defined_states"):
            frame.defined_states = {
                state_id: shift_definitions(definitions)
                for state_id, definitions in frame.defined_states.items()
            }
        if hasattr(frame, "all_symbol_defs"):
            frame.all_symbol_defs = shift_definitions(frame.all_symbol_defs)
        if hasattr(frame, "all_state_defs"):
            frame.all_state_defs = shift_definitions(frame.all_state_defs)

        if b == 0:
            for stmt_status in status.values():
                stmt_status.used_symbols = stmt_status.used_symbols.copy() if stmt_status.used_symbols else []
                stmt_status.implicitly_used_symbols = stmt_status.implicitly_used_symbols.copy() if stmt_status.implicitly_used_symbols else []
                stmt_status.implicitly_defined_symbols = stmt_status.implicitly_defined_symbols.copy() if stmt_status.implicitly_defined_symbols else []
                stmt_status.defined_states = stmt_status.defined_states.copy() if stmt_status.defined_states else set()
                stmt_status.in_symbol_bits = shift_definitions(stmt_status.in_symbol_bits)
                stmt_status.out_symbol_bits = shift_definitions(stmt_status.out_symbol_bits)
                stmt_status.in_state_bits = shift_definitions(stmt_status.in_state_bits)
                stmt_status.out_state_bits = shift_definitions(stmt_status.out_state_bits)
        else:
            for stmt_status in status.values():
                ds = stmt_status.defined_symbol
                stmt_status.defined_symbol = ds if ds == -1 else ds + b
                us = stmt_status.used_symbols
                stmt_status.used_symbols = [i if i == -1 else i + b for i in us] if us else []
                ius = stmt_status.implicitly_used_symbols
                stmt_status.implicitly_used_symbols = [i if i == -1 else i + b for i in ius] if ius else []
                ids = stmt_status.implicitly_defined_symbols
                stmt_status.implicitly_defined_symbols = [i if i == -1 else i + b for i in ids] if ids else []
                dstates = stmt_status.defined_states
                stmt_status.defined_states = {i if i == -1 else i + b for i in dstates} if dstates else set()
                stmt_status.in_symbol_bits = shift_definitions(stmt_status.in_symbol_bits)
                stmt_status.out_symbol_bits = shift_definitions(stmt_status.out_symbol_bits)
                stmt_status.in_state_bits = shift_definitions(stmt_status.in_state_bits)
                stmt_status.out_state_bits = shift_definitions(stmt_status.out_state_bits)

        if space is not None and b != 0:
            for item in space:
                if isinstance(item, Symbol):
                    item.states = {i if i == -1 else i + b for i in item.states} if item.states else set()
                elif isinstance(item, State):
                    item.fields = {
                        name: {i if i == -1 else i + b for i in indexes}
                        for name, indexes in item.fields.items()
                    } if item.fields else {}
                    item.array = [
                        {i if i == -1 else i + b for i in indexes}
                        for indexes in item.array
                    ] if item.array else []
                    item.tangping_elements = {
                        i if i == -1 else i + b for i in item.tangping_elements
                    } if item.tangping_elements else set()

    def init_compute_frame(self, frame: ComputeFrame, frame_stack: ComputeFrameStack, global_space):   
        if frame.is_meta_frame:
            return None

        frame.has_been_inited = True
        frame.frame_stack = frame_stack
        method_id = frame.method_id

        if not self.loader.contain_symbol_state_space_p1(method_id):
            return None
        try:
            frame.cfg = self.loader.get_method_cfg(method_id)
        except Exception as e:
            method_name, unit_path = self._describe_method_context(method_id)
            raise RuntimeError(
                f"Failed to load CFG for method_id={method_id}, "
                f"method={method_name}, file={unit_path}"
            ) from e
        if util.is_empty(frame.cfg):
            return None
        if len(frame_stack) > 2:
            last_frame = frame_stack[-2]
            frame.call_path = last_frame.call_path.add_call(
                last_frame.method_id, frame.call_stmt_id, frame.method_id
            )
            self.path_manager.add_path(frame.call_path)

        if not self.options.enable_p2:
            if super().init_compute_frame(
                frame, frame_stack, copy_p1_state_space=True
            ) is None:
                return None

            frame.stmt_id_to_status = {
                stmt_id: stmt_status.copy()
                for stmt_id, stmt_status in frame.stmt_id_to_status.items()
            }
            frame.method_def_use_summary = frame.method_def_use_summary.copy()
            frame.all_local_symbol_ids = (
                frame.method_def_use_summary.local_symbol_ids
            )

            frame.stmt_state_analysis = GlobalStmtStates(
                analysis_phase_id = self.analysis_phase_id,
                event_manager = self.event_manager,
                loader = self.loader,
                resolver = self.resolver,
                compute_frame = frame,
                path_manager = self.path_manager,
                caller_unknown_callee_edge = self.caller_unknown_callee_edge,
                analyzed_method_list=self.analyzed_method_list,
                complete_graph=self.options.complete_graph,
                entry_summary_instances=self.entry_summary_instances,
                entry_last_summary=self.entry_last_summary,
                entry_context_memo=self.entry_context_memo,
                mutable_external_symbol_ids=self._mutable_external_symbol_ids,
                callee_memo_safe_cache=self._callee_memo_safe_cache,
            )

            self.adjust_index_of_status_space(
                len(global_space),
                frame,
                frame.stmt_id_to_status,
                frame.symbol_state_space,
                frame.defined_symbols,
                frame.symbol_bit_vector_manager,
                frame.state_bit_vector_manager,
                frame.method_summary_template,
            )
            for item in frame.symbol_state_space:
                global_space.add(item)
            frame.symbol_state_space = global_space
            self._compute_dead_temp_pruning_plan(frame)

            return frame


        
        round_number = config.FIRST_ROUND
        if method_id in self.analyzed_method_list:
            round_number = config.SECOND_ROUND
        frame.unit_gir = self.loader.get_method_gir_viewer(method_id)

        for stmt_id in frame.unit_gir.get_all_stmt_ids():
            frame.stmt_counters[stmt_id] = round_number
            frame.is_first_round[stmt_id] = True

        frame.stmt_state_analysis = GlobalStmtStates(
            analysis_phase_id = self.analysis_phase_id,
            event_manager = self.event_manager,
            loader = self.loader,
            resolver = self.resolver,
            compute_frame = frame,
            path_manager = self.path_manager,
            caller_unknown_callee_edge = self.caller_unknown_callee_edge,
            analyzed_method_list=self.analyzed_method_list,
            complete_graph=self.options.complete_graph,
            entry_summary_instances=self.entry_summary_instances,
            entry_last_summary=self.entry_last_summary,
            entry_context_memo=self.entry_context_memo,
            mutable_external_symbol_ids=self._mutable_external_symbol_ids,
            callee_memo_safe_cache=self._callee_memo_safe_cache,
        )

        frame.stmt_worklist = SimpleWorkList(graph = frame.cfg)
        first_stmts = util.find_cfg_first_nodes(frame.cfg)
        frame.stmt_worklist.add(first_stmts)
        frame.stmts_with_symbol_update.add(first_stmts)
        source_symbol_state_space = self.loader.get_symbol_state_space_p2(method_id)
        if not source_symbol_state_space:
            return None

        source_defined_symbols = self.loader.get_method_defined_symbols_p2(method_id)
        defined_symbols = dict(source_defined_symbols) if source_defined_symbols else {}

        source_defined_states = self.loader.get_method_defined_states_p2(method_id)
        if source_defined_states:
            frame.defined_states = dict(source_defined_states)

        source_status = self.loader.get_stmt_status_p2(method_id)
        stmt_id_to_status = {
            stmt_id: StmtStatus(
                stmt_id=s.stmt_id,
                defined_symbol=s.defined_symbol,
                used_symbols=s.used_symbols,
                implicitly_defined_symbols=s.implicitly_defined_symbols,
                implicitly_used_symbols=s.implicitly_used_symbols,
                in_symbol_bits=s.in_symbol_bits,
                out_symbol_bits=s.out_symbol_bits,
                defined_states=s.defined_states,
                in_state_bits=s.in_state_bits,
                out_state_bits=s.out_state_bits,
                field_name=s.field_name,
            )
            for stmt_id, s in (source_status or {}).items()
        }
        if self.options.debug:
            source_symbol_bit_vector = self.loader.get_symbol_bit_vector_p2(method_id)
            symbol_bit_vector_manager = (
                source_symbol_bit_vector.copy() if source_symbol_bit_vector else BitVectorManager()
            )
            source_state_bit_vector = self.loader.get_state_bit_vector_p2(method_id)
            state_bit_vector_manager = (
                source_state_bit_vector.copy() if source_state_bit_vector else BitVectorManager()
            )
        else:
            symbol_bit_vector_manager = BitVectorManager()
            state_bit_vector_manager = BitVectorManager()
        frame.symbol_bit_vector_manager = symbol_bit_vector_manager
        frame.state_bit_vector_manager = state_bit_vector_manager
        source_method_summary = self.loader.get_method_summary_template(method_id)
        method_summary_template = (
            source_method_summary.copy() if source_method_summary else MethodSummaryTemplate(method_id)
        )
        frame.method_summary_template = method_summary_template
        baseline_index = len(global_space)
        self.adjust_index_of_status_space(
            baseline_index, frame, stmt_id_to_status, None, defined_symbols,
            symbol_bit_vector_manager, state_bit_vector_manager, method_summary_template
        )
        frame.stmt_id_to_status = stmt_id_to_status
        frame.defined_symbols = defined_symbols
        if defined_symbols:
            all_symbol_defs = set()
            for defs in defined_symbols.values():
                all_symbol_defs.update(defs)
            frame.all_symbol_defs = all_symbol_defs
        source_symbol_state_space.copy_shifted_into(global_space, baseline_index)

        frame.symbol_state_space = global_space
        frame.stmt_id_to_callee_info = self.get_stmt_id_to_callee_info(self.loader.get_method_internal_callees(method_id))

        source_method_def_use = self.loader.get_method_def_use_summary(method_id)
        frame.method_def_use_summary = (
            source_method_def_use.copy() if source_method_def_use else None
        )
        frame.all_local_symbol_ids = (
            frame.method_def_use_summary.local_symbol_ids
            if frame.method_def_use_summary else set()
        )
        frame.external_symbol_id_to_initial_state_index = frame.method_summary_template.external_symbol_to_state
        symbol_graph = self.loader.get_method_symbol_graph_p2(method_id)
        frame.symbol_graph.graph = symbol_graph if symbol_graph is not None else FastDiGraph()
        frame.method_summary_instance.copy_template_to_instance(frame.method_summary_template)
        self._compute_dead_temp_pruning_plan(frame)
        return frame

    def collect_external_symbol_states(self, frame: ComputeFrame, stmt_id, stmt, symbol_id, summary: MethodSummaryTemplate, old_key_state_indexes: set):
        # key_dynamic_content = summary.key_dynamic_content
        if not frame.is_first_round[stmt_id]:
            return old_key_state_indexes

        new_state_indexes = set()

        status = frame.stmt_id_to_status[stmt_id]
        old_length = len(frame.symbol_state_space)
        for old_key_state_index in old_key_state_indexes:
            old_key_state = frame.symbol_state_space[old_key_state_index]
            if not(old_key_state and isinstance(old_key_state, State)):
                continue

            if old_key_state.data_type in (LIAN_INTERNAL.METHOD_DECL, LIAN_INTERNAL.CLASS_DECL):
                new_state_indexes.add(old_key_state_index)
                continue

            if old_key_state.symbol_or_state != SYMBOL_OR_STATE.EXTERNAL_KEY_STATE:
                continue

            # TODO JAVA CASE 处理java中 call this()的情况，应该去找它的构造函数
            if stmt.operation in CALL_OPERATION and old_key_state.data_type == LIAN_INTERNAL.THIS:
                continue

            if old_key_state.state_type != STATE_TYPE_KIND.ANYTHING:
                continue

            resolved_state_indexes = self.resolver.resolve_symbol_states(old_key_state, frame.frame_stack, frame, stmt_id, stmt, status)
            util.add_to_dict_with_default_set(frame.method_summary_instance.resolver_result, old_key_state_index, resolved_state_indexes)
            for each_resolved_state_index in resolved_state_indexes:
                if each_resolved_state_index >= old_length:
                    each_resolved_state = frame.symbol_state_space[each_resolved_state_index]
                    if isinstance(each_resolved_state, State):
                        each_resolved_state.state_id = old_key_state.state_id
            new_state_indexes.update(resolved_state_indexes)

        # append callee space to caller space
        new_length = len(frame.symbol_state_space)
        while old_length < new_length:
            item = frame.symbol_state_space[old_length]
            if isinstance(item, State):
                status.defined_states.add(old_length)
            old_length += 1

        # update external symbols
        # used_external_symbols[symbol_id] = {IndexMapInSummary(raw_index = index, new_index = -1) for index in new_state_indexes}
        # if self.options.debug:
        #     for index in new_state_indexes:
        return new_state_indexes

    # def generate_analysis_summary_and_s2space(self, frame: ComputeFrame):
    #     summary_data = SummaryData()
    #     return summary_data

    # def save_result_to_last_frame_v1(self, frame_stack: ComputeFrameStack, current_frame: ComputeFrame, summary: MethodSummaryTemplate):
    #     self.save_result_to_last_frame_v2(frame_stack, current_frame, summary, current_frame.space_summary)

    # def save_result_to_last_frame_v2(self, frame_stack: ComputeFrameStack, current_frame: ComputeFrame, summary: MethodSummaryTemplate, s2space: SymbolStateSpace):
    #     summary_data = SummaryData(summary, s2space)
    #     self.save_result_to_last_frame_v3(frame_stack, current_frame, summary_data)

    # def save_result_to_last_frame_v3(self, frame_stack: ComputeFrameStack, current_frame: ComputeFrame, summary_data):
    #     last_frame: MetaComputeFrame = frame_stack[-2]
    #     key = CallSite(current_frame.caller_id, current_frame.call_stmt_id, current_frame.method_id)
    #     last_frame.summary_collection[key] = summary_data

    def analyze_frame_stack(self, frame_stack: ComputeFrameStack, global_space, sfg: StateFlowGraph):
        if getattr(self, "_entry_start_time", 0.0) <= 0.0:
            self._entry_start_time = time.monotonic()
        entry_point = frame_stack[1].method_id if len(frame_stack) >= 2 and frame_stack[1] is not None else -1
        while len(frame_stack) >= 2:
            if self._entry_budget_exhausted(entry_point, global_space):
                break
            # get current compute frame
            frame: ComputeFrame = frame_stack.peek()
            if frame.is_meta_frame:
                frame_stack.pop()
                continue

            if not frame.has_been_inited:
                # Attempt to initialize the frame
                if self.init_compute_frame(frame, frame_stack, global_space) is None:
                    # Remove the frame from the stack in both cases
                    frame_stack.pop()
                    continue

            if frame.content_already_analyzed:
                # check if all children have been analyzed
                children_done_flag = True
                for key, value in frame.content_already_analyzed.items():
                    if not value: # false means not done
                        frame.content_already_analyzed[key] = True
                        new_frame = ComputeFrame(
                            method_id = key.callee_id,
                            caller_id = key.caller_id,
                            call_stmt_id = key.call_stmt_id,
                            loader = self.loader,
                            space = global_space,
                            params_list = frame.args_list,
                            classes_of_method = frame.callee_classes_of_method,
                            this_class_ids = frame.callee_this_class_ids,
                            state_flow_graph = sfg,
                            call_site_analyze_counter=self.call_site_analyze_counter,
                            context_analyze_counter=self.context_analyze_counter,
                            this_state_set=frame.callee_this_state_set,
                        )
                        pending_sigs = getattr(frame, "_pending_callee_sigs", None)
                        if pending_sigs and key in pending_sigs:
                            new_frame._context_memo_sig = pending_sigs.pop(key)
                        frame_stack.add(new_frame)
                        children_done_flag = False
                        break
                if not children_done_flag:
                    if self.options.debug:
                        util.debug(f"\t<method {frame.method_id}> has content to be analyzed: {frame.content_already_analyzed}")
                    continue

            if not self.options.quiet and getattr(self.options, "output_format", "text") == "text":
                print(f"Analyzing <method {frame.method_id} name: {frame.method_name}>")

            result: P2ResultFlag = self.analyze_stmts(frame)
            if util.is_available(result) and result.interruption_flag:
                frame.interruption_flag = True
                data: InterruptionData = result.interruption_data
                new_callee = False
                frame.args_list = data.args_list
                frame.callee_classes_of_method = data.classes_of_method
                frame.callee_this_class_ids = data.this_class_ids
                frame.callee_this_state_set = set(data.this_state_set or ())
                frame.content_already_analyzed = {}
                for callee_id in data.callee_ids:
                    key = CallSite(data.caller_id, data.call_stmt_id, callee_id)
                    if key not in frame.content_already_analyzed:
                        frame.content_already_analyzed[key] = False
                        new_callee = True

                if new_callee:
                    continue

            context_id = frame.hash_context()
            # summary_data = self.generate_analysis_summary_and_s2space(frame)
            # self.save_result_to_last_frame_v3(frame_stack, frame, summary_data)
            summary = self.generate_and_save_analysis_summary(frame, frame.method_summary_instance)
            self.entry_summary_instances[context_id] = summary
            self.entry_last_summary[frame.method_id] = summary
            sig = getattr(frame, "_context_memo_sig", None)
            if sig is not None:
                self.entry_context_memo[sig] = (
                    summary,
                    getattr(frame, "_param_sfg_nodes", None),
                )
            if self.options.debug:
                self.loader.save_method_summary_instance(context_id, summary)

            frame_stack.pop()
            frame.stmt_state_analysis = None
            frame.frame_stack = None
            if not self.options.quiet and getattr(self.options, "output_format", "text") == "text":
                print(f"<method {frame.method_id}> is Done")

        while len(frame_stack) >= 2:
            rem_frame = frame_stack.pop()
            if rem_frame is not None and not getattr(rem_frame, "is_meta_frame", False):
                rem_frame.stmt_state_analysis = None
                rem_frame.frame_stack = None

        # meta_frame: MetaComputeFrame = frame_stack[0]
        # return meta_frame.summary_collection

    def init_frame_stack(self, entry_method_id, global_space, sfg):
        frame_stack = ComputeFrameStack()
        frame_stack.add(MetaComputeFrame()) #  used for collecting the final results
        entry_frame = ComputeFrame(
            method_id = entry_method_id,
            loader = self.loader,
            space = global_space,
            state_flow_graph = sfg,
            call_site_analyze_counter=self.call_site_analyze_counter,
            context_analyze_counter=self.context_analyze_counter
        )
        frame_stack.add(entry_frame)
        return frame_stack

    def _analyze_single_entry(self, entry_point):
        global_space = SymbolStateSpace()
        self.call_site_analyze_counter = {}
        self.context_analyze_counter = {}
        self.entry_summary_instances = {}
        self.entry_last_summary = {}
        self.entry_context_memo = {}
        self._entry_start_time = time.monotonic()
        self._entry_budget_reported = False
        sfg = StateFlowGraph(entry_point)
        frame_stack = self.init_frame_stack(entry_point, global_space, sfg)
        self.analyze_frame_stack(frame_stack, global_space, sfg)
        self.loader.save_global_sfg_by_entry_point(entry_point, sfg)
        self.save_graph_to_dot(sfg.graph, entry_point, self.analysis_phase_id, global_space)
        if self.options.debug:
            self.loader.save_symbol_state_space_p3(entry_point, global_space)
        self.entry_summary_instances.clear()
        self.entry_last_summary.clear()
        self.entry_context_memo.clear()
        self._last_entry_read_class_fields = set(getattr(global_space, "_read_class_fields", ()) or ())
        need_gc = len(global_space) >= 200000
        del frame_stack, sfg, global_space
        if need_gc:
            gc.collect()

    def _run_entry_wave_parallel(self, wave_entries, num_workers):
        members_loader = self.loader._class_id_to_members_loader
        for name in _P3_SHARDED_LOADERS:
            getattr(self.loader, name).export()
        members_loader.export()

        ordered_entries = sorted(
            wave_entries,
            key=lambda ep: (-len(self.loader.convert_method_id_to_stmt_ids(ep)), ep),
        )
        self.loader.close()
        results = run_fork_dynamic(self, ordered_entries, _p3_entry_worker, num_workers)

        summary_loader = self.loader._method_summary_instance_loader
        sfg_loader = self.loader._state_flow_graph_p3_loader
        written_class_ids_so_far = set()
        merged_conflicts = {}
        pre_wave_counts = {}
        read_fields_by_ep = {}
        max_next_state_id = get_global_state_id()
        for res in results:
            for name in _P3_SHARDED_LOADERS:
                written, next_bundle_id = res["sharded_loaders"][name]
                getattr(self.loader, name).merge_worker_shard(written, next_bundle_id)
            written_members, members_next_bid = res["members_shard"]
            if written_members:
                for cid in written_members:
                    if cid not in pre_wave_counts:
                        pre_wave_counts[cid] = {
                            k: _field_snap_count(v)
                            for k, v in (members_loader.get_item_by_id(cid) or {}).items()
                        }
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
            if res.get("read_class_fields"):
                read_fields_by_ep.update(res["read_class_fields"])
            if res.get("sfg_entry_summaries"):
                sfg_loader._entry_sfg_summary.update(res["sfg_entry_summaries"])
            for call_path in res["paths"]:
                self.path_manager.add_path(call_path)
            for caller_key, edges in res["caller_unknown_callee_edge"].items():
                self.caller_unknown_callee_edge.setdefault(caller_key, set()).update(edges)
            if res["summary_instances"]:
                if hasattr(summary_loader, "_ensure_restored"):
                    summary_loader._ensure_restored()
                summary_loader.method_summary_records.update(res["summary_instances"])
                summary_loader._missing_ids.difference_update(res["summary_instances"].keys())
                summary_loader._dirty = True
            if res["next_state_id"] > max_next_state_id:
                max_next_state_id = res["next_state_id"]

        for cid, merged_dict in merged_conflicts.items():
            members_loader.save(cid, merged_dict)

        configure_state_id_stride(max_next_state_id, 1)
        grown_fields = {
            (cid, fname)
            for cid, prev_map in pre_wave_counts.items()
            for fname, val in (members_loader.get_item_by_id(cid) or {}).items()
            if _field_snap_count(val) > prev_map.get(fname, 0)
        }
        if not grown_fields:
            return []
        return [
            ep for ep in wave_entries
            if read_fields_by_ep.get(ep) and (read_fields_by_ep[ep] & grown_fields)
        ]

    def _run_entries_parallel(self, entry_points, num_workers):
        seed_entries = []
        member_entries = []
        for ep in entry_points:
            cid = self.loader.convert_method_id_to_class_id(ep) or -1
            mname = str(self.loader.convert_method_id_to_method_name(ep) or "")
            if cid <= 0 or mname in _P3_SEED_METHOD_NAMES:
                seed_entries.append(ep)
            else:
                member_entries.append(ep)

        def _run_wave(wave):
            if not wave:
                return
            wave_workers = min(num_workers, len(wave))
            wave_stmts = sum(len(self.loader.convert_method_id_to_stmt_ids(ep) or ()) for ep in wave)
            if wave_workers > 1 and len(wave) >= 4 and wave_stmts >= 150:
                if self._global_budget_exhausted():
                    return
                stale = self._run_entry_wave_parallel(wave, wave_workers)
                for _ in range(2):
                    if not stale or self._global_budget_exhausted():
                        break
                    stale_workers = min(num_workers, len(stale))
                    stale_stmts = sum(len(self.loader.convert_method_id_to_stmt_ids(ep) or ()) for ep in stale)
                    if stale_workers > 1 and len(stale) >= 4 and stale_stmts >= 150:
                        stale = self._run_entry_wave_parallel(stale, stale_workers)
                    else:
                        for ep in stale:
                            if self._global_budget_exhausted():
                                break
                            self._analyze_single_entry(ep)
                        break
            else:
                for ep in wave:
                    if self._global_budget_exhausted():
                        break
                    self._analyze_single_entry(ep)

        _run_wave(seed_entries)
        _run_wave(member_entries)

    def run(self):
        verbose = not self.options.quiet and getattr(self.options, "output_format", "text") == "text"
        if verbose:
            print("\n########### # Phase III: Global (Top-down) Semantic Analysis ##########")

        if not self.options.enable_p2:
            self.max_analysis_round = config.MAX_ANALYSIS_ROUND_FOR_PRELIM_ANALYSIS

        self._mutable_external_symbol_ids = set()
        self._callee_memo_safe_cache = {}
        self._global_start_time = time.monotonic()
        self._global_budget_reported = False
        for mid in (self.loader.get_all_method_ids() or ()):
            du = loader_get(self.loader, "get_method_def_use_summary", mid)
            if du is not None and du.defined_external_symbol_ids:
                self._mutable_external_symbol_ids.update(du.defined_external_symbol_ids)

        entry_points = sorted(self.loader.get_entry_points() or ())
        num_workers = can_fork_parallel(self.options.cores, len(entry_points))
        if num_workers > 1 and (
            len(entry_points) < 8
            or sum(len(self.loader.convert_method_id_to_stmt_ids(ep) or ()) for ep in entry_points) < 300
        ):
            num_workers = 1
        if num_workers > 1:
            self._run_entries_parallel(entry_points, num_workers)
        else:
            seed_entries = []
            member_entries = []
            for ep in entry_points:
                cid = self.loader.convert_method_id_to_class_id(ep) or -1
                mname = str(self.loader.convert_method_id_to_method_name(ep) or "")
                if cid <= 0 or mname in _P3_SEED_METHOD_NAMES:
                    seed_entries.append(ep)
                else:
                    member_entries.append(ep)
            ordered = seed_entries + member_entries
            entry_count = len(ordered)
            for idx, entry_point in enumerate(seed_entries, start=1):
                if self._global_budget_exhausted():
                    break
                if verbose:
                    print(f"[P3] entry {idx}/{entry_count} started: {entry_point}")
                self._analyze_single_entry(entry_point)
                if verbose:
                    print(f"[P3] entry {idx}/{entry_count} completed: {entry_point}")

            members_loader = self.loader._class_id_to_members_loader
            all_class_ids = set()
            for ep in member_entries:
                cid = self.loader.convert_method_id_to_class_id(ep) or -1
                if cid > 0:
                    all_class_ids.add(cid)
            if hasattr(members_loader, "_live_members"):
                all_class_ids.update(members_loader._live_members.keys())

            def _snapshot_counts():
                counts = {}
                for cid in all_class_ids:
                    md = members_loader.get_item_by_id(cid) or {}
                    counts[cid] = {fname: _field_snap_count(val) for fname, val in md.items()}
                return counts

            read_fields_by_ep = {}
            active_entries = list(member_entries)
            for round_idx in range(3):
                if not active_entries or self._global_budget_exhausted():
                    break
                pre_counts = _snapshot_counts()
                for offset, entry_point in enumerate(active_entries, start=len(seed_entries) + 1):
                    if self._global_budget_exhausted():
                        break
                    if verbose:
                        print(f"[P3] entry {offset}/{entry_count} (round {round_idx + 1}) started: {entry_point}")
                    self._analyze_single_entry(entry_point)
                    read_fields_by_ep[entry_point] = set(self._last_entry_read_class_fields or ())
                    if verbose:
                        print(f"[P3] entry {offset}/{entry_count} (round {round_idx + 1}) completed: {entry_point}")
                if round_idx >= 2:
                    break
                all_class_ids.update(
                    members_loader._live_members.keys() if hasattr(members_loader, "_live_members") else ()
                )
                grown_fields = {
                    (cid, fname)
                    for cid in all_class_ids
                    for fname, val in (members_loader.get_item_by_id(cid) or {}).items()
                    if _field_snap_count(val) > pre_counts.get(cid, {}).get(fname, 0)
                }
                if not grown_fields:
                    break
                active_entries = [
                    ep for ep in member_entries
                    if read_fields_by_ep.get(ep) and (read_fields_by_ep[ep] & grown_fields)
                ]
                if not active_entries:
                    break

        self.loader.save_call_paths_p3(self.path_manager.paths)
