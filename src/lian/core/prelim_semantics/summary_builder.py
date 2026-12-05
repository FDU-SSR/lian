#!/usr/bin/env python3

import traceback

import numpy

from lian.config.constants import (
    ANALYSIS_PHASE_ID,
    RETURN_STMT_OPERATION,
    SUMMARY_GENERAL_SYMBOL_ID,
)
from lian.core.sfg_dumper import SFGDumper
from lian.util import util
from lian.common_structs import (
    ComputeFrame,
    CountStmtDefStateNode,
    MethodSummaryTemplate,
    State,
    StmtStatus,
    Symbol,
    SymbolDefNode,
    SymbolStateSpace,
)


class SummaryBuilderMixin:
    def _fuse_duplicate_defined_states(self, stmt_id, stmt, frame: ComputeFrame, status: StmtStatus):
        defined_states = status.defined_states
        if len(defined_states) <= 1:
            return

        space = frame.symbol_state_space
        seen_sids = set()
        has_dup = False
        for idx in defined_states:
            state = space[idx]
            if isinstance(state, State) and state.state_id != -1:
                if state.state_id in seen_sids:
                    has_dup = True
                    break
                seen_sids.add(state.state_id)
        if not has_dup:
            return

        groups = {}
        for idx in defined_states:
            state = space[idx]
            if isinstance(state, State) and state.state_id != -1:
                groups.setdefault(state.state_id, set()).add(idx)

        memo = {}
        for state_id, group in groups.items():
            if len(group) <= 1:
                continue
            frame.stmt_state_analysis.fuse_states_to_one_state(
                group, stmt_id, stmt, status, _memo=memo
            )

        for sid, (fused_idx, merged_inputs) in list(memo.items()):
            if sid in groups:
                extra = groups[sid] - merged_inputs - {fused_idx}
                if extra:
                    frame.stmt_state_analysis.fuse_states_to_one_state(
                        extra | {fused_idx}, stmt_id, stmt, status, _memo=memo
                    )

        remapped = {}
        for sid, (fused_idx, merged_inputs) in memo.items():
            if sid not in groups:
                continue
            defined_states.difference_update(merged_inputs)
            defined_states.add(fused_idx)
            for old_idx in merged_inputs:
                remapped[old_idx] = fused_idx

        if not remapped:
            return

        def _remap_set(idx_set):
            if not idx_set or not any(idx in remapped for idx in idx_set):
                return idx_set
            return {remapped.get(idx, idx) for idx in idx_set}

        if status.defined_symbol >= 0:
            defined_symbol = space[status.defined_symbol]
            if isinstance(defined_symbol, Symbol) and defined_symbol.states:
                defined_symbol.states = _remap_set(defined_symbol.states)

        imp_symbol_ids = set()
        for imp_idx in status.implicitly_defined_symbols:
            imp_sym = space[imp_idx]
            if isinstance(imp_sym, Symbol):
                if imp_sym.states:
                    imp_sym.states = _remap_set(imp_sym.states)
                imp_symbol_ids.add(imp_sym.symbol_id)

        if imp_symbol_ids:
            for summary_obj in (
                getattr(frame, "method_summary_template", None),
                getattr(frame, "method_summary_instance", None),
            ):
                if not summary_obj:
                    continue
                for record_name in ("defined_external_symbols", "this_symbols"):
                    record = getattr(summary_obj, record_name, None)
                    if not record:
                        continue
                    for sym_id in imp_symbol_ids:
                        if sym_id in record:
                            record[sym_id] = _remap_set(record[sym_id])

    def group_states_with_state_ids(self, frame: ComputeFrame, state_indexes: set):
        state_id_to_indexes = {}
        space = frame.symbol_state_space
        for index in state_indexes:
            if not isinstance(state := space[index], State):
                continue
            state_id = state.state_id
            util.add_to_dict_with_default_set(state_id_to_indexes, state_id, index)
        return state_id_to_indexes

    def update_method_def_use_summary(self, stmt_id, frame: ComputeFrame):
        summary = frame.method_def_use_summary
        status = frame.stmt_id_to_status[stmt_id]
        for implicitly_defined_symbols_index in status.implicitly_defined_symbols:
            implicitly_defined_symbol = frame.symbol_state_space[implicitly_defined_symbols_index]
            if not isinstance(implicitly_defined_symbol, Symbol):
                continue
            symbol_id = implicitly_defined_symbol.symbol_id
            if symbol_id in frame.all_local_symbol_ids:
                continue
            # only keyword global and nonlocal symbol can be added in defined_external_symbol_ids in python

        for sym_idx in status.implicitly_used_symbols:
            used_sym = frame.symbol_state_space[sym_idx]
            if not isinstance(used_sym, Symbol):
                continue
            symbol_id = used_sym.symbol_id
            if symbol_id in frame.all_local_symbol_ids:
                continue
            summary.used_external_symbol_ids.add(symbol_id)

    def save_analysis_summary_and_space(self, frame: ComputeFrame, method_summary: MethodSummaryTemplate, compact_space: SymbolStateSpace):
        self.loader.save_symbol_state_space_summary_p2(frame.method_id, compact_space)
        self.loader.save_method_summary_template(frame.method_id, method_summary)

    def _fuse_index_set_by_state_id(
        self, frame: ComputeFrame, raw_indexes, stmt_id, stmt, status, memo, index_to_default_value=None
    ):
        if len(raw_indexes) <= 1:
            return raw_indexes
        state_id_to_indexes = self.group_states_with_state_ids(frame, raw_indexes)
        fused_indexes = {
            idx for idx in raw_indexes
            if not isinstance(frame.symbol_state_space[idx], State)
        }
        for same_id_indexes in state_id_to_indexes.values():
            if len(same_id_indexes) == 1:
                fused_indexes.update(same_id_indexes)
                continue
            default_val_id = (
                next((index_to_default_value[i] for i in same_id_indexes if i in index_to_default_value), None)
                if index_to_default_value is not None else None
            )
            fusion_state = frame.stmt_state_analysis.fuse_states_to_one_state(
                same_id_indexes, stmt_id, stmt, status, _memo=memo
            )
            fused_indexes.update(fusion_state)
            if default_val_id is not None:
                for fused_idx in fusion_state:
                    index_to_default_value[fused_idx] = default_val_id
        return fused_indexes

    def generate_and_save_analysis_summary(self, frame: ComputeFrame, method_summary: MethodSummaryTemplate):
        def_use_summary = frame.method_def_use_summary
        if util.is_empty(def_use_summary):
            return

        symbol_state_space = frame.symbol_state_space

        basic_target_symbol_ids = set()
        for each_id_set in (
            {pair[0] for pair in def_use_summary.parameter_symbol_ids}, # 只取每个二元组的前一个元素
            [def_use_summary.this_symbol_id],
            # def_use_summary.used_external_symbol_ids,
            def_use_summary.defined_external_symbol_ids,
        ):
            basic_target_symbol_ids.update(each_id_set)

        all_indexes = set()
        last_exit_info = None
        summary_fuse_memo = {}

        for stmt_id in util.find_cfg_last_nodes(frame.cfg):
            stmt = frame.unit_gir.get_stmt_by_id(stmt_id)
            status = frame.stmt_id_to_status.get(stmt_id)
            if status is None:
                continue
            last_exit_info = (stmt_id, stmt, status)
            current_symbol_bits = status.out_symbol_bits
            current_state_bits = status.out_state_bits

            # obtain target symbol_ids
            returned_states = set()
            current_symbol_ids = basic_target_symbol_ids.copy()
            if stmt is not None and stmt.operation in RETURN_STMT_OPERATION and len(status.used_symbols) != 0: # 说明该语句有return_symbol
                returned_symbol_index = status.used_symbols[0]
                returned_symbol = symbol_state_space[returned_symbol_index]
                if isinstance(returned_symbol, Symbol):
                    returned_states.update(returned_symbol.states)
                else:
                    returned_states.add(returned_symbol_index)

            # get current out_bits from return_stmt_id
            available_defined_symbols = frame.symbol_bit_vector_manager.explain(current_symbol_bits) # 收集到当前last_stmt中所有可用last_symbol_def
            available_defined_states = frame.state_bit_vector_manager.explain(current_state_bits)
            # find symbol_ids' states
            old_states = set()
            symbol_id_to_old_state_indexes= {}
            for symbol_def_node in available_defined_symbols:
                if not isinstance(symbol_def_node, SymbolDefNode):
                    continue
                symbol_id = symbol_def_node.symbol_id
                if symbol_id in current_symbol_ids: # 说明是我们需要放到summary中去的symbol
                     symbol = symbol_state_space[symbol_def_node.index]
                     # get old_states
                     if symbol and isinstance(symbol, Symbol):
                        util.add_to_dict_with_default_set(symbol_id_to_old_state_indexes, symbol_id, symbol.states)

            # 统一更新所有小弟
            state_index_old_to_new = {}
            available_state_indexes = None
            unchanged_state_indexes = set()
            required_state_indexes = set()
            index_available_state_definitions = getattr(
                self.resolver, "_index_available_state_definitions", None
            )

            def retrieve_latest_summary_states(state_indexes):
                nonlocal available_state_indexes
                if index_available_state_definitions is None:
                    return self.resolver.retrieve_latest_states(
                        frame,
                        stmt_id,
                        symbol_state_space,
                        state_indexes,
                        available_defined_states,
                        state_index_old_to_new,
                    )
                if available_state_indexes is None:
                    available_state_indexes = (
                        index_available_state_definitions(
                            frame, available_defined_states
                        )
                    )
                return self.resolver.retrieve_latest_states(
                    frame,
                    stmt_id,
                    symbol_state_space,
                    state_indexes,
                    available_defined_states,
                    state_index_old_to_new,
                    available_state_indexes=available_state_indexes,
                    unchanged_state_indexes=unchanged_state_indexes,
                    required_state_indexes=required_state_indexes,
                )

            symbol_id_to_latest_state_indexes = {}
            for symbol_id in symbol_id_to_old_state_indexes:
                old_states = symbol_id_to_old_state_indexes[symbol_id]
                latest_states = retrieve_latest_summary_states(old_states)
                # 将latest_states中所有state_id相同的states进行合并成一个state,避免summary中保存的state过多。
                symbol_id_to_latest_state_indexes[symbol_id] = self._fuse_index_set_by_state_id(
                    frame, latest_states, stmt_id, stmt, status, summary_fuse_memo
                )

            # 补充defined_external_symbol_ids的情况，因为defined_external_symbol_ids在frame里没有symbol_def_node
            for symbol_id in def_use_summary.defined_external_symbol_ids:
                if symbol_id in symbol_id_to_latest_state_indexes:
                    continue
                state_index = frame.external_symbol_id_to_initial_state_index.get(symbol_id, None)
                if state_index is not None and state_index >= 0:
                    latest_states = retrieve_latest_summary_states({state_index})
                    symbol_id_to_latest_state_indexes[symbol_id] = self._fuse_index_set_by_state_id(
                        frame, latest_states, stmt_id, stmt, status, summary_fuse_memo
                    )

            # save results
            lines_to_be_updated = (
                (def_use_summary.parameter_symbol_ids,          method_summary.parameter_symbols),
                # (def_use_summary.used_external_symbol_ids,      method_summary.used_external_symbols),
                (def_use_summary.defined_external_symbol_ids,   method_summary.defined_external_symbols),
                # (def_use_summary.return_symbol_ids,             method_summary.return_symbols),
                # (returned_symbol_id,                            method_summary.return_symbols),
                (set(),                                         method_summary.key_dynamic_content),
                ([def_use_summary.this_symbol_id],        method_summary.this_symbols),
            )
            # 逐条语句添加
            for summary_ids, content_record in lines_to_be_updated:
                for symbol_id in summary_ids:
                    default_value_symbol_id = -1
                    if isinstance(symbol_id, (int, numpy.int64)):
                        default_value_symbol_id = -1
                    # only parameter_symbol_id may have a default_value_symbol_id
                    elif isinstance(symbol_id, tuple):
                        symbol_id = symbol_id[0]
                        #default_value_symbol_id = symbol_id[1]

                    if symbol_id in symbol_id_to_latest_state_indexes:
                        state_indexes = symbol_id_to_latest_state_indexes[symbol_id]
                        for each_state_index in state_indexes:
                            util.add_to_dict_with_default_set(
                                content_record,
                                symbol_id,
                                {each_state_index}
                            )
                            if default_value_symbol_id != -1:
                                method_summary.index_to_default_value[each_state_index] = default_value_symbol_id

            # 处理return
            new_return_states = retrieve_latest_summary_states(returned_states)

            if new_return_states:
                util.add_to_dict_with_default_set(
                    method_summary.return_symbols,
                    SUMMARY_GENERAL_SYMBOL_ID.RETURN_SYMBOL_ID,
                    new_return_states
                )

        if last_exit_info is not None:
            fusion_stmt_id, fusion_stmt, fusion_status = last_exit_info
            for content_record in (
                method_summary.parameter_symbols,
                method_summary.defined_external_symbols,
                method_summary.this_symbols,
                method_summary.return_symbols,
            ):
                for symbol_id, raw_indexes in list(content_record.items()):
                    if len(raw_indexes) > 1:
                        content_record[symbol_id] = self._fuse_index_set_by_state_id(
                            frame, raw_indexes, fusion_stmt_id, fusion_stmt, fusion_status,
                            summary_fuse_memo, method_summary.index_to_default_value,
                        )

            all_indexes = set()
            for content_record in (
                method_summary.parameter_symbols,
                method_summary.defined_external_symbols,
                method_summary.key_dynamic_content,
                method_summary.this_symbols,
                method_summary.return_symbols,
            ):
                for state_index_set in content_record.values():
                    all_indexes.update(state_index_set)

        method_summary.external_symbol_to_state = frame.external_symbol_id_to_initial_state_index

        if self.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
            # save space
            compact_space = frame.symbol_state_space.extract_related_elements_to_new_space(all_indexes)
            compact_space.compact_duplicate_state_ids()
            # adjust ids and save summary template
            method_summary.adjust_ids(compact_space.old_index_to_new_index)
            self.save_analysis_summary_and_space(frame, method_summary, compact_space)
        return method_summary

    def save_graph_to_dot(self, graph, entry_point, phase_id, symbol_state_space):
        if not (self.options.graph or self.options.complete_graph):
            return

        if graph is None or len(graph) == 0:
            return

        dumper = SFGDumper(
            loader=self.loader,
            options=self.options,
            phase_id=phase_id,
            entry_point=entry_point,
            symbol_state_space=symbol_state_space,
            graph=graph,
            taint_manager=None
        )

        try:
            file_name = dumper.dump_to_file()
            if self.options.debug:
                util.debug(">>> Write state flow graph to dot file: ", file_name)
        except Exception:
            if not self.options.quiet:
                util.error("An error occurred while writing state flow graph to dot file.")
                traceback.print_exc()

    def collect_defined_states_amount_for_debug(self, stmt_id, stmt, new_out_states_len, in_states):
        op = stmt.operation if stmt is not None else ""

        if stmt_id not in self.count_stmt_defined_states_for_debug:
            self.count_stmt_defined_states_for_debug[stmt_id] = CountStmtDefStateNode(stmt_id, op, in_states)
        self.count_stmt_defined_states_for_debug[stmt_id].add_new_states_count(new_out_states_len)

        if op not in self.count_stmt_defined_states_number_for_debug:
            self.count_stmt_defined_states_number_for_debug[op] = 0
        self.count_stmt_defined_states_number_for_debug[op] += new_out_states_len

    def print_count_stmt_def_states(self):
        filtered_stmts_nodes = [node for node in self.count_stmt_defined_states_for_debug.values() if node.new_out_states_len >= 5]
        sorted_stmts_nodes = sorted(filtered_stmts_nodes, key=lambda x: x.new_out_states_len, reverse=True)
        counter = 0
        for node in sorted_stmts_nodes:
            if counter >= 20:
                break
            counter+=1
            node.print_as_dict()

        sorted_ops = sorted(self.count_stmt_defined_states_number_for_debug.items(), key=lambda x: x[1], reverse=True)
        counter = 0
        for each_op in sorted_ops:
            if counter >= 20:
                break
            counter+=1
