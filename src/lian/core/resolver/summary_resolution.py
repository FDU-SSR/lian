#!/usr/bin/env python3

from lian.config import config
from lian.config.constants import ANALYSIS_PHASE_ID, LIAN_INTERNAL, STATE_TYPE_KIND
from lian.util import util
from lian.util.decorators import static_vars
from lian.common_structs import (
    CallSite,
    ComputeFrame,
    DeferredIndexUpdate,
    State,
    SymbolStateSpace,
)


class SummaryResolutionMixin:
    def resolve_anything_in_summary_generation(
            self, state_index, caller_frame: ComputeFrame, stmt_id, callee_id = -1, deferred_index_updates = None,
            set_to_update = None, parameter_symbol_id = -1
            ):
        '''
        在apply_summary时，若callee的state_summary中，有将要关联的state是anything(external或parameter)，则通过该方法找到concrete_state，并更新set_to_update
        '''
        state = caller_frame.symbol_state_space[state_index]
        if not isinstance(state, State):
            return
        state_symbol_id = state.source_symbol_id
        access_path = state.access_path.copy()
        data_type = state.data_type
        caller_symbol_state_space = caller_frame.symbol_state_space
        current_space = None
        new_space = None
        new_indexes = set()
        source_state_indexes = set()

        if self.loader.is_class_decl(state_symbol_id) or self.loader.is_method_decl(state_symbol_id):
            return

        if data_type == LIAN_INTERNAL.THIS or (
            caller_frame.method_def_use_summary is not None
            and state_symbol_id == caller_frame.method_def_use_summary.this_symbol_id
        ):
            pass

        # 若anything的source是callee参数。
        if self.loader.is_parameter_decl_of_method(state_symbol_id, callee_id):
            if set_to_update is None or deferred_index_updates is None:
                return
            # 收集初始的arg_indexes
            arg_state_indexes = set()
            call_site = CallSite(caller_frame.method_id, stmt_id, callee_id)
            if caller_frame.stmt_state_analysis.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
                parameter_mapping_list = self.loader.get_parameter_mapping_p2(call_site)
            else:
                parameter_mapping_list = self.loader.get_parameter_mapping_p3(call_site)
            if util.is_empty(parameter_mapping_list):
                return
            for each_mapping in parameter_mapping_list:
                if each_mapping.parameter_symbol_id == state_symbol_id:
                    arg_state_indexes.add(each_mapping.arg_index_in_space)
            deferred_index_update = DeferredIndexUpdate(
                state_index = state_index, state_symbol_id = state_symbol_id, stmt_id = stmt_id,
                arg_state_indexes = arg_state_indexes, access_path = access_path, set_to_update = set_to_update
                )
            deferred_index_updates.add(deferred_index_update) # 延迟更新。会通过update_deferred_index方法更新

            if state_symbol_id != parameter_symbol_id:
                set_to_update.discard(state_index)
                return
            else:
                # anything_state的src_symbol是parameter自身。说明是a.f=%v1或a.f=a.*的形式
                concrete_state_index = self.resolve_anything_with_same_src_symbol_in_summary_generation(
                    state_index, caller_frame, stmt_id, callee_id, parameter_symbol_id,
                    deferred_index_updates, set_to_update, arg_state_indexes
                )
                if concrete_state_index and concrete_state_index != state_index:
                    set_to_update.add(concrete_state_index)
                    set_to_update.discard(state_index)
                return

        if state_symbol_id not in caller_frame.defined_symbols:
            return
        source_state_indexes = self.get_latest_source_state_indexes(caller_frame, state_symbol_id)
        if not source_state_indexes:
            return

        accessed_states = self.get_state_from_path(caller_symbol_state_space, access_path, source_state_indexes)
        if accessed_states:
            set_to_update.discard(state_index)
            set_to_update.update(accessed_states)
            return

    def reset_ras_result_cache(self):
        self.ras_result_cache = {}

    @static_vars(processing_list = set)
    def resolve_anything_with_same_src_symbol_in_summary_generation(
        self, state_index, caller_frame: ComputeFrame, stmt_id, callee_id, parameter_symbol_id = -1,
        deferred_index_updates = None, set_to_update = None, arg_state_indexes = None
        ):
        state = caller_frame.symbol_state_space[state_index]
        if not isinstance(state, State):
            return None
        access_path = state.access_path

        cached_index = self.ras_result_cache.get(state_index)
        if cached_index is not None:
            return cached_index

        state_identifier = id(access_path)
        processing = self.resolve_anything_with_same_src_symbol_in_summary_generation.processing_list
        # 循环依赖或没有fields或a.f=a
        if state_identifier in processing or not state.fields or len(access_path) == 1:
            if set_to_update is not None:
                set_to_update.discard(state_index)
                if deferred_index_updates is not None:
                    deferred_index_update = DeferredIndexUpdate(
                        state_index = state_index, state_symbol_id = parameter_symbol_id, stmt_id = stmt_id,
                        arg_state_indexes = arg_state_indexes, access_path = access_path, set_to_update = set_to_update
                    )
                    deferred_index_updates.add(deferred_index_update)
            return None
        processing.add(state_identifier)

        created_state = state.copy(stmt_id)
        change_flag = False
        try:
            for field_name, field_indexes in state.fields.items():
                for field_index in field_indexes:
                    if field_index < 0:
                        continue
                    field_state = caller_frame.symbol_state_space[field_index]
                    if field_state is None or not isinstance(field_state, State):
                        continue
                    if field_state.state_type != STATE_TYPE_KIND.ANYTHING: # field_state.g=1
                        continue
                    elif field_state.source_symbol_id != parameter_symbol_id: # field_state.g=external
                        self.resolve_anything_in_summary_generation(
                            field_index, caller_frame, stmt_id, callee_id, deferred_index_updates,
                            created_state.fields[field_name], parameter_symbol_id
                        )
                        change_flag = True
                    else: # v1.g=v2 或 field_state.g=a.*
                        if set_to_update is not None:
                            set_to_update.discard(state_index)
                        created_state.fields[field_name].discard(field_index)
                        new_state_index = self.resolve_anything_with_same_src_symbol_in_summary_generation(
                            field_index, caller_frame, stmt_id, callee_id, parameter_symbol_id,
                            deferred_index_updates, created_state.fields[field_name], arg_state_indexes
                        )
                        change_flag = True
                        if new_state_index is not None:
                            created_state.fields[field_name].add(new_state_index)

            if change_flag:
                created_state.state_type = STATE_TYPE_KIND.REGULAR
                return_index = caller_frame.symbol_state_space.add(created_state)
                self.ras_result_cache[state_index] = return_index
                return return_index
            self.ras_result_cache[state_index] = state_index
            return state_index
        finally:
            processing.discard(state_identifier)

    def update_deferred_index(self, old_to_new_index, deferred_index_updates, current_space):
        for deferred_index_update in deferred_index_updates:
            deferred_index_update: DeferredIndexUpdate
            old_arg_indexes = deferred_index_update.arg_state_indexes
            access_path = deferred_index_update.access_path
            set_to_update = deferred_index_update.set_to_update
            # 从被callee_summary更新完的arg_states中找
            updated_arg_indexes = {old_to_new_index.get(old_arg_index, old_arg_index) for old_arg_index in old_arg_indexes}
            concrete_states = self.get_state_from_path(current_space, access_path, updated_arg_indexes)
            set_to_update.update(concrete_states)
            if len(set_to_update) > config.MAX_FIELD_STATES:
                kept = current_space.cap_state_indexes(set_to_update, config.MAX_FIELD_STATES)
                set_to_update.clear()
                set_to_update.update(kept)

    def are_states_identical(self, state_index1, state_index2, space1: SymbolStateSpace, space2: SymbolStateSpace):
        visited = set()

        def are_child_identical(child_index1, child_index2):
            pair = (child_index1, child_index2)
            if pair in visited:
                return True
            visited.add(pair)

            state1 = space1[child_index1]
            state2 = space2[child_index2]
            if not (state1 and isinstance(state1, State) and state2 and isinstance(state2, State)):
                return False
            if bool(state1.array) != bool(state2.array) or bool(state1.fields) != bool(state2.fields):
                return False

            if state1.array and state2.array:
                if len(state1.array) != len(state2.array):
                    return False
                for child_group1, child_group2 in zip(state1.array, state2.array):
                    if len(child_group1) != len(child_group2):
                        return False
                    for child1, child2 in zip(sorted(list(child_group1)), sorted(list(child_group2))):
                        if not are_child_identical(child1, child2):
                            return False
                return True

            if state1.fields and state2.fields:
                if len(state1.fields) != len(state2.fields):
                    return False
                for child_key1, child_key2 in zip(sorted(state1.fields), sorted(state2.fields)):
                    if child_key1 != child_key2:
                        return False
                    child_group1 = sorted(list(state1.fields[child_key1]))
                    child_group2 = sorted(list(state2.fields[child_key2]))
                    if len(child_group1) != len(child_group2):
                        return False
                    for child1, child2 in zip(child_group1, child_group2):
                        if not are_child_identical(child1, child2):
                            return False
                return True

            return state1.value == state2.value

        return are_child_identical(state_index1, state_index2)
