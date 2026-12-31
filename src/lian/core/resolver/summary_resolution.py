#!/usr/bin/env python3

from lian.config import config
from lian.config.constants import ANALYSIS_PHASE_ID, STATE_TYPE_KIND
from lian.util import util
from lian.util.decorators import static_vars
from lian.common_structs import (
    CallSite,
    ComputeFrame,
    DeferredIndexUpdate,
    State,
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
        caller_symbol_state_space = caller_frame.symbol_state_space

        if (
            self.loader.is_class_decl(state_symbol_id)
            or self.loader.is_method_decl(state_symbol_id)
            or (callable(getattr(self.loader, "is_namespace_decl", None)) and self.loader.is_namespace_decl(state_symbol_id))
        ):
            return

        # 若anything的source是callee参数。
        if self.loader.is_parameter_decl_of_method(state_symbol_id, callee_id):
            if set_to_update is None or deferred_index_updates is None:
                return
            # 收集初始的arg_indexes（按 call site 缓存映射，避免重复查询 loader）
            phase_id = caller_frame.stmt_state_analysis.analysis_phase_id
            pm_cache = getattr(self, "_param_mapping_cache", None)
            if pm_cache is None:
                pm_cache = self._param_mapping_cache = {}
            pm_key = (caller_frame.method_id, stmt_id, callee_id, phase_id)
            param_map = pm_cache.get(pm_key)
            if param_map is None:
                call_site = CallSite(caller_frame.method_id, stmt_id, callee_id)
                if phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
                    parameter_mapping_list = self.loader.get_parameter_mapping_p2(call_site)
                else:
                    parameter_mapping_list = self.loader.get_parameter_mapping_p3(call_site)
                param_map = {}
                if not util.is_empty(parameter_mapping_list):
                    for each_mapping in parameter_mapping_list:
                        param_map.setdefault(each_mapping.parameter_symbol_id, set()).add(
                            each_mapping.arg_index_in_space
                        )
                pm_cache[pm_key] = param_map
            if not param_map:
                return
            raw_arg_indexes = param_map.get(state_symbol_id)
            arg_state_indexes = raw_arg_indexes.copy() if raw_arg_indexes else set()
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
        ext_cache = getattr(self, "_ext_anything_cache", None)
        if ext_cache is None:
            ext_cache = self._ext_anything_cache = {}
        ext_key = (caller_frame.method_id, stmt_id, state_index)
        accessed_states = ext_cache.get(ext_key)
        if accessed_states is None:
            source_state_indexes = self.get_latest_source_state_indexes(caller_frame, state_symbol_id)
            if not source_state_indexes:
                ext_cache[ext_key] = ()
                return
            resolved = self.get_state_from_path(caller_symbol_state_space, access_path, source_state_indexes)
            accessed_states = frozenset(resolved) if resolved else ()
            ext_cache[ext_key] = accessed_states
        if accessed_states:
            set_to_update.discard(state_index)
            set_to_update.update(accessed_states)
            return

    def reset_ras_result_cache(self):
        self.ras_result_cache = {}
        self._param_mapping_cache = {}
        self._ext_anything_cache = {}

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

        raw_space = getattr(caller_frame.symbol_state_space, "space", None)
        space_len = len(raw_space) if raw_space is not None else 0
        has_anything_child = False
        for field_indexes in state.fields.values():
            for field_index in field_indexes:
                if field_index < 0:
                    continue
                if raw_space is not None and type(field_index) is int:
                    field_state = raw_space[field_index] if field_index < space_len else None
                else:
                    field_state = caller_frame.symbol_state_space[field_index]
                if isinstance(field_state, State) and field_state.state_type == STATE_TYPE_KIND.ANYTHING:
                    has_anything_child = True
                    break
            if has_anything_child:
                break
        if not has_anything_child:
            processing.discard(state_identifier)
            self.ras_result_cache[state_index] = state_index
            return state_index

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
