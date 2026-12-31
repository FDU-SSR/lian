#!/usr/bin/env python3

from lian.config import config
from lian.config.constants import (
    ACCESS_POINT_KIND,
    ANALYSIS_PHASE_ID,
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
)
from lian.util import util
from lian.common_structs import (
    AccessPoint,
    CallSite,
    MethodCallArguments,
    MethodSummaryTemplate,
    P2ResultFlag,
    ParameterMapping,
    ShiftIndexResult,
    State,
    StateDefNode,
    StmtStatus,
    Symbol,
    SymbolStateSpace,
)

_IMMUTABLE_LEAF_DATA_TYPES = frozenset({
    LIAN_INTERNAL.BOOL,
    LIAN_INTERNAL.INT,
    LIAN_INTERNAL.FLOAT,
    LIAN_INTERNAL.STRING,
    LIAN_INTERNAL.NULL,
    LIAN_INTERNAL.UNDEFINED,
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
})


class SummaryApplyMixin:
    def _resolve_and_cap_tangping_elements(self, elements, stmt_id, callee_id):
        if not elements:
            return set()
        out = set(elements)
        space = self.frame.symbol_state_space
        for elem_idx in tuple(out):
            elem_state = space[elem_idx]
            if type(elem_state) is not State:
                out.discard(elem_idx)
                continue
            if elem_state.state_type == STATE_TYPE_KIND.ANYTHING:
                self.resolver.resolve_anything_in_summary_generation(
                    elem_idx,
                    self.frame,
                    stmt_id,
                    callee_id,
                    set_to_update=out,
                )
        return self._cap_tangping_elements(out)

    def apply_parameter_summary_to_args_states(
        self,
        stmt_id,
        stmt,
        status: StmtStatus,
        last_state_indexes: set[int],
        old_arg_state_index,
        old_to_new_arg_state,
        parameter_symbol_id=-1,
        callee_id=-1,
        deferred_index_updates=None,
        old_to_latest_old_arg_state=None,
        available_state_indexes_cache=None,
        callee_effects=None,
        skip_if_no_effects=True,
        shared_cache=None,
        shared_fuse_memo=None,
    ):
        if old_to_latest_old_arg_state is None:
            old_to_latest_old_arg_state = {}

        if callee_effects is not None:
            src_arrays, src_fields, tangping_flag, src_tp = callee_effects[:4]
            tp_pre_resolved = len(callee_effects) >= 5
        else:
            callee_effects = self.collect_callee_state_effects(
                last_state_indexes, stmt_id, callee_id, stmt, status
            )
            src_arrays, src_fields, tangping_flag, src_tp = callee_effects[:4]
            tp_pre_resolved = True

        if (
            skip_if_no_effects
            and not src_arrays
            and not src_fields
            and not tangping_flag
            and not src_tp
        ):
            return

        if old_arg_state_index in old_to_new_arg_state:
            existing_new_idx = old_to_new_arg_state[old_arg_state_index]
            target_state = self.frame.symbol_state_space[existing_new_idx]
            pre_latest_idx = -1
        else:
            pre_latest_idx = self.resolve_latest_arg_state_index(
                stmt_id,
                status,
                old_arg_state_index,
                old_to_latest_old_arg_state,
                available_state_indexes_cache,
            )
            if pre_latest_idx == -1:
                return
            target_state = self.frame.symbol_state_space[pre_latest_idx]
            existing_new_idx = -1

        # 更新caller实参的array/fields/tangping
        if type(target_state) is State and (target_state.tangping_flag or tangping_flag):
            flat_tp = callee_effects[4] if (isinstance(callee_effects, list) and len(callee_effects) >= 5) else None
            if flat_tp is None:
                combined = set(src_tp) if src_tp else set()
                for arr_set in src_arrays:
                    combined.update(arr_set)
                for fset in src_fields.values():
                    combined.update(fset)
                flat_tp = self._resolve_and_cap_tangping_elements(combined, stmt_id, callee_id)
                if isinstance(callee_effects, list) and len(callee_effects) >= 5:
                    callee_effects[4] = flat_tp
            if skip_if_no_effects and target_state.tangping_flag and flat_tp.issubset(target_state.tangping_elements):
                return
            new_arg_state_index = (
                existing_new_idx
                if existing_new_idx != -1
                else self.copy_on_write_arg_state(
                    stmt_id,
                    stmt,
                    status,
                    old_arg_state_index,
                    old_to_new_arg_state,
                    old_to_latest_old_arg_state,
                    available_state_indexes_cache,
                    pre_resolved_latest_index=pre_latest_idx,
                )
            )
            if new_arg_state_index == -1:
                return
            new_arg_state: State = self.frame.symbol_state_space[new_arg_state_index]
            self.merge_callee_tangping_into_arg_state(
                new_arg_state, True, flat_tp, stmt_id, callee_id, already_resolved=True
            )
            return

        new_arg_state_index = (
            existing_new_idx
            if existing_new_idx != -1
            else self.copy_on_write_arg_state(
                stmt_id,
                stmt,
                status,
                old_arg_state_index,
                old_to_new_arg_state,
                old_to_latest_old_arg_state,
                available_state_indexes_cache,
                pre_resolved_latest_index=pre_latest_idx,
            )
        )
        if new_arg_state_index == -1:
            return
        new_arg_state = self.frame.symbol_state_space[new_arg_state_index]
        callee_state_arrays = [s.copy() for s in src_arrays]
        callee_state_fields = {k: v.copy() for k, v in src_fields.items()}
        self.merge_callee_arrays_into_arg_state(new_arg_state, callee_state_arrays)
        if src_tp:
            self.merge_callee_tangping_into_arg_state(
                new_arg_state, tangping_flag, src_tp, stmt_id, callee_id, already_resolved=tp_pre_resolved
            )
        touched_fields = self.merge_callee_fields_into_arg_state(
            stmt_id, stmt, status, new_arg_state, callee_state_fields, parameter_symbol_id,
            shared_cache=shared_cache, shared_fuse_memo=shared_fuse_memo,
        )
        if touched_fields:
            self.resolve_anything_in_arg_fields(
                new_arg_state.fields,
                stmt_id,
                parameter_symbol_id,
                callee_id,
                deferred_index_updates,
                target_fields=touched_fields,
            )

    def collect_callee_state_effects(self, last_state_indexes, stmt_id, callee_id, stmt=None, status=None):
        callee_state_arrays: list[set] = []
        callee_state_fields = {}
        tangping_flag = False
        tangping_elements = set()

        for each_state_index in last_state_indexes:
            each_last_state = self.frame.symbol_state_space[each_state_index]
            if not (each_last_state and isinstance(each_last_state, State)):
                continue

            if each_last_state.tangping_flag:
                tangping_flag = True
                tangping_elements.update(each_last_state.tangping_elements)

            for index in range(len(each_last_state.array)):
                util.add_to_list_with_default_set(callee_state_arrays, index, each_last_state.array[index])

            each_state_fields = each_last_state.fields.copy()
            for field_name in each_state_fields:
                util.add_to_dict_with_default_set(callee_state_fields, field_name, each_state_fields[field_name])

        if len(last_state_indexes) > 1 and stmt is not None and status is not None:
            fuse_memo = {}
            for field_name, field_set in callee_state_fields.items():
                if len(field_set) > 1:
                    callee_state_fields[field_name] = self._dedup_state_indexes_by_state_id(
                        field_set, stmt_id, stmt, status, memo=fuse_memo
                    )
            for idx, arr_set in enumerate(callee_state_arrays):
                if len(arr_set) > 1:
                    callee_state_arrays[idx] = self._dedup_state_indexes_by_state_id(
                        arr_set, stmt_id, stmt, status, memo=fuse_memo
                    )

        self.resolve_anything_in_arrays(callee_state_arrays, stmt_id, callee_id)
        if tangping_elements:
            tangping_elements = self._resolve_and_cap_tangping_elements(tangping_elements, stmt_id, callee_id)

        return [callee_state_arrays, callee_state_fields, tangping_flag, tangping_elements, None]

    def resolve_anything_in_arrays(self, callee_state_arrays, stmt_id, callee_id):
        for index, states in enumerate(callee_state_arrays):
            for each_array_state_index in list(states):
                each_array_state = self.frame.symbol_state_space[each_array_state_index]
                if not isinstance(each_array_state, State):
                    continue
                if each_array_state.state_type == STATE_TYPE_KIND.ANYTHING:
                    self.resolver.resolve_anything_in_summary_generation(
                        each_array_state_index,
                        self.frame,
                        stmt_id,
                        callee_id,
                        set_to_update=callee_state_arrays[index],
                    )

    def merge_callee_arrays_into_arg_state(self, arg_state: State, callee_state_arrays: list[set]):
        new_array = arg_state.array.copy()
        for index in range(len(callee_state_arrays)):
            slot_vals = callee_state_arrays[index]
            if not util.add_to_list_with_default_set(
                new_array, index, slot_vals, max_len=config.MAX_ARRAY_LEN
            ):
                arg_state.array = new_array
                self.make_state_tangping(arg_state)
                arg_state.tangping_elements.update(slot_vals)
                for rem_idx in range(index + 1, len(callee_state_arrays)):
                    arg_state.tangping_elements.update(callee_state_arrays[rem_idx])
                arg_state.tangping_elements = self._cap_tangping_elements(arg_state.tangping_elements)
                return
            if len(new_array[index]) > config.MAX_FIELD_STATES:
                new_array[index] = self.frame.symbol_state_space.cap_state_indexes(
                    new_array[index], config.MAX_FIELD_STATES
                )
        arg_state.array = new_array

    def merge_callee_tangping_into_arg_state(
        self, arg_state: State, tangping_flag: bool, tangping_elements: set, stmt_id, callee_id,
        already_resolved: bool = False,
    ):
        if not (tangping_flag or tangping_elements):
            return

        if already_resolved:
            resolved_tp = tangping_elements
        else:
            resolved_tp = self._resolve_and_cap_tangping_elements(tangping_elements, stmt_id, callee_id)
        if arg_state.tangping_flag and resolved_tp.issubset(arg_state.tangping_elements):
            return
        arg_state.tangping_flag |= tangping_flag
        if arg_state.tangping_flag:
            self.make_state_tangping(arg_state)
        if already_resolved and not arg_state.tangping_elements and len(resolved_tp) <= config.MAX_TANGPING_ELEMENTS:
            arg_state.tangping_elements = set(resolved_tp)
        else:
            arg_state.tangping_elements.update(resolved_tp)
            arg_state.tangping_elements = self._cap_tangping_elements(arg_state.tangping_elements)

    def merge_callee_fields_into_arg_state(
        self, stmt_id, stmt, status, arg_state: State, callee_state_fields: dict, parameter_symbol_id,
        shared_cache=None, shared_fuse_memo=None,
    ):
        arg_fields = arg_state.fields
        arg_base_access_path = arg_state.access_path
        if shared_cache is None:
            shared_cache = {}
        if shared_fuse_memo is None:
            shared_fuse_memo = {}
        touched_fields = set()
        is_p3 = self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS

        for field_name, callee_fields in callee_state_fields.items():
            if field_name not in arg_fields:
                if len(arg_fields) >= config.MAX_STATE_FIELDS:
                    self.make_state_tangping(arg_state)
                    for rem_set in callee_state_fields.values():
                        arg_state.tangping_elements.update(rem_set)
                    arg_state.tangping_elements = self._cap_tangping_elements(arg_state.tangping_elements)
                    return set()
                arg_fields[field_name] = self.frame.symbol_state_space.cap_state_indexes(
                    callee_fields, config.MAX_FIELD_STATES
                )
                touched_fields.add(field_name)
                continue

            existing_arg_fields = arg_fields[field_name]
            if is_p3 and callee_fields == existing_arg_fields:
                continue

            access_path = self.copy_and_extend_access_path(
                original_access_path=arg_base_access_path,
                access_point=AccessPoint(
                    kind=ACCESS_POINT_KIND.FIELD_ELEMENT,
                    key=field_name,
                ),
            )
            arg_fields[field_name] = self.recursively_collect_children_fields(
                stmt_id,
                stmt,
                status,
                callee_fields,
                existing_arg_fields,
                parameter_symbol_id,
                access_path,
                cache=shared_cache,
                fuse_memo=shared_fuse_memo,
            )
            touched_fields.add(field_name)

        return touched_fields

    def resolve_anything_in_arg_fields(
        self, arg_fields, stmt_id, parameter_symbol_id, callee_id, deferred_index_updates,
        target_fields=None
    ):
        # Resolution updates the live field sets. Snapshot only the iteration
        # inputs instead of cloning the whole (potentially wide) field graph.
        if target_fields is not None:
            items = []
            for field_name in target_fields:
                field_states = arg_fields.get(field_name)
                if field_states:
                    items.append((field_name, field_states))
        else:
            items = tuple(arg_fields.items())

        for field_name, field_states in items:
            for each_field_state_index in tuple(field_states):
                if each_field_state_index < 0:
                    continue
                each_field_state = self.frame.symbol_state_space[each_field_state_index]
                if not isinstance(each_field_state, State):
                    continue
                if each_field_state.state_type != STATE_TYPE_KIND.ANYTHING:
                    continue

                self.resolver.resolve_anything_in_summary_generation(
                    each_field_state_index,
                    self.frame,
                    stmt_id,
                    callee_id,
                    deferred_index_updates,
                    set_to_update=arg_fields[field_name],
                    parameter_symbol_id=parameter_symbol_id,
                )

    def apply_this_symbol_semantic_summary(
        self, stmt_id, stmt, callee_id, callee_summary: MethodSummaryTemplate,
        callee_space: SymbolStateSpace, instance_state_indexes: set[int],
        new_object_flag: bool
    ):
        deferred_index_updates = set()
        self.resolver.reset_ras_result_cache()
        if util.is_empty(instance_state_indexes):
            return
        status = self.frame.stmt_id_to_status[stmt_id]
        instance_state_indexes = self._dedup_state_indexes_by_state_id(
            instance_state_indexes, stmt_id, stmt, status
        )
        old_to_new_arg_state = {}
        old_to_latest_old_arg_state = {}
        available_state_indexes_cache = {}
        this_symbols = callee_summary.this_symbols
        # 收集callee_summary中this_symbols的last_states，并应用到实际传入的instance_state中。
        for this_symbol_id in this_symbols:
            this_symbol_last_states = this_symbols.get(this_symbol_id, [])
            last_state_indexes = self.adjust_indexes(callee_space, callee_summary, this_symbol_last_states)
            callee_effects = self.collect_callee_state_effects(
                last_state_indexes, stmt_id, callee_id, stmt, status
            )
            if not (callee_effects[0] or callee_effects[1] or callee_effects[2] or callee_effects[3]):
                continue
            for instance_state_index_in_space in instance_state_indexes.copy():
                # 将summary中的this_symbol_last_state应用到实际的instance_state上
                self.apply_parameter_summary_to_args_states(
                    stmt_id, stmt, status, last_state_indexes, instance_state_index_in_space,
                    old_to_new_arg_state, callee_id = callee_id, deferred_index_updates = deferred_index_updates,
                    old_to_latest_old_arg_state = old_to_latest_old_arg_state,
                    available_state_indexes_cache = available_state_indexes_cache,
                    callee_effects = callee_effects
                )

        self.resolver.update_deferred_index(
            old_to_new_arg_state, deferred_index_updates, self.frame.symbol_state_space
        )

        # 如果caller是通过new_object_stmt调用到callee的，就不应该将以上对this的修改添加到caller的summary中
        if new_object_flag:
            return

        this_symbol_id = self.frame.method_def_use_summary.this_symbol_id
        if this_symbol_id == -1:
            return

        caller_this_state_ids = set()
        for idx in getattr(self.frame, "this_state_set", ()) or ():
            st = self.frame.symbol_state_space[idx]
            if isinstance(st, State):
                caller_this_state_ids.add(st.state_id)
        for src_dict in (
            self.frame.method_summary_template.used_external_symbols,
            self.frame.method_summary_instance.this_symbols,
        ):
            for idx in src_dict.get(this_symbol_id, ()):
                st = self.frame.symbol_state_space[idx]
                if isinstance(st, State):
                    caller_this_state_ids.add(st.state_id)

        receiver_is_caller_this = False
        if status.used_symbols:
            recv_sym = self.frame.symbol_state_space[status.used_symbols[0]]
            if isinstance(recv_sym, Symbol) and recv_sym.symbol_id == this_symbol_id:
                receiver_is_caller_this = True

        new_this_states = set()
        for old_state_idx, new_state_idx in old_to_new_arg_state.items():
            old_st = self.frame.symbol_state_space[old_state_idx]
            if receiver_is_caller_this or (
                isinstance(old_st, State) and old_st.state_id in caller_this_state_ids
            ):
                new_this_states.add(new_state_idx)
        if not new_this_states:
            return
        index_to_add = self.frame.symbol_state_space.add(
            Symbol(
                stmt_id=stmt_id,
                name=LIAN_INTERNAL.THIS,
                symbol_id=this_symbol_id,
                states=new_this_states
            )
        )
        util.add_to_dict_with_default_set(self.frame.method_summary_template.this_symbols, this_symbol_id,
                                          new_this_states)
        util.add_to_dict_with_default_set(self.frame.method_summary_instance.this_symbols, this_symbol_id,
                                          new_this_states)
        status.implicitly_defined_symbols.append(index_to_add)

    def state_graphs_are_semantically_equivalent(
        self, first_state_indexes, second_state_indexes
    ):
        if first_state_indexes == second_state_indexes:
            return True

        state_space = self.frame.symbol_state_space
        first_to_second = {}
        second_to_first = {}
        compared_pairs = set()

        def get_state(index):
            if index < 0 or index >= len(state_space):
                return None
            state = state_space[index]
            return state if isinstance(state, State) else None

        def pair_state_sets(first_indexes, second_indexes):
            if len(first_indexes) != len(second_indexes):
                return None

            pairs = []
            shared_indexes = first_indexes & second_indexes
            for index in shared_indexes:
                if get_state(index) is None:
                    if index >= 0:
                        return None
                    continue
                pairs.append((index, index))

            first_by_state_id = {}
            for index in first_indexes - shared_indexes:
                state = get_state(index)
                if state is None:
                    return None
                util.add_to_dict_with_default_set(
                    first_by_state_id, state.state_id, index
                )

            second_by_state_id = {}
            for index in second_indexes - shared_indexes:
                state = get_state(index)
                if state is None:
                    return None
                util.add_to_dict_with_default_set(
                    second_by_state_id, state.state_id, index
                )

            if first_by_state_id.keys() != second_by_state_id.keys():
                return None
            for state_id, first_indexes_with_id in first_by_state_id.items():
                second_indexes_with_id = second_by_state_id[state_id]
                if len(first_indexes_with_id) != len(second_indexes_with_id):
                    return None
                # The complete traversal below proves that this tentative
                # one-to-one pairing preserves every state and reference edge.
                pairs.extend(
                    zip(
                        sorted(first_indexes_with_id),
                        sorted(second_indexes_with_id),
                    )
                )
            return pairs

        pending_pairs = pair_state_sets(
            set(first_state_indexes), set(second_state_indexes)
        )
        if pending_pairs is None:
            return False

        while pending_pairs:
            first_index, second_index = pending_pairs.pop()
            if (
                first_index in first_to_second
                and first_to_second[first_index] != second_index
            ):
                return False
            if (
                second_index in second_to_first
                and second_to_first[second_index] != first_index
            ):
                return False
            first_to_second[first_index] = second_index
            second_to_first[second_index] = first_index

            pair = (first_index, second_index)
            if pair in compared_pairs:
                continue
            compared_pairs.add(pair)

            first_state = get_state(first_index)
            second_state = get_state(second_index)
            # Definition sites and access paths are caller-specific provenance,
            # not effects transferred by a callee parameter summary.
            if (
                first_state.state_id != second_state.state_id
                or first_state.symbol_or_state != second_state.symbol_or_state
                or first_state.state_type != second_state.state_type
                or first_state.data_type != second_state.data_type
                or first_state.data_type_ids != second_state.data_type_ids
                or first_state.value != second_state.value
                or first_state.tangping_flag != second_state.tangping_flag
                or first_state.fields.keys() != second_state.fields.keys()
                or len(first_state.array) != len(second_state.array)
            ):
                return False

            referenced_state_sets = [
                (
                    first_state.fields[field_name],
                    second_state.fields[field_name],
                )
                for field_name in first_state.fields
            ]
            referenced_state_sets.extend(zip(first_state.array, second_state.array))
            referenced_state_sets.append(
                (first_state.tangping_elements, second_state.tangping_elements)
            )
            for first_references, second_references in referenced_state_sets:
                pairs = pair_state_sets(
                    set(first_references), set(second_references)
                )
                if pairs is None:
                    return False
                pending_pairs.extend(pairs)

        return True

    def apply_parameter_semantic_summary(
        self,
        stmt_id,
        stmt,
        callee_id,
        callee_summary: MethodSummaryTemplate,
        callee_space: SymbolStateSpace,
        parameter_mapping_list: list[ParameterMapping],
    ):
        if not parameter_mapping_list:
            return set()
        status = self.frame.stmt_id_to_status[stmt_id]
        old_to_new_arg_state = {}
        old_to_latest_old_arg_state = {}
        available_state_indexes_cache = {}
        deferred_index_updates = set()
        self.resolver.reset_ras_result_cache()

        parameter_arg_indexes = {}
        parameters_ineligible_for_identity_check = set()
        equivalent_parameter_graphs = {}
        for mapping in parameter_mapping_list:
            parameter_symbol_id = mapping.parameter_symbol_id
            if (
                mapping.is_default_value
                or mapping.arg_source_symbol_id == -1
                or mapping.arg_index_in_space < 0
                or mapping.parameter_type != LIAN_INTERNAL.PARAMETER_DECL
            ):
                parameters_ineligible_for_identity_check.add(parameter_symbol_id)
                continue
            util.add_to_dict_with_default_set(
                parameter_arg_indexes,
                parameter_symbol_id,
                mapping.arg_index_in_space,
            )

        callee_effects_cache = {}
        shared_field_cache = {}
        shared_fuse_memo = {}
        for each_mapping in parameter_mapping_list:
            if each_mapping.is_default_value:
                self.apply_default_parameter_mapping(
                    stmt_id,
                    stmt,
                    status,
                    each_mapping,
                    callee_summary,
                    callee_space,
                    old_to_new_arg_state,
                    old_to_latest_old_arg_state,
                    available_state_indexes_cache,
                )
                continue

            if each_mapping.arg_source_symbol_id == -1:
                continue

            last_state_indexes = self.extract_callee_param_last_states(
                each_mapping, callee_summary, callee_space
            )
            parameter_symbol_id = each_mapping.parameter_symbol_id
            if (
                parameter_symbol_id not in parameters_ineligible_for_identity_check
                and parameter_symbol_id not in equivalent_parameter_graphs
            ):
                argument_indexes = parameter_arg_indexes.get(
                    parameter_symbol_id, set()
                )
                equivalent_parameter_graphs[parameter_symbol_id] = (
                    last_state_indexes == argument_indexes
                    or (
                        self.analysis_phase_id
                        == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
                        and self.state_graphs_are_semantically_equivalent(
                            last_state_indexes, argument_indexes
                        )
                    )
                )
            if equivalent_parameter_graphs.get(parameter_symbol_id, False):
                continue
            effects_key = (parameter_symbol_id, frozenset(last_state_indexes))
            cached_effects = callee_effects_cache.get(effects_key)
            if cached_effects is None:
                cached_effects = self.collect_callee_state_effects(
                    last_state_indexes, stmt_id, callee_id, stmt, status
                )
                callee_effects_cache[effects_key] = cached_effects
            self.apply_parameter_summary_to_args_states(
                stmt_id,
                stmt,
                status,
                last_state_indexes,
                each_mapping.arg_index_in_space,
                old_to_new_arg_state,
                each_mapping.parameter_symbol_id,
                callee_id,
                deferred_index_updates,
                old_to_latest_old_arg_state,
                available_state_indexes_cache,
                callee_effects=cached_effects,
                shared_cache=shared_field_cache,
                shared_fuse_memo=shared_fuse_memo,
            )

        self.resolver.update_deferred_index(
            old_to_new_arg_state, deferred_index_updates, self.frame.symbol_state_space
        )
        return {pid for pid, eq in equivalent_parameter_graphs.items() if eq}

    def apply_default_parameter_mapping(
        self,
        stmt_id,
        stmt,
        status: StmtStatus,
        mapping: ParameterMapping,
        callee_summary: MethodSummaryTemplate,
        callee_space: SymbolStateSpace,
        old_to_new_arg_state,
        old_to_latest_old_arg_state,
        available_state_indexes_cache=None,
    ):
        parameter_symbol_id = mapping.parameter_symbol_id
        default_value_symbol_id = mapping.arg_state_id
        last_state_indexes = set()
        default_value_state_type = STATE_TYPE_KIND.REGULAR

        parameter_last_states = callee_summary.parameter_symbols.get(parameter_symbol_id, set())
        adjusted_indexes = self.adjust_indexes(callee_space, callee_summary, parameter_last_states)
        for index_in_appended_space in adjusted_indexes:
            each_default_value_last_state = self.frame.symbol_state_space[index_in_appended_space]
            if not (each_default_value_last_state and isinstance(each_default_value_last_state, State)):
                continue

            if default_value_state_type != STATE_TYPE_KIND.ANYTHING:
                if each_default_value_last_state.state_type == STATE_TYPE_KIND.ANYTHING:
                    default_value_state_type = STATE_TYPE_KIND.ANYTHING

            last_state_indexes.add(index_in_appended_space)

        if util.is_empty(last_state_indexes):
            return

        tmp_default_value_state_index = self.create_state_and_add_space(
            status, stmt_id, state_type=default_value_state_type
        )
        self.apply_parameter_summary_to_args_states(
            stmt_id,
            stmt,
            status,
            last_state_indexes,
            tmp_default_value_state_index,
            old_to_new_arg_state,
            mapping.parameter_symbol_id,
            callee_id=-1,
            deferred_index_updates=None,
            old_to_latest_old_arg_state=old_to_latest_old_arg_state,
            available_state_indexes_cache=available_state_indexes_cache,
            skip_if_no_effects=False,
        )
        new_default_value_state_index = old_to_new_arg_state[tmp_default_value_state_index]

        if default_value_symbol_id not in self.frame.all_local_symbol_ids:
            util.add_to_dict_with_default_set(
                self.frame.method_summary_template.defined_external_symbols,
                default_value_symbol_id,
                {new_default_value_state_index},
            )
            self.frame.method_summary_template.index_to_default_value[new_default_value_state_index] = default_value_symbol_id

        index_to_add = self.frame.symbol_state_space.add(
            Symbol(
                stmt_id=stmt_id,
                symbol_id=default_value_symbol_id,
                states={new_default_value_state_index},
            )
        )
        status.defined_states.discard(tmp_default_value_state_index)
        status.implicitly_defined_symbols.append(index_to_add)

    def apply_other_semantic_summary(
        self, stmt_id, callee_id, status: StmtStatus, callee_summary: MethodSummaryTemplate,
        callee_compact_space: SymbolStateSpace
    ):
        target_index = status.defined_symbol
        target_symbol = self.frame.symbol_state_space[target_index]
        if isinstance(target_symbol, Symbol):
            return_state_index_set = set()
            for _, return_states in callee_summary.return_symbols.items():
                adjusted_indexes = self.adjust_indexes(callee_compact_space, callee_summary, return_states)
                return_state_index_set.update(adjusted_indexes)

            target_symbol.states.update(return_state_index_set)
            status.defined_states.update(return_state_index_set)

        for callee_defined_external_symbol_id, defined_external_states in callee_summary.defined_external_symbols.items():
            new_defined_external_states = self.adjust_indexes(callee_compact_space, callee_summary, defined_external_states)
            if callee_defined_external_symbol_id not in self.frame.all_local_symbol_ids:
                util.add_to_dict_with_default_set(
                    self.frame.method_summary_template.defined_external_symbols,
                    callee_defined_external_symbol_id,
                    new_defined_external_states
                )

            index_to_add = self.frame.symbol_state_space.add(
                Symbol(
                    stmt_id=stmt_id,
                    symbol_id=callee_defined_external_symbol_id,
                    states=new_defined_external_states
                )
            )

            status.implicitly_defined_symbols.append(index_to_add)

    def apply_callee_semantic_summary(
        self, stmt_id, stmt, callee_id, args: MethodCallArguments,
        callee_summary, callee_compact_space: SymbolStateSpace,
        this_state_set: set = set(), new_object_flag=False
    ):
        status = self.frame.stmt_id_to_status[stmt_id]
        is_p2 = self.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS
        if is_p2:
            old_to_new = self.frame.symbol_state_space.append_space_copy(
                callee_compact_space, mutate_source=False
            )
            callee_compact_space = ShiftIndexResult(old_index_to_new_index=old_to_new)

        def _collect_reachable_defined_states(param_ids_to_skip=(), skip_pairs=None, skip_sids=None):
            top_state_index_set = set()
            source_maps = [
                callee_summary.defined_external_symbols,
                callee_summary.return_symbols,
            ]
            if not is_p2:
                source_maps.append(callee_summary.parameter_symbols)
            for each_summary in source_maps:
                if util.is_empty(each_summary):
                    continue
                is_param_map = each_summary is callee_summary.parameter_symbols
                for symbol_id, index_set in each_summary.items():
                    if is_param_map and symbol_id in param_ids_to_skip:
                        continue
                    top_state_index_set.update(
                        self.adjust_indexes(callee_compact_space, callee_summary, index_set)
                    )

            space = self.frame.symbol_state_space
            space_list = space.space
            state_index_to_id = space.state_index_to_id
            state_visited = set()
            work_stack = [(idx, 0) for idx in top_state_index_set if idx >= 0]

            def _enqueue_children(st: State, child_depth: int):
                for arr_set in st.array:
                    for child_idx in arr_set:
                        if child_idx >= 0 and child_idx not in state_visited:
                            work_stack.append((child_idx, child_depth))
                for field_set in st.fields.values():
                    for child_idx in field_set:
                        if child_idx >= 0 and child_idx not in state_visited:
                            work_stack.append((child_idx, child_depth))
                if st.tangping_flag:
                    for child_idx in st.tangping_elements:
                        if child_idx >= 0 and child_idx not in state_visited:
                            work_stack.append((child_idx, child_depth))

            if is_p2:
                for idx in status.defined_states:
                    if idx < 0:
                        continue
                    st = space_list[idx] if (type(idx) is int and idx < len(space_list)) else space[idx]
                    if isinstance(st, State):
                        _enqueue_children(st, 1)

            if not work_stack:
                return

            defined_states = set()
            defined_state_id_set = set()
            frame_defined_states = self.frame.defined_states
            while work_stack:
                current_state_index, depth = work_stack.pop()
                if current_state_index in state_visited or current_state_index < 0:
                    continue
                state_visited.add(current_state_index)
                current_state: State = (
                    space_list[current_state_index]
                    if (type(current_state_index) is int and current_state_index < len(space_list))
                    else space[current_state_index]
                )
                if not current_state or isinstance(current_state, Symbol):
                    continue
                sid = current_state.state_id
                has_children = bool(
                    current_state.fields
                    or current_state.array
                    or current_state.tangping_flag
                    or current_state.tangping_elements
                )
                if has_children:
                    _enqueue_children(current_state, depth + 1)
                skip_leaf = (
                    depth > 0
                    and not has_children
                    and current_state.state_type != STATE_TYPE_KIND.ANYTHING
                    and sid not in frame_defined_states
                    and (
                        current_state.state_type in (
                            STATE_TYPE_KIND.UNSOLVED,
                            STATE_TYPE_KIND.UNINIT,
                            STATE_TYPE_KIND.EMPTY,
                        )
                        or current_state.data_type in _IMMUTABLE_LEAF_DATA_TYPES
                        or (current_state.data_type == "" and current_state.value != "")
                    )
                )
                if (
                    not skip_leaf
                    and (skip_pairs is None or (current_state_index, sid) not in skip_pairs)
                    and (skip_sids is None or sid not in skip_sids)
                ):
                    defined_states.add(current_state_index)
                    defined_state_id_set.add(sid)

            if defined_state_id_set:
                for each_state_index in status.defined_states.copy():
                    if state_index_to_id.get(each_state_index, -1) in defined_state_id_set:
                        status.defined_states.discard(each_state_index)
            status.defined_states.update(defined_states)

        caller_id = self.frame.method_id
        call_stmt_id = stmt_id
        call_site = CallSite(caller_id, call_stmt_id, callee_id)
        if is_p2:
            parameter_mapping_list = self.loader.get_parameter_mapping_p2(call_site)
        else:
            parameter_mapping_list = self.loader.get_parameter_mapping_p3(call_site)

        equivalent_param_ids = self.apply_parameter_semantic_summary(
            stmt_id, stmt, callee_id, callee_summary, callee_compact_space, parameter_mapping_list
        )
        self.apply_this_symbol_semantic_summary(
            stmt_id, stmt, callee_id, callee_summary, callee_compact_space, this_state_set, new_object_flag
        )
        self.apply_other_semantic_summary(
            stmt_id, callee_id, status, callee_summary, callee_compact_space
        )

        already_updated_sids = self.frame.symbol_state_space.convert_state_indexes_to_state_ids(
            status.defined_states
        )
        existing_in_pairs = {
            (n.index, n.state_id)
            for n in status.in_state_bits
            if isinstance(n, StateDefNode)
        }
        _collect_reachable_defined_states(
            param_ids_to_skip=equivalent_param_ids or (),
            skip_pairs=existing_in_pairs,
            skip_sids=already_updated_sids,
        )

        if callee_summary.dynamic_call_stmts:
            self.frame.method_summary_template.dynamic_call_stmts.add(stmt_id)
