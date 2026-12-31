#!/usr/bin/env python3

import ast
from collections import deque

import numpy as np

import lian.events.event_return as er
from lian.config import config
from lian.config.constants import (
    ACCESS_POINT_KIND,
    ANALYSIS_PHASE_ID,
    EVENT_KIND,
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
)
from lian.events.handler_template import EventData
from lian.util import util
from lian.common_structs import (
    AccessPoint,
    Argument,
    CallSite,
    InterruptionData,
    MethodCallArguments,
    MethodDeclParameters,
    P2ResultFlag,
    Parameter,
    ParameterMapping,
    State,
    StmtStatus,
    Symbol,
    SymbolStateSpace,
)


class CallStmtsMixin:
    def prepare_args(self, stmt_id, stmt, status: StmtStatus, in_states, args_state_set=dict()):
        # used_symbols: [name, packed_positional_args, packed_named_args]
        # used_symbols: [name, packed_positional_args, named_args]
        # used_symbols: [name, positional_args, packed_named_args]
        # used_symbols: [name, positional_args, named_args]
        # index#1 of packed_positional_args: 1
        # index#2 of packed_named_args: -1
        # index#3 of named_args: [sorted values, -1]
        # index#4 of positional_args: [1, index#2/index#3]

        positional_args = []
        named_args = {}
        named_args_index = len(status.used_symbols)
        space = self.frame.symbol_state_space
        space_list = space.space

        # deal with packed_positional_args
        if not util.isna(stmt.packed_named_args):
            packed_named_arg_index = status.used_symbols[-1]
            item_index_set = self.read_used_states(packed_named_arg_index, in_states)
            if util.is_available(item_index_set):
                packed_named_arg_symbol = space_list[packed_named_arg_index] if (type(packed_named_arg_index) is int and 0 <= packed_named_arg_index < len(space_list)) else space[packed_named_arg_index]
                for each_item_index in item_index_set:
                    each_item = space_list[each_item_index] if (type(each_item_index) is int and 0 <= each_item_index < len(space_list)) else space[each_item_index]
                    if not (each_item and isinstance(each_item, State)):
                        continue

                    if isinstance(packed_named_arg_symbol, Symbol):
                        named_args[packed_named_arg_symbol.name] = set(item_index_set)
                    for field_name, state_index_set in each_item.fields.items():
                        util.add_to_dict_with_default_set(named_args, field_name, state_index_set)

            named_args_index -= 1

        # deal with named_args
        if not util.isna(stmt.named_args):
            args_dict = ast.literal_eval(stmt.named_args)
            keys = sorted(args_dict.keys())
            keys_len = len(keys)
            len_of_used_symbols = len(status.used_symbols)

            if len_of_used_symbols > keys_len:
                indexes = status.used_symbols[-keys_len:]
                tmp_counter = 0
                while tmp_counter < keys_len:
                    each_key = keys[tmp_counter]
                    idx = indexes[tmp_counter]
                    each_arg = space_list[idx] if (type(idx) is int and 0 <= idx < len(space_list)) else space[idx]
                    if isinstance(each_arg, Symbol):
                        for each_state_index in each_arg.states:
                            each_state = space_list[each_state_index] if (type(each_state_index) is int and 0 <= each_state_index < len(space_list)) else space[each_state_index]
                            if not (each_state and isinstance(each_state, State)):
                                continue
                            if each_state.state_type == STATE_TYPE_KIND.ANYTHING:
                                self.tag_key_state_flag(stmt_id, each_arg.symbol_id, each_state_index)
                        named_args[each_key] = each_arg.states
                    elif isinstance(each_arg, State):
                        named_args[each_key] = {idx}
                    tmp_counter += 1

                named_args_index -= len(named_args)

        # deal with positional_args
        positional_args: list[set] = []
        if not util.isna(stmt.packed_positional_args):
            index_in_used_symbols_list = 1
            if stmt.operation == "object_call_stmt":
                index_in_used_symbols_list = 2
            item_index_set = self.read_used_states(status.used_symbols[index_in_used_symbols_list], in_states)
            if util.is_available(item_index_set):
                for each_item_index in item_index_set:
                    each_item = space_list[each_item_index] if (type(each_item_index) is int and 0 <= each_item_index < len(space_list)) else space[each_item_index]
                    if not (each_item and isinstance(each_item, State) and each_item.tangping_elements):
                        continue

                    for array_index in range(len(each_item.tangping_elements)):
                        array_length = len(positional_args)
                        if array_length <= array_index:
                            positional_args.extend(
                                [set() for _ in range(array_index + 1 - array_length)]
                            )

                        # positional_args[array_index].update(each_item.tangping_elements)
                        positional_args[array_index] = item_index_set
        elif not util.isna(stmt.positional_args):
            start_index = 1
            if stmt.operation == "object_call_stmt":
                start_index = 2
            used_symbols = status.used_symbols
            for index in range(start_index, named_args_index):
                sym_idx = used_symbols[index]
                each_arg = space_list[sym_idx] if (type(sym_idx) is int and 0 <= sym_idx < len(space_list)) else space[sym_idx]
                if isinstance(each_arg, Symbol):
                    for each_state_index in each_arg.states:
                        each_state = space_list[each_state_index] if (type(each_state_index) is int and 0 <= each_state_index < len(space_list)) else space[each_state_index]
                        if not (each_state and isinstance(each_state, State)):
                            continue
                        if each_state.state_type == STATE_TYPE_KIND.ANYTHING:
                            self.tag_key_state_flag(stmt_id, each_arg.symbol_id, each_state_index)
                    positional_args.append(each_arg.states)
                elif isinstance(each_arg, State):
                    positional_args.append({sym_idx})

        # adjust named_args
        for each_key, index_set in named_args.items():
            arg_set = set()
            for each_index in index_set:
                content = space_list[each_index] if (type(each_index) is int and 0 <= each_index < len(space_list)) else space[each_index]
                if isinstance(content, State):
                    arg_set.add(
                        Argument(
                            state_id=content.state_id,
                            call_stmt_id=stmt_id,
                            name=each_key,
                            source_symbol_id=content.source_symbol_id,
                            access_path=content.access_path,
                            index_in_space=each_index
                        )
                    )

            named_args[each_key] = arg_set

        # adjust positional_args
        counter = 0
        while counter < len(positional_args):
            index_set = positional_args[counter]
            arg_set = set()
            for each_index in index_set:
                content = space_list[each_index] if (type(each_index) is int and 0 <= each_index < len(space_list)) else space[each_index]
                if isinstance(content, State):
                    arg_set.add(
                        Argument(
                            state_id=content.state_id,
                            call_stmt_id=stmt_id,
                            position=counter,
                            source_symbol_id=content.source_symbol_id,
                            access_path=content.access_path,
                            index_in_space=each_index
                        )
                    )

            positional_args[counter] = arg_set

            counter += 1

        return MethodCallArguments(positional_args, named_args)

    def prepare_parameters(self, callee_id):
        return self.loader.get_method_decl_parameters(callee_id)

    def map_arguments(
        self, args: MethodCallArguments, parameters: MethodDeclParameters,
        parameter_mapping_list: list[ParameterMapping], call_site
    ):
        #### < key:symbol_id of parameter, value: parameter's states >

        # link args and parameters in terms of symbol_ids
        positional_arg_len = len(args.positional_args)
        positional_parameter_len = len(parameters.positional_parameters)
        common_len = min(positional_arg_len, positional_parameter_len)
        named_args_matched = set()
        rest_parameters = parameters.all_parameters.copy()

        pos = 0
        while pos < common_len:
            arg_set: set[Argument] = args.positional_args[pos]
            parameter: Parameter = parameters.positional_parameters[pos]
            if arg_set:
                rest_parameters.discard(parameter)
            for arg in arg_set:
                parameter_mapping_list.append(
                    ParameterMapping(
                        arg_index_in_space=arg.index_in_space,
                        arg_state_id=arg.state_id,
                        arg_access_path=arg.access_path,
                        arg_source_symbol_id=arg.source_symbol_id,
                        parameter_symbol_id=parameter.symbol_id
                    )
                )
            pos += 1

        name_to_parameter = {}
        if common_len < positional_parameter_len:
            # has default_parameter || has named_args
            # 下面处理named_args
            tmp_pos = common_len
            while tmp_pos < positional_parameter_len:
                each_parameter: Parameter = parameters.positional_parameters[tmp_pos]
                name_to_parameter[each_parameter.name] = each_parameter
                tmp_pos += 1

            if len(args.named_args) > 0 and len(name_to_parameter) > 0:
                for each_arg_name in args.named_args:
                    each_arg_set: set[Argument] = args.named_args[each_arg_name]
                    for each_arg in each_arg_set:
                        if each_arg_name in name_to_parameter:
                            each_parameter = name_to_parameter[each_arg_name]
                            rest_parameters.discard(each_parameter)
                            named_args_matched.add(each_arg_name)
                            parameter_mapping_list.append(
                                ParameterMapping(
                                    arg_index_in_space=each_arg.index_in_space,
                                    arg_state_id=each_arg.state_id,
                                    arg_source_symbol_id=each_arg.source_symbol_id,
                                    arg_access_path=each_arg.access_path,
                                    parameter_symbol_id=each_parameter.symbol_id
                                )
                            )

        elif common_len < positional_arg_len:
            if util.is_available(parameters.packed_positional_parameter):
                id = parameters.packed_positional_parameter.symbol_id
                parameter_index = 0
                for arg_set in args.positional_args[pos:]:
                    if arg_set:
                        rest_parameters.discard(parameters.packed_positional_parameter)
                    for arg in arg_set:
                        parameter_mapping_list.append(
                            ParameterMapping(
                                arg_index_in_space=arg.index_in_space,
                                arg_state_id=arg.state_id,
                                arg_source_symbol_id=arg.source_symbol_id,
                                arg_access_path=arg.access_path,
                                parameter_symbol_id=id,
                                parameter_type=LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER,
                                parameter_access_path=AccessPoint(
                                    kind=ACCESS_POINT_KIND.ARRAY_ELEMENT,
                                    key=parameter_index,
                                    state_id=arg.state_id
                                )
                            )
                        )
                    parameter_index += 1

        if util.is_available(parameters.packed_named_parameter):
            id = parameters.packed_named_parameter.symbol_id
            if len(args.named_args) > 0:
                for each_arg_name in args.named_args:
                    if each_arg_name in named_args_matched:
                        continue

                    each_arg_set: set[Argument] = args.named_args[each_arg_name]
                    if each_arg_set:
                        rest_parameters.discard(parameters.packed_named_parameter)
                    for each_arg in each_arg_set:
                        parameter_mapping_list.append(
                            ParameterMapping(
                                arg_index_in_space=each_arg.index_in_space,
                                arg_state_id=each_arg.state_id,
                                arg_source_symbol_id=each_arg.source_symbol_id,
                                arg_access_path=each_arg.access_path,
                                parameter_symbol_id=id,
                                parameter_type=LIAN_INTERNAL.PACKED_NAMED_PARAMETER,
                                parameter_access_path=AccessPoint(
                                    kind=ACCESS_POINT_KIND.FIELD_ELEMENT,
                                    key=str(each_arg_name),
                                    state_id=each_arg.state_id
                                )
                            )
                        )

                    named_args_matched.add(each_arg_name)

        if rest_parameters:
            callee_method_def_use_summary = self.loader.get_method_def_use_summary(call_site.callee_id)
            param_default_map = {}
            if callee_method_def_use_summary:
                for symbol_default_pair in callee_method_def_use_summary.parameter_symbol_ids:
                    param_default_map.setdefault(symbol_default_pair[0], symbol_default_pair[1])

            for each_parameter in rest_parameters:
                parameter_symbol_id = each_parameter.symbol_id
                default_value_symbol_id = param_default_map.get(parameter_symbol_id)
                if default_value_symbol_id is not None and default_value_symbol_id != -1:
                    parameter_mapping_list.append(
                        ParameterMapping(
                            arg_state_id=default_value_symbol_id,
                            parameter_symbol_id=parameter_symbol_id,
                            is_default_value=True
                        )
                    )
        if self.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
            self.loader.save_parameter_mapping_p2(call_site, parameter_mapping_list)
        elif self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS:
            self.loader.save_parameter_mapping_p3(call_site, parameter_mapping_list)

    def fuse_states_to_one_state(
        self, state_indexes: set, stmt_id, stmt, status: StmtStatus, _memo=None, _worklist=None, _memo_key=None
    ):
        if util.is_empty(state_indexes) or len(state_indexes) == 1:
            return state_indexes
        state_list = [int(i) if isinstance(i, np.integer) else i for i in state_indexes]
        space = self.frame.symbol_state_space
        state_list = [idx for idx in state_list if isinstance(space[idx], State)]
        if not state_list:
            return state_indexes
        template_idx = state_list[0]

        if _memo_key is not None:
            memo_key = _memo_key
        else:
            sids = {space[idx].state_id for idx in state_list if isinstance(space[idx], State)}
            if len(sids) == 1:
                sole_sid = next(iter(sids))
                memo_key = sole_sid if sole_sid != -1 else ("neg", frozenset(state_list))
            else:
                memo_key = ("widen", frozenset(state_list))
        if _memo is None:
            _memo = {}

        if memo_key in _memo:
            fused_idx, merged_inputs = _memo[memo_key]
            to_merge = [idx for idx in state_list if idx not in merged_inputs and idx != fused_idx]
            if not to_merge:
                return {fused_idx}
            is_borrowed = fused_idx in merged_inputs
            merged_inputs.update(to_merge)
            if is_borrowed:
                fused_idx = self.create_copy_of_state_and_add_space(
                    status, stmt_id, fused_idx, stmt, copy_containers=True
                )
                _memo[memo_key] = (fused_idx, merged_inputs)
        else:
            if _memo_key is None and isinstance(memo_key, (int, np.integer)):
                subsuming = self._find_subsuming_state_index(state_list)
                if subsuming != -1:
                    _memo[memo_key] = (subsuming, set(state_list))
                    return {subsuming}
            # 以集合中的任一个元素作为模板，创建一个fusion_state。create_copy过程中会自动将fusion_state加入status.defined_states中。
            fused_idx = self.create_copy_of_state_and_add_space(
                status, stmt_id, template_idx, stmt, copy_containers=False
            )
            fused_state: State = space[fused_idx]
            fused_state.array = []
            fused_state.fields = {}
            fused_state.tangping_flag = False
            fused_state.tangping_elements = set()
            _memo[memo_key] = (fused_idx, set(state_list))
            to_merge = state_list

        if _worklist is not None:
            if to_merge:
                _worklist.append((fused_idx, to_merge))
            return {fused_idx}

        worklist = deque([(fused_idx, to_merge)])
        worklist_steps = 0
        while worklist:
            worklist_steps += 1
            if worklist_steps > config.MAX_FUSE_WORKLIST_STEPS:
                cur_fused: State = space[fused_idx]
                if isinstance(cur_fused, State):
                    for fn in list(cur_fused.fields):
                        if len(cur_fused.fields[fn]) > config.MAX_FIELD_STATES:
                            cur_fused.fields[fn] = space.cap_state_indexes(cur_fused.fields[fn], config.MAX_FIELD_STATES)
                    for ai, av in enumerate(cur_fused.array):
                        if len(av) > config.MAX_FIELD_STATES:
                            cur_fused.array[ai] = space.cap_state_indexes(av, config.MAX_FIELD_STATES)
                    if len(cur_fused.tangping_elements) > config.MAX_TANGPING_ELEMENTS:
                        cur_fused.tangping_elements = space.cap_state_indexes(cur_fused.tangping_elements, config.MAX_TANGPING_ELEMENTS)
                break
            cur_fused_idx, cur_to_merge = worklist.popleft()
            cur_fused: State = space[cur_fused_idx]
            touched_fields = set()
            touched_arrays = set()
            seen_field_sets = {}
            seen_array_sets = {}
            seen_tangping_ids = set()
            for each_state_index in cur_to_merge:
                each_state = space[each_state_index]
                if not isinstance(each_state, State):
                    continue
                for index, arr_vals in enumerate(each_state.array):
                    if arr_vals:
                        seen_ids = seen_array_sets.setdefault(index, set())
                        arr_id = id(arr_vals)
                        if arr_id in seen_ids:
                            continue
                        seen_ids.add(arr_id)
                        prev_len = len(cur_fused.array[index]) if index < len(cur_fused.array) else 0
                        util.add_to_list_with_default_set(cur_fused.array, index, arr_vals)
                        new_len = len(cur_fused.array[index])
                        if new_len > prev_len and new_len > 1:
                            touched_arrays.add(index)
                for field_name, field_vals in each_state.fields.items():
                    if field_vals:
                        seen_ids = seen_field_sets.setdefault(field_name, set())
                        fld_id = id(field_vals)
                        if fld_id in seen_ids:
                            continue
                        seen_ids.add(fld_id)
                        existing = cur_fused.fields.get(field_name)
                        prev_len = len(existing) if existing is not None else 0
                        util.add_to_dict_with_default_set(cur_fused.fields, field_name, field_vals)
                        new_len = len(cur_fused.fields[field_name])
                        if new_len > prev_len and new_len > 1:
                            touched_fields.add(field_name)
                cur_fused.tangping_flag |= each_state.tangping_flag
                if each_state.tangping_elements:
                    tp_id = id(each_state.tangping_elements)
                    if tp_id not in seen_tangping_ids:
                        seen_tangping_ids.add(tp_id)
                        cur_fused.tangping_elements.update(each_state.tangping_elements)

            if not cur_fused.tangping_flag:
                for fname in touched_fields:
                    if cur_fused.tangping_flag:
                        break
                    field_set = cur_fused.fields.get(fname)
                    if field_set and len(field_set) > 1:
                        cur_fused.fields[fname] = self._dedup_state_indexes_by_state_id(
                            field_set, stmt_id, stmt, status, memo=_memo, _worklist=worklist, _slot_key=("field", fname)
                        )
                for arr_idx in sorted(touched_arrays):
                    if cur_fused.tangping_flag:
                        break
                    if arr_idx < len(cur_fused.array) and len(cur_fused.array[arr_idx]) > 1:
                        cur_fused.array[arr_idx] = self._dedup_state_indexes_by_state_id(
                            cur_fused.array[arr_idx], stmt_id, stmt, status, memo=_memo, _worklist=worklist, _slot_key=("array", arr_idx)
                        )

            if cur_fused.tangping_flag:
                self.make_state_tangping(cur_fused)
            elif len(cur_fused.tangping_elements) > config.MAX_TANGPING_ELEMENTS:
                cur_fused.tangping_elements = self.widen_state_indexes(
                    cur_fused.tangping_elements,
                    config.MAX_TANGPING_ELEMENTS,
                    stmt_id,
                    stmt,
                    status,
                    memo=_memo,
                    _worklist=worklist,
                    _slot_key=("tangping",),
                )
        return {fused_idx}

    def recursively_collect_children_fields(
        self, stmt_id, stmt, status: StmtStatus, state_set_in_summary_field: set,
        state_set_in_arg_field: set, source_symbol_id, access_path,
        cache=None, fuse_memo=None
    ):
        if cache is None:
            cache = {}
        if fuse_memo is None:
            fuse_memo = {}

        def _set_attributes_on_states(states, fields_to_set, state_type, source_symbol_id, access_path):
            copied_ap = self._copy_access_path(access_path)
            single = len(states) == 1
            for state_index in states:
                state: State = self.frame.symbol_state_space[state_index]
                state.fields = {
                    field_name: set(field_indexes)
                    for field_name, field_indexes in fields_to_set.items()
                }
                state.state_type = state_type
                state.source_symbol_id = source_symbol_id
                state.access_path = copied_ap if single else self._copy_access_path(copied_ap)
            return states

        def _cache_key(state_set_in_summary_field, state_set_in_arg_field):
            return (
                stmt_id,
                frozenset(state_set_in_summary_field),
                frozenset(state_set_in_arg_field),
                source_symbol_id,
            )

        def _schedule_field_merge(
            state_set_in_summary_field,
            state_set_in_arg_field,
            current_access_path,
            stack,
        ):
            cache_key = _cache_key(
                state_set_in_summary_field, state_set_in_arg_field
            )
            if cache_key in cache:
                cached_result = cache[cache_key]
                if cached_result is None:
                    if state_set_in_arg_field:
                        return True, state_set_in_arg_field.copy()
                    return True, state_set_in_summary_field.copy()
                return True, cached_result

            if (
                self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
                and state_set_in_arg_field
                and (
                    state_set_in_summary_field == state_set_in_arg_field
                    or (len(state_set_in_arg_field) == 1 and state_set_in_summary_field.issubset(state_set_in_arg_field))
                )
            ):
                cache[cache_key] = state_set_in_arg_field
                return True, state_set_in_arg_field

            cache[cache_key] = None
            if len(stack) >= config.MAX_FIELD_MERGE_DEPTH:
                merged = self.frame.symbol_state_space.cap_state_indexes(
                    state_set_in_arg_field | state_set_in_summary_field,
                    config.MAX_FIELD_STATES,
                )
                cache[cache_key] = merged
                return True, merged
            state_type = STATE_TYPE_KIND.REGULAR
            summary_states_fields = {}
            arg_state_fields = {}
            has_summary_state = False
            tangping_flag = False
            tangping_elements = set()
            return_set = set()

            for each_state_index in state_set_in_summary_field:
                each_state = self.frame.symbol_state_space[each_state_index]
                if not (each_state and isinstance(each_state, State)):
                    continue
                has_summary_state = True
                if each_state.state_type == STATE_TYPE_KIND.ANYTHING:
                    state_type = STATE_TYPE_KIND.ANYTHING
                if each_state.tangping_flag:
                    tangping_flag = True
                    tangping_elements.update(each_state.tangping_elements)
                    continue
                each_state_fields = each_state.fields.copy()
                for field_name in each_state_fields:
                    util.add_to_dict_with_default_set(summary_states_fields, field_name, each_state_fields[field_name])

            state_id_to_states = {}
            for each_state_index in state_set_in_arg_field:
                each_state = self.frame.symbol_state_space[each_state_index]
                if not (each_state and isinstance(each_state, State)):
                    continue
                util.add_to_dict_with_default_set(state_id_to_states, each_state.state_id, each_state_index)
                if each_state.tangping_flag:
                    tangping_flag = True
                    tangping_elements.update(each_state.tangping_elements)
                    continue
                each_state_fields = each_state.fields.copy()
                for field_name in each_state_fields:
                    util.add_to_dict_with_default_set(arg_state_fields, field_name, each_state_fields[field_name])

            if len(state_id_to_states) > config.MAX_FIELD_STATES:
                rep_to_sid = {max(sidxs): sid for sid, sidxs in state_id_to_states.items()}
                keep_reps = self.frame.symbol_state_space.cap_state_indexes(
                    set(rep_to_sid), config.MAX_FIELD_STATES
                )
                state_id_to_states = {rep_to_sid[r]: state_id_to_states[rep_to_sid[r]] for r in keep_reps}

            states_with_diff_ids = set()
            if self.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
                for state_id, states in state_id_to_states.items():
                    if len(states) == 1:
                        new_state_index = self.create_copy_of_state_and_add_space(
                            status, stmt_id, next(iter(states)), stmt, copy_fields=False
                        )
                        states_with_diff_ids.add(new_state_index)
                    else:
                        states_with_diff_ids.update(
                            self.fuse_states_to_one_state(states, stmt_id, stmt, status, _memo=fuse_memo)
                        )
            else:
                summary_covered = (not summary_states_fields) or all(
                    fname in arg_state_fields and fset.issubset(arg_state_fields[fname])
                    for fname, fset in summary_states_fields.items()
                )
                type_unchanged = (state_type != STATE_TYPE_KIND.ANYTHING) or all(
                    isinstance((st := self.frame.symbol_state_space[i]), State)
                    and st.state_type == STATE_TYPE_KIND.ANYTHING
                    for i in state_set_in_arg_field
                )
                if not has_summary_state or (not tangping_flag and summary_covered and type_unchanged):
                    for states in state_id_to_states.values():
                        if len(states) == 1:
                            return_set.update(states)
                        else:
                            return_set.update(
                                self.fuse_states_to_one_state(states, stmt_id, stmt, status, _memo=fuse_memo)
                            )
                    cache[cache_key] = return_set
                    return True, return_set
                for state_id, states in state_id_to_states.items():
                    if len(states) == 1:
                        old_state_index = next(iter(states))
                        new_state_index = self.create_copy_of_state_and_add_space(
                            status, stmt_id, old_state_index, stmt, copy_fields=False
                        )
                        if new_state_index != -1:
                            states_with_diff_ids.add(new_state_index)
                    else:
                        states_with_diff_ids.update(
                            self.fuse_states_to_one_state(states, stmt_id, stmt, status, _memo=fuse_memo)
                        )
                return_set.update(states_with_diff_ids)
                # Publish the copied roots before descending so self-references
                # and mutually recursive fields resolve to the new graph.
                cache[cache_key] = return_set

            for fname in list(summary_states_fields.keys()):
                if len(summary_states_fields[fname]) > 1:
                    summary_states_fields[fname] = self._dedup_state_indexes_by_state_id(
                        summary_states_fields[fname], stmt_id, stmt, status, memo=fuse_memo
                    )
            for fname in list(arg_state_fields.keys()):
                if len(arg_state_fields[fname]) > 1:
                    arg_state_fields[fname] = self._dedup_state_indexes_by_state_id(
                        arg_state_fields[fname], stmt_id, stmt, status, memo=fuse_memo
                    )

            if tangping_flag:
                for fset in summary_states_fields.values():
                    tangping_elements.update(fset)
                for fset in arg_state_fields.values():
                    tangping_elements.update(fset)
                capped_tp = self._cap_tangping_elements(tangping_elements)
                for state_index in states_with_diff_ids:
                    state: State = self.frame.symbol_state_space[state_index]
                    self.make_state_tangping(state)
                    state.tangping_elements.update(capped_tp)
                    state.tangping_elements = self._cap_tangping_elements(state.tangping_elements)
                return_set.update(states_with_diff_ids)
                if not return_set:
                    return_set.update(
                        self.frame.symbol_state_space.cap_state_indexes(
                            state_set_in_summary_field, config.MAX_FIELD_STATES
                        )
                    )
                cache[cache_key] = return_set
                return True, return_set

            if not arg_state_fields or not summary_states_fields:
                if summary_states_fields:
                    _set_attributes_on_states(
                        states_with_diff_ids,
                        summary_states_fields,
                        state_type,
                        source_symbol_id,
                        current_access_path,
                    )
                    return_set.update(states_with_diff_ids)
                elif arg_state_fields:
                    _set_attributes_on_states(
                        states_with_diff_ids,
                        arg_state_fields,
                        state_type,
                        source_symbol_id,
                        current_access_path,
                    )
                    return_set.update(states_with_diff_ids)
                else:
                    if not return_set:
                        return_set.update(state_set_in_summary_field)
                cache[cache_key] = return_set
                return True, return_set

            stack.append({
                "cache_key": cache_key,
                "summary_items": list(summary_states_fields.items()),
                "arg_state_fields": arg_state_fields,
                "merged_fields": arg_state_fields.copy(),
                "next_field_index": 0,
                "pending_field_name": None,
                "pending_cache_key": None,
                "states_with_diff_ids": states_with_diff_ids,
                "state_type": state_type,
                "return_set": return_set,
                "access_path": current_access_path,
            })
            return False, cache_key

        stack = []
        is_ready, result_or_key = _schedule_field_merge(
            state_set_in_summary_field,
            state_set_in_arg_field,
            access_path,
            stack,
        )
        if is_ready:
            return result_or_key

        space = self.frame.symbol_state_space
        root_cache_key = result_or_key
        while stack:
            frame = stack[-1]
            if frame["pending_field_name"] is not None:
                child_result = cache[frame["pending_cache_key"]]
                frame["merged_fields"][frame["pending_field_name"]] = space.cap_state_indexes(
                    child_result, config.MAX_FIELD_STATES
                )
                frame["pending_field_name"] = None
                frame["pending_cache_key"] = None
                continue

            if frame["next_field_index"] == len(frame["summary_items"]):
                _set_attributes_on_states(
                    frame["states_with_diff_ids"],
                    frame["merged_fields"],
                    frame["state_type"],
                    source_symbol_id,
                    frame["access_path"],
                )
                frame["return_set"].update(frame["states_with_diff_ids"])
                frame["return_set"] = space.cap_state_indexes(
                    frame["return_set"], config.MAX_FIELD_STATES
                )
                cache[frame["cache_key"]] = frame["return_set"]
                stack.pop()
                continue

            field_name, summary_field_states = frame["summary_items"][
                frame["next_field_index"]
            ]
            frame["next_field_index"] += 1
            if field_name not in frame["arg_state_fields"]:
                frame["merged_fields"][field_name] = space.cap_state_indexes(
                    summary_field_states, config.MAX_FIELD_STATES
                )
                continue

            new_access_path = self.copy_and_extend_access_path(
                original_access_path=frame["access_path"],
                access_point=AccessPoint(
                    kind=ACCESS_POINT_KIND.FIELD_ELEMENT,
                    key=field_name,
                ),
            )
            is_ready, result_or_key = _schedule_field_merge(
                summary_field_states,
                frame["arg_state_fields"][field_name],
                new_access_path,
                stack,
            )
            if is_ready:
                frame["merged_fields"][field_name] = space.cap_state_indexes(
                    result_or_key, config.MAX_FIELD_STATES
                )
            else:
                frame["pending_field_name"] = field_name
                frame["pending_cache_key"] = result_or_key

        return cache[root_cache_key]

    def trigger_extern_callee(
        self, stmt_id, stmt, status: StmtStatus, in_states, unsolved_callee_states, name_symbol, defined_symbol, args
    ):
        if not isinstance(defined_symbol, Symbol):
            return None

        p2result_flag = P2ResultFlag()
        app_return = er.config_event_unprocessed()
        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_EXTERN_CALLEE, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_EXTERN_CALLEE,
                {
                    "resolver": self.resolver,
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "frame": self.frame,
                    "in_states": in_states,
                    "state_analysis": self,
                    "callee_symbol": name_symbol,
                    "unsolved_callee_states": unsolved_callee_states,
                    "defined_symbol": defined_symbol,
                    "args": args,
                    "p2result_flag": p2result_flag,
                    "loader": self.loader,
                    "space": self.frame.symbol_state_space,
                }
            )
            app_return = self.event_manager.notify(event)
            if hasattr(event.out_data, "interruption_flag") and event.out_data.interruption_flag:
                return event.out_data

        if er.is_event_unprocessed(app_return):
            access_path = [AccessPoint(
                kind=ACCESS_POINT_KIND.CALL_RETURN,
                key=util.read_stmt_field(defined_symbol.name)
            )]
            if (
                getattr(stmt, "operation", None) == "object_call_stmt"
                and status.used_symbols
                and util.is_available(getattr(stmt, "name", None))
            ):
                recv_idx = status.used_symbols[0]
                recv_states = self.read_used_states(recv_idx, in_states)
                if not recv_states:
                    recv_sym = self.frame.symbol_state_space[recv_idx]
                    if isinstance(recv_sym, Symbol):
                        recv_states = recv_sym.states
                for st_idx in recv_states or ():
                    st = self.frame.symbol_state_space[st_idx]
                    if isinstance(st, State) and len(st.access_path) > 0:
                        access_path = self._copy_access_path(st.access_path) + [
                            AccessPoint(
                                kind=ACCESS_POINT_KIND.FIELD_ELEMENT,
                                key=str(stmt.name),
                            )
                        ]
                        break
            unsolved_state_index = self.create_state_and_add_space(
                status, stmt_id,
                source_symbol_id=defined_symbol.symbol_id,
                state_type=STATE_TYPE_KIND.UNSOLVED,
                data_type=util.read_stmt_field(stmt.data_type),  # LianInternal.RETURN_VALUE,
                access_path=access_path,
                # args=args
            )
            self.update_access_path_state_id(unsolved_state_index)
            defined_symbol.states = {unsolved_state_index}

        return None

    def call_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        space = self.frame.symbol_state_space
        space_list = space.space
        defined_symbol_index = status.defined_symbol
        defined_symbol = space_list[defined_symbol_index] if (type(defined_symbol_index) is int and 0 <= defined_symbol_index < len(space_list)) else space[defined_symbol_index]

        if not status.used_symbols:
            return P2ResultFlag()
        name_index = status.used_symbols[0]
        name_symbol = space_list[name_index] if (type(name_index) is int and 0 <= name_index < len(space_list)) else space[name_index]
        if not isinstance(name_symbol, Symbol):
            return P2ResultFlag()

        name_states = self.read_used_states(name_index, in_states)
        unsolved_callee_states = set()
        args = self.prepare_args(stmt_id, stmt, status, in_states)
        callee_info = self.frame.stmt_id_to_callee_info.get(stmt_id)

        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_CALL_STMT_BEFORE, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_CALL_STMT_BEFORE,
                {
                    "resolver": self.resolver,
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "frame": self.frame,
                    "in_states": in_states,
                    "defined_symbol": defined_symbol,
                    "state_analysis": self,
                    "args": args,
                    "name_states": name_states,
                    "space": self.frame.symbol_state_space,
                }
            )
            app_return = self.event_manager.notify(event)
            if er.should_block_event_requester(app_return):
                if util.is_available(event.out_data):
                    return event.out_data
                return P2ResultFlag()
        if util.is_empty(callee_info):
            result = self.trigger_extern_callee(
                stmt_id, stmt, status, in_states, unsolved_callee_states, name_symbol, defined_symbol, args
            )
            if util.is_available(result):
                return result
            return P2ResultFlag()

        callee_type = callee_info.callee_type
        callee_method_ids = set()
        this_state_set = set()
        for each_state_index in name_states:
            each_state = space_list[each_state_index] if (type(each_state_index) is int and 0 <= each_state_index < len(space_list)) else space[each_state_index]
            if not isinstance(each_state, State):
                continue

            if each_state.state_type == STATE_TYPE_KIND.ANYTHING:
                self.tag_key_state_flag(stmt_id, name_symbol.symbol_id, each_state_index)

            if self.is_state_a_method_decl(each_state):
                if each_state.value:
                    source_state_id = each_state.source_state_id
                    # 如果是state1.func()的形式，要去找state1
                    if source_state_id != each_state.state_id:
                        this_state_set.update(
                            self.resolver.obtain_parent_states(stmt_id, self.frame, status, each_state_index)
                        )
                    if callee_id := util.str_to_int(each_state.value):
                        callee_method_ids.add(callee_id)

            #  what if it calls class_constructor.  e.g., o = A()
            elif self.is_state_a_class_decl(each_state) or each_state.data_type == LIAN_INTERNAL.THIS or name_symbol.name == LIAN_INTERNAL.THIS:
                return self.new_object_stmt_state(stmt_id, stmt, status, in_states)

            else:
                unsolved_callee_states.add(each_state_index)

        # call plugin to deal with undefined_callee_error
        # if len(unsolved_callee_states) != 0:
        caller_id = self.frame.method_id
        if len(callee_method_ids) == 0 or self.is_abstract_method(callee_method_ids) or caller_id in callee_method_ids:
            out_data = self.trigger_extern_callee(
                stmt_id, stmt, status, in_states, unsolved_callee_states, name_symbol, defined_symbol, args
            )
            if util.is_available(out_data):
                if hasattr(out_data, "callee_method_ids"):
                    callee_method_ids.update(out_data.callee_method_ids)
                else:
                    return out_data
        return self.compute_target_method_states(
            stmt_id, stmt, status, in_states, callee_method_ids, defined_symbol, args, this_state_set
        )

    def compute_target_method_states(
        self, stmt_id, stmt, status, in_states,
        callee_method_ids, defined_symbol, args,
        this_state_set=set(), new_object_flag=False
    ):
        # Compute callees' summaries
        callee_ids_to_be_analyzed = []
        caller_id = self.frame.method_id
        if config.DEBUG_FLAG:
            util.debug(f"positional_args of stmt <{stmt_id}>: {args.positional_args}")
            util.debug(f"named_args of stmt <{stmt_id}>: {args.named_args}")
            util.debug(f"callee_method_ids: {callee_method_ids}")

        for each_callee_id in callee_method_ids:
            if self.call_graph:
                if not self.call_graph.has_specific_weight(self.frame.method_id, each_callee_id, stmt_id):
                    self.call_graph.add_edge(int(self.frame.method_id), int(each_callee_id), int(stmt_id))

            if not (each_callee_id in self.analyzed_method_list or self.frame_stack.has_method_id(each_callee_id)):
                callee_ids_to_be_analyzed.append(each_callee_id)
            # prepare callee parameters
            parameters = self.prepare_parameters(each_callee_id)
            if config.DEBUG_FLAG:
                util.debug(f"parameters of callee <{each_callee_id}>: {parameters}")
            new_call_site = CallSite(caller_id, stmt_id, each_callee_id)
            parameter_mapping_list = self.loader.get_parameter_mapping_p2(new_call_site)
            if util.is_empty(parameter_mapping_list):
                parameter_mapping_list = []
                self.map_arguments(args, parameters, parameter_mapping_list, new_call_site)

        if len(callee_ids_to_be_analyzed) != 0:
            self.frame.stmts_with_symbol_update.add(stmt_id)
            if config.DEBUG_FLAG:
                util.debug(f"callee need to be analyzed: {callee_ids_to_be_analyzed}")

            return P2ResultFlag(
                interruption_flag=True,
                interruption_data=InterruptionData(
                    caller_id=self.frame.method_id,
                    call_stmt_id=stmt_id,
                    callee_ids=callee_ids_to_be_analyzed,
                )
            )

        # Here we link args and parameters
        # argument : <position, name, symbol_id#1, states#1>
        #               ^        ^            ^             ^
        #               |        |            |             |
        #               v        v            v             v
        # parameter: <position, name, symbol_id#2, states#2>
        #            \__________________________________________/
        #                             |
        #                             v
        # Summary  :      state-level semantic summary

        if len(callee_method_ids) == 0:
            # js_call pops the callee name off a copied status. A call with no
            # remaining operands then has an empty used_symbols list.
            if len(status.used_symbols) == 0:
                return P2ResultFlag()
            space = self.frame.symbol_state_space
            space_list = space.space
            name_index = status.used_symbols[0]
            name_symbol = space_list[name_index] if (type(name_index) is int and 0 <= name_index < len(space_list)) else space[name_index]
            if not isinstance(name_symbol, Symbol):
                return P2ResultFlag()
            return_access_path = []
            for index in name_symbol.states:
                name_state = space_list[index] if (type(index) is int and 0 <= index < len(space_list)) else space[index]
                if not isinstance(name_state, State) or len(name_state.access_path) == 0:
                    continue
                return_access_path = self._copy_access_path(name_state.access_path)

            if stmt.operation == "call_stmt":
                return_access_path.append(AccessPoint(
                    kind=ACCESS_POINT_KIND.CALL_RETURN,
                    key=name_symbol.name
                ))
            elif stmt.operation == "object_call_stmt":
                if len(status.used_symbols) < 2:
                    return P2ResultFlag()
                field_index = status.used_symbols[1]
                field_state = self.frame.symbol_state_space[field_index]
                if not isinstance(field_state, State):
                    return P2ResultFlag()

                return_access_path.append(AccessPoint(
                    kind=ACCESS_POINT_KIND.FIELD_ELEMENT,
                    key=field_state.value
                ))
            unsolved_state_index = self.create_state_and_add_space(
                status, stmt_id,
                source_symbol_id=defined_symbol.symbol_id,
                state_type=STATE_TYPE_KIND.UNSOLVED,
                data_type=util.read_stmt_field(stmt.data_type),  # LianInternal.RETURN_VALUE,
                access_path=return_access_path
            )
            self.update_access_path_state_id(unsolved_state_index)
            defined_symbol.states = {unsolved_state_index}

            return P2ResultFlag()

        for each_callee_id in callee_method_ids:
            # prepare callee summary template and compact space
            callee_summary = self.loader.get_method_summary_template(each_callee_id)
            if util.is_empty(callee_summary):
                continue

            callee_compact_space: SymbolStateSpace = self.loader.get_symbol_state_space_summary_p2(
                each_callee_id, copy_on_hit=False
            )
            if util.is_empty(callee_compact_space):
                continue

            self.apply_callee_semantic_summary(
                stmt_id, stmt, each_callee_id, args, callee_summary,
                callee_compact_space, this_state_set, new_object_flag
            )

        return P2ResultFlag()

    def object_call_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        """
        <object_call_stmt: target, receiver, name>
        target = receiver_symbol.name

        通过state_bit_vector_manager拿到receiver_states的state id对应的最新的state
        """
        if len(status.used_symbols) < 2:
            return
        space = self.frame.symbol_state_space
        space_list = space.space
        receiver_symbol_index = status.used_symbols[0]
        field_index = status.used_symbols[1]
        receiver_symbol: Symbol = space_list[receiver_symbol_index] if (type(receiver_symbol_index) is int and 0 <= receiver_symbol_index < len(space_list)) else space[receiver_symbol_index]
        field_symbol: Symbol = space_list[field_index] if (type(field_index) is int and 0 <= field_index < len(space_list)) else space[field_index]
        if not isinstance(receiver_symbol, Symbol):
            return
        receiver_states = self.read_used_states(receiver_symbol_index, in_states)
        field_states = self.read_used_states(field_index, in_states)
        defined_symbol_index = status.defined_symbol
        defined_symbol = space_list[defined_symbol_index] if (type(defined_symbol_index) is int and 0 <= defined_symbol_index < len(space_list)) else space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        named_states = set()
        receiver_callee_dict = {}

        blocked = False
        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_FIELD_READ_BEFORE, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_FIELD_READ_BEFORE,
                {
                    "resolver": self.resolver,
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "receiver_states": receiver_states,
                    "receiver_symbol": receiver_symbol,
                    "frame": self.frame,
                    "field_states": field_states,
                    "in_states": in_states,
                    "defined_symbol": defined_symbol,
                    "state_analysis": self,
                    "defined_states": named_states
                }
            )
            app_return = self.event_manager.notify(event)
            if er.should_block_event_requester(app_return):
                blocked = True
                blocked_states = getattr(event.out_data, "defined_states", named_states)
                named_states |= blocked_states
                for receiver_state_index in receiver_states:
                    util.add_to_dict_with_default_set(receiver_callee_dict, receiver_state_index, blocked_states)
        if not blocked:
            class_methods_cache = {}
            for receiver_state_index in receiver_states:
                each_defined_states = set()
                each_receiver_state = space_list[receiver_state_index] if (type(receiver_state_index) is int and 0 <= receiver_state_index < len(space_list)) else space[receiver_state_index]
                if not isinstance(each_receiver_state, State):
                    continue

                for each_field_state_index in field_states:
                    field_defined_states = set()
                    each_field_state = space_list[each_field_state_index] if (type(each_field_state_index) is int and 0 <= each_field_state_index < len(space_list)) else space[each_field_state_index]
                    if not isinstance(each_field_state, State):
                        continue

                    field_name = str(each_field_state.value)
                    if each_receiver_state.tangping_elements:
                        each_defined_states.update(
                            self._filter_tangping_elements_for_field(
                                each_receiver_state.tangping_elements,
                                field_name,
                                each_field_state.state_type,
                            )
                        )
                        continue

                    elif len(field_name) == 0 or each_field_state.state_type == STATE_TYPE_KIND.ANYTHING:
                        self.change_field_read_receiver_state(
                            stmt_id, stmt, status, receiver_symbol_index, receiver_state_index, each_receiver_state,
                            field_name, field_defined_states, is_tangping=True
                        )
                        each_defined_states |= field_defined_states
                        continue

                    elif field_name in each_receiver_state.fields:
                        index_set = each_receiver_state.fields.get(field_name, set())
                        each_defined_states.update(index_set)
                        continue

                    elif self.is_state_a_class_decl(each_receiver_state):
                        first_found_class_id = -1  # 记录从下往上找到该方法的第一个class_id。最后只返回该class中所有的同名方法，不继续向上找。
                        class_id_val = each_receiver_state.value
                        if isinstance(class_id_val, str) and class_id_val.lstrip("-").isdigit():
                            class_id_val = int(class_id_val)
                        if class_id_val not in class_methods_cache:
                            class_methods_cache[class_id_val] = self.loader.get_methods_in_class(class_id_val)
                        class_methods = class_methods_cache[class_id_val]
                        if class_methods:
                            for method in class_methods:
                                if method.name == field_name:
                                    method_class_id = self.loader.convert_method_id_to_class_id(method.stmt_id)
                                    if first_found_class_id == -1:
                                        first_found_class_id = method_class_id

                                    if method_class_id != first_found_class_id:
                                        continue
                                    data_type = LIAN_INTERNAL.METHOD_DECL
                                    if self.loader.is_class_decl(method.stmt_id):
                                        data_type = LIAN_INTERNAL.CLASS_DECL
                                    state_index = self.create_state_and_add_space(
                                        status, stmt_id=stmt_id,
                                        source_symbol_id=method.stmt_id,
                                        source_state_id=each_receiver_state.source_state_id,
                                        data_type=data_type,
                                        value=method.stmt_id,
                                        access_path = self.copy_and_extend_access_path(
                                            each_receiver_state.access_path,
                                            AccessPoint(
                                                key=method.name,
                                            )
                                        )
                                    )
                                    self.update_access_path_state_id(state_index)
                                    field_defined_states.add(state_index)

                    elif each_receiver_state.data_type == LIAN_INTERNAL.NAMESPACE_DECL:
                        ns_states = self._resolve_namespace_member_states(
                            stmt_id, status, each_receiver_state, field_name
                        )
                        if ns_states:
                            each_defined_states.update(ns_states)
                            continue

                    # 创建一个新的receiver_symbol，只创建一次。并将更新后的receiver_states赋给它
                    self.change_field_read_receiver_state(
                        stmt_id, stmt, status, receiver_symbol_index, receiver_state_index, each_receiver_state,
                        field_name, field_defined_states, is_tangping=False
                    )
                    each_defined_states |= field_defined_states

                named_states |= each_defined_states
                util.add_to_dict_with_default_set(receiver_callee_dict, receiver_state_index, each_defined_states)

        defined_symbol.states = named_states

        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_FIELD_READ_AFTER, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_FIELD_READ_AFTER,
                {
                    "resolver": self.resolver,
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "receiver_states": receiver_states,
                    "receiver_symbol": receiver_symbol,
                    "frame": self.frame,
                    "field_states": field_states,
                    "in_states": in_states,
                    "defined_symbol": defined_symbol,
                    "state_analysis": self,
                    "defined_states": named_states
                }
            )
            self.event_manager.notify(event)
        existing_callees = set()
        for cset in receiver_callee_dict.values():
            existing_callees.update(cset)
        extra_callees = (set(defined_symbol.states or ()) | set(named_states or ())) - existing_callees
        if extra_callees:
            if receiver_states:
                for r_idx in receiver_states:
                    util.add_to_dict_with_default_set(receiver_callee_dict, r_idx, extra_callees)
            else:
                util.add_to_dict_with_default_set(receiver_callee_dict, -1, extra_callees)
        args = self.prepare_args(stmt_id, stmt, status, in_states)
        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_CALL_STMT_BEFORE, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_CALL_STMT_BEFORE,
                {
                    "resolver": self.resolver,
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "receiver_states": receiver_states,
                    "receiver_symbol": receiver_symbol,
                    "frame": self.frame,
                    "field_states": field_states,
                    "in_states": in_states,
                    "defined_symbol": defined_symbol,
                    "state_analysis": self,
                    "args": args,
                    "defined_states": named_states
                }
            )
            app_return = self.event_manager.notify(event)
            if er.should_block_event_requester(app_return):
                if util.is_available(event.out_data):
                    return event.out_data
                return P2ResultFlag()
        # Clear callee METHOD_DECL states so the call return value never retains them.
        defined_symbol.states = set()
        unsolved_callee_states = set()
        callee_info = self.frame.stmt_id_to_callee_info.get(stmt_id)

        name_symbol = None
        if util.is_empty(callee_info):
            result = self.trigger_extern_callee(
                stmt_id, stmt, status, in_states, unsolved_callee_states, name_symbol, defined_symbol, args
            )
            if util.is_available(result):
                return result
            return P2ResultFlag()

        callee_type = callee_info.callee_type
        callee_method_ids = set()
        callee_class_ids = set()
        this_state_set = set()
        for each_receiver_state_index, callee_state_index_set in receiver_callee_dict.items():
            each_receiver_state = self.frame.symbol_state_space[each_receiver_state_index]
            for each_state_index in callee_state_index_set:
                each_state = self.frame.symbol_state_space[each_state_index]
                if not isinstance(each_state, State):
                    continue

                if self.is_state_a_method_decl(each_state):
                    if each_state.value:
                        if isinstance(each_receiver_state, State):
                            latest_receivers = self.resolver.collect_newest_states_by_state_ids(
                                self.frame, status, each_receiver_state.state_id
                            )
                            this_state_set.update(latest_receivers or {each_receiver_state_index})
                        if callee_id := util.str_to_int(each_state.value):
                            callee_method_ids.add(callee_id)

                else:
                    unsolved_callee_states.add(each_state_index)

        # call plugin to deal with undefined_callee_error
        if len(callee_method_ids) == 0 or self.is_abstract_method(callee_method_ids):
            out_data = self.trigger_extern_callee(
                stmt_id, stmt, status, in_states, unsolved_callee_states, name_symbol, defined_symbol, args
            )
            if util.is_available(out_data):
                if hasattr(out_data, "callee_method_ids"):
                    callee_method_ids.update(out_data.callee_method_ids)
                else:
                    return out_data
        this_state_set = self._dedup_state_indexes_by_state_id(this_state_set, stmt_id, stmt, status)
        return self.compute_target_method_states(
            stmt_id, stmt, status, in_states, callee_method_ids, defined_symbol, args, this_state_set
        )
