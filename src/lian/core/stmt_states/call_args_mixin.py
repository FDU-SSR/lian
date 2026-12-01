#!/usr/bin/env python3

import ast

import numpy as np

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
    Argument,
    MethodCallArguments,
    MethodDeclParameters,
    Parameter,
    ParameterMapping,
    State,
    StmtStatus,
    Symbol,
)


class CallArgsMixin:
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

        # deal with packed_positional_args
        if not util.isna(stmt.packed_named_args):
            packed_named_arg_index = status.used_symbols[-1]
            item_index_set = self.read_used_states(packed_named_arg_index, in_states)
            if util.is_available(item_index_set):
                for each_item_index in item_index_set:
                    each_item = self.frame.symbol_state_space[each_item_index]
                    packed_named_arg_symbol = self.frame.symbol_state_space[packed_named_arg_index]
                    if not (each_item and isinstance(each_item, State)):
                        continue

                    # named_args.update(each_item.fields)
                    named_args[packed_named_arg_symbol.name]=item_index_set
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
                    each_arg = self.frame.symbol_state_space[indexes[tmp_counter]]
                    if isinstance(each_arg, Symbol):
                        for each_state_index in each_arg.states:
                            each_state = self.frame.symbol_state_space[each_state_index]
                            if not (each_state and isinstance(each_state, State)):
                                continue
                            if each_state.state_type == STATE_TYPE_KIND.ANYTHING:
                                self.tag_key_state_flag(stmt_id, each_arg.symbol_id, each_state_index)
                        named_args[each_key] = each_arg.states
                    elif isinstance(each_arg, State):
                        named_args[each_key] = {indexes[tmp_counter]}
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
                    each_item = self.frame.symbol_state_space[each_item_index]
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
            for index in range(start_index, named_args_index):
                each_arg = self.frame.symbol_state_space[status.used_symbols[index]]
                if isinstance(each_arg, Symbol):
                    for each_state_index in each_arg.states:
                        each_state = self.frame.symbol_state_space[each_state_index]
                        if not (each_state and isinstance(each_state, State)):
                            continue
                        if each_state.state_type == STATE_TYPE_KIND.ANYTHING:
                            self.tag_key_state_flag(stmt_id, each_arg.symbol_id, each_state_index)
                    positional_args.append(each_arg.states)
                elif isinstance(each_arg, State):
                    positional_args.append({status.used_symbols[index]})
            # for index in range(1, named_args_index):
            #     positional_args.append({status.used_symbols[index]})

        # adjust named_args
        for each_key, index_set in named_args.items():
            arg_set = set()
            for each_index in index_set:
                content = self.frame.symbol_state_space[each_index]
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
                content = self.frame.symbol_state_space[each_index]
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
            for each_parameter in rest_parameters:
                parameter_symbol_id = each_parameter.symbol_id
                default_value_symbol_id = None
                callee_method_def_use_summary = self.loader.get_method_def_use_summary(call_site.callee_id).copy()
                for symbol_default_pair in callee_method_def_use_summary.parameter_symbol_ids:
                    if parameter_symbol_id == symbol_default_pair[0]:
                        default_value_symbol_id = symbol_default_pair[1]
                        break

                # if default_value_symbol_id and default_value_symbol_id in callee_def_use_summary.used_external_symbol_ids:
                if default_value_symbol_id:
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

    def fuse_states_to_one_state(self, state_indexes: set, stmt_id, stmt, status: StmtStatus, _memo=None):
        if util.is_empty(state_indexes) or len(state_indexes) == 1:
            return state_indexes
        state_list = [int(i) if isinstance(i, np.integer) else i for i in state_indexes]
        space = self.frame.symbol_state_space
        template_idx = next((idx for idx in state_list if isinstance(space[idx], State)), None)
        if template_idx is None:
            return state_indexes

        first_state = space[template_idx]
        memo_key = first_state.state_id if first_state.state_id != -1 else ("neg", frozenset(state_list))
        if _memo is None:
            _memo = {}

        if memo_key in _memo:
            fused_idx, merged_inputs = _memo[memo_key]
            to_merge = [idx for idx in state_list if idx not in merged_inputs and idx != fused_idx]
            if not to_merge:
                return {fused_idx}
            merged_inputs.update(to_merge)
            fused_state: State = space[fused_idx]
        else:
            # 以集合中的任一个元素作为模板，创建一个fusion_state。create_copy过程中会自动将fusion_state加入status.defined_states中。
            fused_idx = self.create_copy_of_state_and_add_space(status, stmt_id, template_idx, stmt)
            fused_state: State = space[fused_idx]
            fused_state.array = []
            fused_state.fields = {}
            fused_state.tangping_flag = False
            fused_state.tangping_elements = set()
            _memo[memo_key] = (fused_idx, set(state_list))
            to_merge = state_list

        touched_fields = set()
        touched_arrays = set()
        for each_state_index in to_merge:
            each_state = space[each_state_index]
            if not isinstance(each_state, State):
                continue
            for index, arr_vals in enumerate(each_state.array):
                util.add_to_list_with_default_set(fused_state.array, index, arr_vals)
                if len(fused_state.array[index]) > 1:
                    touched_arrays.add(index)
            for field_name, field_vals in each_state.fields.items():
                util.add_to_dict_with_default_set(fused_state.fields, field_name, field_vals)
                if len(fused_state.fields[field_name]) > 1:
                    touched_fields.add(field_name)
            fused_state.tangping_flag |= each_state.tangping_flag
            fused_state.tangping_elements.update(each_state.tangping_elements)

        if not fused_state.tangping_flag:
            for fname in touched_fields:
                if fused_state.tangping_flag:
                    break
                field_set = fused_state.fields.get(fname)
                if field_set and len(field_set) > 1:
                    fused_state.fields[fname] = self._dedup_state_indexes_by_state_id(
                        field_set, stmt_id, stmt, status, memo=_memo
                    )
            for arr_idx in sorted(touched_arrays):
                if fused_state.tangping_flag:
                    break
                if arr_idx < len(fused_state.array) and len(fused_state.array[arr_idx]) > 1:
                    fused_state.array[arr_idx] = self._dedup_state_indexes_by_state_id(
                        fused_state.array[arr_idx], stmt_id, stmt, status, memo=_memo
                    )

        fused_state.tangping_elements = self._cap_tangping_elements(fused_state.tangping_elements)
        if fused_state.tangping_flag:
            self.make_state_tangping(fused_state)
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
            for state_index in states:
                state: State = self.frame.symbol_state_space[state_index]
                state.fields = {
                    field_name: set(field_indexes)
                    for field_name, field_indexes in fields_to_set.items()
                }
                state.state_type = state_type
                state.source_symbol_id = source_symbol_id
                state.access_path = self._copy_access_path(copied_ap)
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
                and state_set_in_summary_field == state_set_in_arg_field
            ):
                cache[cache_key] = state_set_in_arg_field
                return True, state_set_in_arg_field

            cache[cache_key] = None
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
                        new_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, next(iter(states)), stmt)
                        states_with_diff_ids.add(new_state_index)
                    else:
                        states_with_diff_ids.update(
                            self.fuse_states_to_one_state(states, stmt_id, stmt, status, _memo=fuse_memo)
                        )
            else:
                if not has_summary_state:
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
                            status, stmt_id, old_state_index, stmt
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
