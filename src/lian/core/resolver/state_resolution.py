#!/usr/bin/env python3

from itertools import chain

from lian.config.constants import ACCESS_POINT_KIND, LIAN_INTERNAL, STATE_TYPE_KIND
from lian.util import util
from lian.common_structs import (
    AccessPoint,
    ComputeFrame,
    ComputeFrameStack,
    ParameterMapping,
    State,
    StateDefNode,
    Symbol,
)


class StateResolutionMixin:
    def collect_newest_states_by_state_indexes(
        self, frame: ComputeFrame, stmt_id, state_index_set: set, available_state_defs, old_index_ceiling: int = -1
    ):
        result = set()
        space = frame.symbol_state_space
        state_index_to_id = space.state_index_to_id
        defined_states = frame.defined_states
        check_ceiling = old_index_ceiling > 0
        sid_cache = {} if len(state_index_set) > 1 else None
        for index in state_index_set:
            if check_ceiling and index >= old_index_ceiling:
                result.add(index)
                continue
            state_id = state_index_to_id.get(index, -1)
            if sid_cache is not None and state_id in sid_cache:
                cached = sid_cache[state_id]
                if cached is not None:
                    result.update(cached)
                else:
                    result.add(index)
                continue
            defs = defined_states.get(state_id)
            if defs is not None:
                state_defs = available_state_defs & defs
                if state_defs:
                    resolved = [each_def.index for each_def in state_defs if each_def.index != -1]
                    if sid_cache is not None:
                        sid_cache[state_id] = resolved
                    result.update(resolved)
                else:
                    if sid_cache is not None:
                        sid_cache[state_id] = None
                    result.add(index)
            else:
                if sid_cache is not None:
                    sid_cache[state_id] = None
                result.add(index)

        return result

    def collect_newest_states_by_state_ids(
        self, frame: ComputeFrame, status, state_id_set
    ):
        index_set = set()
        available_state_defs = frame.state_bit_vector_manager.explain(status.in_state_bits)
        def collect_single_state_id(state_id):
            reachable_state_defs: set[StateDefNode] = set()
            if state_id in frame.defined_states:
                reachable_state_defs = available_state_defs & frame.defined_states[state_id]

            for each_reachable_state_def in reachable_state_defs:
                if each_reachable_state_def.index != -1:
                    index_set.add(each_reachable_state_def.index)

        if isinstance(state_id_set, set):
            for state_id in state_id_set:
                collect_single_state_id(state_id)

        elif isinstance(state_id_set, int):
            collect_single_state_id(state_id_set)

        return index_set

    def obtain_parent_states(self, stmt_id, frame, status, base_state_index):
        parent_state_id = self.obtain_parent_state_id(frame, status, base_state_index)
        parent_state_id = int(parent_state_id)
        if parent_state_id <= 0:
            return set()

        available_state_defs = frame.state_bit_vector_manager.explain(status.in_state_bits)
        # for defined_state_index in status.defined_states:
        #     defined_state: State = frame.symbol_state_space[defined_state_index]
        #     if not isinstance(defined_state, State):
        #         continue

        #     state_id = defined_state.state_id
        #     bit_id = StateDefNode(index=defined_state_index, state_id=state_id, stmt_id=stmt_id)
        #     available_state_defs.add(bit_id)
        #     if bit_id not in frame.all_state_defs:
        #         frame.all_state_defs.add(bit_id)
        #         util.add_to_dict_with_default_set(frame.defined_states, state_id, bit_id)
        #         frame.state_bit_vector_manager.add_bit_id(bit_id)

        newest_states = self.collect_newest_states_by_state_ids(frame, status, {parent_state_id})
        return newest_states

    def obtain_parent_state_id(self, frame, status, base_state_index):
        base_state = frame.symbol_state_space[base_state_index]
        if not isinstance(base_state, State):
            return -1

        access_path = base_state.access_path
        if access_path is None or len(access_path) < 2:
            return -1

        parent_state_id = access_path[-2].state_id
        return parent_state_id

    def get_this_state(self, caller_frame: ComputeFrame, new_indexes: set):
        call_stmt_id = caller_frame.stmt_worklist.peek()
        if call_stmt_id is None:
            return
        stmt = self.loader.get_stmt_gir(call_stmt_id)
        if stmt is None or stmt.operation != "call_stmt":
            return

        # 取出call_name_symbol的states
        call_stmt_status = caller_frame.stmt_id_to_status.get(call_stmt_id)
        if call_stmt_status is None or not call_stmt_status.used_symbols:
            return
        call_name_symbol_index = call_stmt_status.used_symbols[0]
        call_name_symbol = caller_frame.symbol_state_space[call_name_symbol_index]
        if not isinstance(call_name_symbol, Symbol):
            return
        call_name_state_index_set = call_name_symbol.states

        # 获取call_name_states的parent_states，也就是this的states
        for each_state_index in call_name_state_index_set:
            new_indexes.update(
                self.obtain_parent_states(call_stmt_id, caller_frame, call_stmt_status, each_state_index)
            )

    def infer_arg_from_parameter(self, caller_frame: ComputeFrame, callee_frame: ComputeFrame, state_symbol_id, arg_access_path: list, source_states: set):
        # 可能只找到arg的symbol id,也可能直接找到source state
        call_stmt_id = caller_frame.stmt_worklist.peek()
        current_space = caller_frame.symbol_state_space
        source_states.clear()
        parameter_mapping_list: list[ParameterMapping] = self.loader.get_parameter_mapping_p2(callee_frame.call_site)

        if not parameter_mapping_list:
            return state_symbol_id

        arg_fields = {}
        arg_array = []
        for each_mapping in parameter_mapping_list:
            if each_mapping.parameter_symbol_id != state_symbol_id:
                continue

            if each_mapping.is_default_value:
                default_value_symbol_id = each_mapping.arg_state_id
                return default_value_symbol_id

            arg_source_symbol_id = each_mapping.arg_source_symbol_id
            # 实参不是symbol
            if arg_source_symbol_id == -1 and each_mapping.arg_index_in_space != -1:
                parameter_type = each_mapping.parameter_type
                if parameter_type == LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER:
                    parameter_access_path = each_mapping.parameter_access_path
                    if parameter_access_path is not None:
                        index = util.str_to_int(parameter_access_path.key)
                        if index is not None:
                            util.add_to_list_with_default_set(arg_array, index, each_mapping.arg_index_in_space)

                elif parameter_type == LIAN_INTERNAL.PACKED_NAMED_PARAMETER:
                    parameter_access_path = each_mapping.parameter_access_path
                    if parameter_access_path is not None:
                        key = parameter_access_path.key
                        util.add_to_dict_with_default_set(arg_fields, key, each_mapping.arg_index_in_space)

                else:
                    source_states.add(each_mapping.arg_index_in_space)
                continue

            if arg_source_symbol_id not in caller_frame.defined_symbols:
                return arg_source_symbol_id

            if each_mapping.parameter_type in (
                LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER, LIAN_INTERNAL.PACKED_NAMED_PARAMETER
            ):
                parameter_access_path = each_mapping.parameter_access_path
                for access_point in arg_access_path:
                    if (
                        access_point.kind in (ACCESS_POINT_KIND.FIELD_ELEMENT, ACCESS_POINT_KIND.ARRAY_ELEMENT) and
                        access_point.key == parameter_access_path.key and
                        access_point.kind == parameter_access_path.kind
                    ):
                        arg_access_path.remove(access_point)
                        break
                # if parameter_access_path != arg_access_path[0]:
                #     continue

            # current_frame = caller_frame
            # state_symbol_id = arg_source_symbol_id
            #arg_access_path = each_mapping.arg_access_path + arg_access_path
            return arg_source_symbol_id

        if arg_fields or arg_array:
            item = State(
                stmt_id = call_stmt_id,
                value = "",
                source_symbol_id = state_symbol_id,
                fields = arg_fields,
                array = arg_array
            )
            index = current_space.add(item)
            source_states.add(index)

        # if source_states:
        #     new_indexes = set()
        #     new_space = current_space.extract_related_elements_to_new_space(source_states)
        #     for source_state_index in source_states:
        #         new_index = util.map_index_to_new_index(
        #             source_state_index, new_space.old_index_to_new_index
        #         )
        #         new_indexes.add(new_index)
        #     source_states.clear()
        #     source_states.update(new_indexes)
        #     return (state_symbol_id, new_space)

        return state_symbol_id

    def get_latest_source_state_indexes(self, current_frame: ComputeFrame, state_symbol_id):

        current_space = current_frame.symbol_state_space
        current_stmt_id = current_frame.stmt_worklist.peek()
        cache = current_frame.latest_source_cache
        cache_key = (current_stmt_id, state_symbol_id)
        cached = cache.get(cache_key)
        if cached is not None:
            return cached.copy()

        if current_stmt_id is None:
            cache[cache_key] = set()
            return set()
        current_status = current_frame.stmt_id_to_status[current_stmt_id]

        available_symbol_defs: set = current_frame.symbol_bit_vector_manager.explain(current_status.in_symbol_bits)
        if state_symbol_id not in current_frame.defined_symbols:
            cache[cache_key] = set()
            return set()
        reachable_symbol_defs: set = available_symbol_defs & current_frame.defined_symbols[state_symbol_id]
        available_state_defs = current_frame.state_bit_vector_manager.explain(current_status.in_state_bits)

        source_state_indexes = set()

        if len(reachable_symbol_defs) == 0:
            cache[cache_key] = set()
            return set()

        for each_def in reachable_symbol_defs:
            def_symbol = current_space[each_def.index]
            if not isinstance(def_symbol, Symbol):
                continue

            state_index_set = set()
            for source_state_index in def_symbol.states:
                source_state = current_space[source_state_index]
                # if (source_state and isinstance(source_state, State) and source_state.state_type != StateTypeKind.ANYTHING):
                if source_state and isinstance(source_state, State):
                    # source_state_indexes.add(source_state_index)
                    state_index_set.add(source_state_index)
            each_symbol_newest_states = self.collect_newest_states_by_state_indexes(current_frame, current_stmt_id, state_index_set, available_state_defs)
            source_state_indexes.update(each_symbol_newest_states)

        if not source_state_indexes:
            cache[cache_key] = set()
            return set()

        stmt_res_key = ("__stmt_res__", current_stmt_id)
        stmt_res = cache.get(stmt_res_key)
        if stmt_res is None:
            available_state_indexes = self._index_available_state_definitions(
                current_frame, available_state_defs
            )
            stmt_res = (available_state_indexes, {}, set(), set())
            cache[stmt_res_key] = stmt_res
        available_state_indexes, state_index_old_to_new, unchanged_state_indexes, required_state_indexes = stmt_res
        latest_source_state_indexes = self.retrieve_latest_states(
            current_frame,
            current_stmt_id,
            current_space,
            source_state_indexes,
            available_state_defs,
            state_index_old_to_new,
            available_state_indexes=available_state_indexes,
            unchanged_state_indexes=unchanged_state_indexes,
            required_state_indexes=required_state_indexes,
        ) # 拿source_state的最新状态
        cache[cache_key] = latest_source_state_indexes
        return latest_source_state_indexes.copy()

    def _index_available_state_definitions(self, frame, available_defined_states):
        state_id_to_indexes = {}
        for state_def in available_defined_states:
            if not isinstance(state_def, StateDefNode):
                continue
            if state_def not in frame.defined_states.get(state_def.state_id, set()):
                continue
            if state_def.index != -1:
                util.add_to_dict_with_default_set(
                    state_id_to_indexes, state_def.state_id, state_def.index
                )
        return state_id_to_indexes

    def _reachable_states_need_resolution(
        self,
        symbol_state_space,
        state_indexes,
        available_state_indexes,
        state_index_old_to_new,
        unchanged_state_indexes,
        required_state_indexes,
    ):
        if not state_indexes:
            return False
        has_unknown = False
        for idx in state_indexes:
            if idx in required_state_indexes:
                return True
            if idx not in unchanged_state_indexes:
                has_unknown = True
        if not has_unknown:
            return False

        raw_space = getattr(symbol_state_space, "space", None)
        space_len = len(raw_space) if raw_space is not None else 0
        pending = [idx for idx in state_indexes if idx not in unchanged_state_indexes]
        visited = set()
        parents = {}
        required_seeds = set()
        while pending:
            state_index = pending.pop()
            if state_index in required_state_indexes:
                required_seeds.add(state_index)
                continue
            if state_index in visited:
                continue
            replacement = state_index_old_to_new.get(state_index)
            if replacement is not None and replacement != {state_index}:
                required_seeds.add(state_index)
                continue
            if state_index in unchanged_state_indexes:
                continue
            visited.add(state_index)
            if raw_space is not None and type(state_index) is int:
                state = raw_space[state_index] if 0 <= state_index < space_len else None
            else:
                state = symbol_state_space[state_index]
            if not isinstance(state, State):
                continue
            newest_indexes = available_state_indexes.get(state.state_id)
            if newest_indexes is not None and newest_indexes != {state_index}:
                required_seeds.add(state_index)
                continue
            if not (state.fields or state.array or state.tangping_elements):
                continue
            child_groups = []
            if state.fields:
                child_groups.extend(state.fields.values())
            if state.array:
                child_groups.extend(state.array)
            if state.tangping_elements:
                child_groups.append(state.tangping_elements)
            for child_indexes in child_groups:
                for child_index in child_indexes:
                    existing_parent = parents.get(child_index)
                    if existing_parent is None:
                        parents[child_index] = state_index
                    elif isinstance(existing_parent, list):
                        existing_parent.append(state_index)
                    elif existing_parent != state_index:
                        parents[child_index] = [
                            existing_parent, state_index
                        ]
                    if child_index in required_state_indexes:
                        required_seeds.add(child_index)
                    elif (
                        child_index not in unchanged_state_indexes
                        and child_index not in visited
                    ):
                        pending.append(child_index)

        if required_seeds:
            required_in_traversal = set(required_seeds)
            pending = list(required_seeds)
            while pending:
                state_index = pending.pop()
                parent_indexes = parents.get(state_index)
                if parent_indexes is None:
                    continue
                if not isinstance(parent_indexes, list):
                    parent_indexes = (parent_indexes,)
                for parent_index in parent_indexes:
                    if parent_index in required_in_traversal:
                        continue
                    required_in_traversal.add(parent_index)
                    pending.append(parent_index)
            required_state_indexes.update(required_in_traversal)
            unchanged_state_indexes.update(visited - required_in_traversal)
        else:
            unchanged_state_indexes.update(visited)
        return any(
            state_index in required_state_indexes
            for state_index in state_indexes
        )

    def retrieve_latest_states(
        self,
        frame,
        stmt_id,
        symbol_state_space,
        state_indexes,
        available_defined_states,
        state_index_old_to_new,
        available_state_indexes=None,
        unchanged_state_indexes=None,
        required_state_indexes=None,
    ):
        if available_state_indexes is None:
            available_state_indexes = self._index_available_state_definitions(
                frame, available_defined_states
            )
        if not available_state_indexes and not state_index_old_to_new:
            return {
                idx for idx in state_indexes
                if isinstance(symbol_state_space[idx], State)
            }
        if unchanged_state_indexes is None:
            unchanged_state_indexes = set()
        if required_state_indexes is None:
            required_state_indexes = set()
        result_box = {}
        # Resolve copied parents after their children without using Python recursion.
        worklist = [("resolve", state_indexes, result_box)]

        while worklist:
            task = worklist.pop()
            task_kind = task[0]

            if task_kind == "resolve":
                _, current_indexes, current_result = task
                return_indexes = set()
                indexes_to_resolve = set()
                unknown_indexes = set()
                raw_space = getattr(symbol_state_space, "space", None)
                space_len = len(raw_space) if raw_space is not None else 0
                for state_index in current_indexes:
                    if state_index in state_index_old_to_new:
                        return_indexes.update(state_index_old_to_new[state_index])
                        continue
                    if state_index in unchanged_state_indexes:
                        state_index_old_to_new[state_index] = {state_index}
                        return_indexes.add(state_index)
                        continue
                    if state_index in required_state_indexes:
                        indexes_to_resolve.add(state_index)
                        continue
                    if raw_space is not None and type(state_index) is int:
                        state_obj = raw_space[state_index] if 0 <= state_index < space_len else None
                    else:
                        state_obj = symbol_state_space[state_index]
                    if not isinstance(state_obj, State):
                        continue
                    unknown_indexes.add(state_index)
                if unknown_indexes:
                    self._reachable_states_need_resolution(
                        symbol_state_space,
                        unknown_indexes,
                        available_state_indexes,
                        state_index_old_to_new,
                        unchanged_state_indexes,
                        required_state_indexes,
                    )
                    for idx in unknown_indexes:
                        if idx in required_state_indexes:
                            indexes_to_resolve.add(idx)
                        else:
                            state_index_old_to_new[idx] = {idx}
                            return_indexes.add(idx)

                if not indexes_to_resolve:
                    current_result["indexes"] = return_indexes
                    continue
                resolution_context = {
                    "indexes": list(indexes_to_resolve),
                    "next_index": 0,
                    "return_indexes": return_indexes,
                    "result_box": current_result,
                }
                worklist.append(("resolve_next_input", resolution_context))
                continue

            if task_kind == "resolve_next_input":
                _, resolution_context = task
                if resolution_context["next_index"] >= len(
                    resolution_context["indexes"]
                ):
                    resolution_context["result_box"]["indexes"] = (
                        resolution_context["return_indexes"]
                    )
                    continue

                state_index = resolution_context["indexes"][
                    resolution_context["next_index"]
                ]
                resolution_context["next_index"] += 1
                if state_index in state_index_old_to_new:
                    resolution_context["return_indexes"].update(
                        state_index_old_to_new[state_index]
                    )
                    worklist.append(("resolve_next_input", resolution_context))
                    continue

                state_id = symbol_state_space.convert_state_index_to_state_id(
                    state_index
                )
                newest_state_indexes = available_state_indexes.get(
                    state_id, {state_index}
                )
                state_context = {
                    "state_index": state_index,
                    "newest_indexes": list(newest_state_indexes),
                    "next_newest_index": 0,
                    "resolution_context": resolution_context,
                }
                worklist.append(("resolve_next_newest", state_context))
                continue

            if task_kind == "resolve_next_newest":
                _, state_context = task
                while state_context["next_newest_index"] < len(
                    state_context["newest_indexes"]
                ):
                    newest_state_index = state_context["newest_indexes"][
                        state_context["next_newest_index"]
                    ]
                    state_context["next_newest_index"] += 1
                    state_index = state_context["state_index"]
                    resolution_context = state_context["resolution_context"]

                    if newest_state_index in state_index_old_to_new:
                        util.add_to_dict_with_default_set(
                            state_index_old_to_new,
                            state_index,
                            state_index_old_to_new[newest_state_index],
                        )
                        resolution_context["return_indexes"].update(
                            state_index_old_to_new[newest_state_index]
                        )
                        continue

                    newest_state: State = symbol_state_space[newest_state_index]
                    if not (newest_state and isinstance(newest_state, State)):
                        continue

                    if not (
                        newest_state.fields
                        or newest_state.array
                        or newest_state.tangping_elements
                    ):
                        util.add_to_dict_with_default_set(
                            state_index_old_to_new,
                            state_index,
                            newest_state_index,
                        )
                        util.add_to_dict_with_default_set(
                            state_index_old_to_new,
                            newest_state_index,
                            newest_state_index,
                        )
                        resolution_context["return_indexes"].add(
                            newest_state_index
                        )
                        continue

                    children = [
                        ("field", field_name, field_indexes)
                        for field_name, field_indexes in newest_state.fields.items()
                    ]
                    children.extend(
                        ("array", None, array_indexes)
                        for array_indexes in newest_state.array
                    )
                    children.append(
                        ("tangping", None, newest_state.tangping_elements)
                    )
                    needs_resolve = False
                    unknown_children = set()
                    for _, _, child_indexes in children:
                        if not child_indexes:
                            continue
                        for cidx in child_indexes:
                            if cidx in required_state_indexes:
                                needs_resolve = True
                                break
                            if cidx not in unchanged_state_indexes:
                                unknown_children.add(cidx)
                        if needs_resolve:
                            break
                    if not needs_resolve and unknown_children:
                        needs_resolve = self._reachable_states_need_resolution(
                            symbol_state_space,
                            unknown_children,
                            available_state_indexes,
                            state_index_old_to_new,
                            unchanged_state_indexes,
                            required_state_indexes,
                        )
                    if not needs_resolve:
                        util.add_to_dict_with_default_set(
                            state_index_old_to_new,
                            state_index,
                            newest_state_index,
                        )
                        util.add_to_dict_with_default_set(
                            state_index_old_to_new,
                            newest_state_index,
                            newest_state_index,
                        )
                        resolution_context["return_indexes"].add(
                            newest_state_index
                        )
                        continue

                    created_state = newest_state.copy(stmt_id)
                    return_index = symbol_state_space.add(created_state)
                    util.add_to_dict_with_default_set(
                        state_index_old_to_new, state_index, return_index
                    )
                    util.add_to_dict_with_default_set(
                        state_index_old_to_new, newest_state_index, return_index
                    )
                    resolution_context["return_indexes"].add(return_index)

                    child_context = {
                        "created_state": created_state,
                        "children": children,
                        "next_child": 0,
                        "new_array": [],
                        "state_context": state_context,
                    }
                    worklist.append(("resolve_child", child_context))
                    break
                else:
                    worklist.append((
                        "resolve_next_input",
                        state_context["resolution_context"],
                    ))
                continue

            if task_kind == "resolve_child":
                _, child_context = task
                if child_context["next_child"] >= len(
                    child_context["children"]
                ):
                    worklist.append((
                        "resolve_next_newest",
                        child_context["state_context"],
                    ))
                    continue

                child = child_context["children"][child_context["next_child"]]
                child_context["next_child"] += 1
                child_result = {}
                worklist.append((
                    "apply_child",
                    child_context,
                    child,
                    child_result,
                ))
                worklist.append(("resolve", child[2], child_result))
                continue

            if task_kind != "apply_child":
                raise ValueError(f"unknown state resolution task: {task_kind}")

            _, child_context, child, child_result = task
            child_kind, child_name, _ = child
            resolved_indexes = child_result["indexes"]
            created_state = child_context["created_state"]
            if child_kind == "field":
                created_state.fields[child_name] = resolved_indexes
            elif child_kind == "array":
                child_context["new_array"].append(resolved_indexes)
                created_state.array = child_context["new_array"]
            else:
                created_state.tangping_elements = resolved_indexes
            worklist.append(("resolve_child", child_context))

        return result_box["indexes"]

    def get_state_from_path(self, current_space, arg_access_path: list[AccessPoint], source_state_indexes):
        if not arg_access_path:
            return source_state_indexes.copy()

        raw_space = getattr(current_space, "space", None)
        space_len = len(raw_space) if raw_space is not None else 0

        def _get(idx):
            if raw_space is not None and type(idx) is int:
                return raw_space[idx] if 0 <= idx < space_len else None
            return current_space[idx]

        new_source_states = source_state_indexes.copy()
        for one_point in arg_access_path:
            if not new_source_states:
                break
            tmp_indexes = set()
            point_kind = one_point.kind
            for source_state_index in new_source_states:
                source = _get(source_state_index)
                if not source:
                    continue

                if point_kind not in (
                    ACCESS_POINT_KIND.FIELD_ELEMENT,
                    ACCESS_POINT_KIND.ARRAY_ELEMENT,
                ):
                    tmp_indexes.add(source_state_index)
                    continue

                if isinstance(source, Symbol):
                    candidate_state_indexes = source.states
                else:
                    candidate_state_indexes = (source_state_index,)

                # Keep paths as indexes: the output is index-based and hashing
                # State objects here is pure overhead on large summaries.
                if point_kind == ACCESS_POINT_KIND.FIELD_ELEMENT:
                    key = one_point.key
                    for state_index in candidate_state_indexes:
                        if state_index == -1:
                            continue
                        tmp_state = _get(state_index)
                        if not isinstance(tmp_state, State):
                            continue
                        fields = tmp_state.fields
                        if key in fields:
                            tmp_indexes.update(fields[key])

                else:
                    index = util.str_to_int(one_point.key)
                    if index is None:
                        continue
                    for state_index in candidate_state_indexes:
                        if state_index == -1:
                            continue
                        tmp_state = _get(state_index)
                        if not isinstance(tmp_state, State):
                            continue
                        array = tmp_state.array
                        if 0 <= index < len(array):
                            tmp_indexes.update(array[index])

            final_indexes = set()
            for tmp_index in tmp_indexes:
                tmp_content = _get(tmp_index)
                if isinstance(tmp_content, Symbol):
                    final_indexes.update(tmp_content.states)
                else:
                    final_indexes.add(tmp_index)

            new_source_states = final_indexes

        return new_source_states

    def resolve_symbol_states(self, state: State, frame_stack: ComputeFrameStack, frame: ComputeFrame, stmt_id, stmt, status):
        # -traverse the frame stack;
        # -For each frame, check the bit vector of its last stmt;
        # -find the corresponding states based on the bit vector

        source_symbol_id = state.source_symbol_id

        access_path = state.access_path.copy()
        data_type = state.data_type
        current_space = frame.symbol_state_space
        new_indexes = set()
        return_indexes = set()
        source_state_indexes = set()
        current_frame = None

        for current_frame_index in range(len(frame_stack) - 1, 0, -1):
            current_frame: ComputeFrame = frame_stack[current_frame_index]
            if current_frame is None or current_frame.is_meta_frame:
                break

            if current_frame.stmt_worklist is None or len(current_frame.stmt_worklist) == 0:
                continue

            if data_type == LIAN_INTERNAL.THIS or (
                frame.method_def_use_summary is not None
                and source_symbol_id == frame.method_def_use_summary.this_symbol_id
            ):

                caller_frame = frame_stack[current_frame_index - 1]
                if caller_frame is None or caller_frame.is_meta_frame:
                    break

                self.get_this_state(caller_frame, source_state_indexes)
                if source_state_indexes:
                    break

            else:
                if self.loader.is_method_decl(source_symbol_id):

                    new_state = State(
                        stmt_id = stmt_id,
                        source_symbol_id = source_symbol_id,
                        data_type = LIAN_INTERNAL.METHOD_DECL,
                        state_type = STATE_TYPE_KIND.REGULAR,
                        value = source_symbol_id,
                    )
                    return {current_space.add(new_state)}

                elif self.loader.is_class_decl(source_symbol_id):

                    new_state = State(
                        stmt_id = stmt_id,
                        source_symbol_id = source_symbol_id,
                        data_type = LIAN_INTERNAL.CLASS_DECL,
                        state_type = STATE_TYPE_KIND.REGULAR,
                        value = source_symbol_id
                    )
                    return {current_space.add(new_state)}

                elif callable(getattr(self.loader, "is_namespace_decl", None)) and self.loader.is_namespace_decl(source_symbol_id):

                    new_state = State(
                        stmt_id = stmt_id,
                        source_symbol_id = source_symbol_id,
                        data_type = LIAN_INTERNAL.NAMESPACE_DECL,
                        state_type = STATE_TYPE_KIND.REGULAR,
                        value = source_symbol_id,
                    )
                    return {current_space.add(new_state)}

                if source_symbol_id not in current_frame.defined_symbols:

                    continue

                if self.loader.is_parameter_decl_of_method(source_symbol_id, current_frame.method_id):
                    caller_frame = frame_stack[current_frame_index - 1]
                    if caller_frame.is_meta_frame:
                        continue
                    # 根据parameter找到对应的arg，并更新所在frame以及state_symbol_id。
                    #(inferred_symbol_id, source_states_related_space) = self.infer_arg_from_parameter(caller_frame, current_frame, source_symbol_id, access_path, source_state_indexes)
                    inferred_symbol_id = self.infer_arg_from_parameter(caller_frame, current_frame, source_symbol_id, access_path, source_state_indexes)
                    if source_state_indexes:
                        #current_space = source_states_related_space
                        break
                    source_symbol_id = inferred_symbol_id
                    continue

                # 获取source state所在的子space以及其在子space中的index
                # latest_source_state_indexes = self.get_latest_source_state_indexes(current_frame, source_symbol_id)
                # current_space = self.get_sub_space(current_frame, current_space, latest_source_state_indexes, source_state_indexes)

        if current_frame is None or current_frame.is_meta_frame or current_space is None:
            return return_indexes
        # 根据source state的access_path找到目标state
        accessed_states = self.get_state_from_path(current_space, access_path, source_state_indexes)
        if not accessed_states:
            return return_indexes
        return accessed_states

        # if source_state_indexes:
        #     states_need_to_be_extracted = accessed_states | source_state_indexes
        # else:
        #     states_need_to_be_extracted = accessed_states.copy()

        # new_space = current_space.extract_related_elements_to_new_space(accessed_states)
        # # new_space = current_space.extract_related_elements_to_new_space(states_need_to_be_extracted)
        # for tmp_index in accessed_states:
        #     new_index = util.map_index_to_new_index(
        #         tmp_index, new_space.old_index_to_new_index
        #     )
        #     new_indexes.add(new_index)

        # if new_space:
        #     new_space_copy = new_space.copy()
        #     if new_indexes:
        #         frame.symbol_state_space.append_space_copy(new_space_copy)
        #         for each_index in new_indexes:
        #             return_indexes.add(new_space_copy.old_index_to_new_index[each_index])
        return return_indexes
