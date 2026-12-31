#!/usr/bin/env python3

import re

import lian.events.event_return as er
from lian.config import config
from lian.config.constants import (
    ACCESS_POINT_KIND,
    EVENT_KIND,
    LIAN_INTERNAL,
    LIAN_SYMBOL_KIND,
    SFG_EDGE_KIND,
    STATE_TYPE_KIND,
)
from lian.events.handler_template import EventData
from lian.util import util
from lian.common_structs import AccessPoint, P2ResultFlag, State, StmtStatus, Symbol


class ContainerStmtsMixin:
    def _is_non_array_keyed_receiver(self, receiver_states):
        has_state = False
        for receiver_state_index in receiver_states:
            state = self.frame.symbol_state_space[receiver_state_index]
            if not isinstance(state, State):
                continue
            has_state = True
            if state.data_type == LIAN_INTERNAL.ARRAY or state.array:
                return False
            if state.data_type not in (LIAN_INTERNAL.OBJECT, LIAN_INTERNAL.RECORD) and not state.fields:
                return False
        return has_state

    def common_element_read_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        # 统一建模为 receiver field
        # [例] target = receiver[field], target = receiver.field
        receiver_states = self.read_used_states(status.used_symbols[0], in_states)
        field_index = status.used_symbols[1]
        field_states = self.read_used_states(field_index, in_states)
        is_array_operation = False

        for field_state_index in field_states:
            field_state = self.frame.symbol_state_space[field_state_index]
            if not isinstance(field_state, State):
                continue

            if field_state.data_type == LIAN_INTERNAL.INT or isinstance(field_state.value, int):
                is_array_operation = True
                break

        if is_array_operation and not self._is_non_array_keyed_receiver(receiver_states):
            return self.array_read_stmt_state(stmt_id, stmt, status, in_states)
        return self.field_read_stmt_state(stmt_id, stmt, status, in_states)

    def common_element_write_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        # 统一建模为 receiver field source
        # [例] receiver[field] = source, receiver.field = source
        receiver_states = self.read_used_states(status.used_symbols[0], in_states)
        field_index = status.used_symbols[1]
        field_states = self.read_used_states(field_index, in_states)
        is_array_operation = False
        for field_state_index in field_states:
            field_state = self.frame.symbol_state_space[field_state_index]
            if not isinstance(field_state, State):
                continue
            if re.match(r'^-?\d+$', (str(field_state.value))):  # 判断field是不是一个数字
                is_array_operation = True
                break

        if is_array_operation and not self._is_non_array_keyed_receiver(receiver_states):
            return self.array_write_stmt_state(stmt_id, stmt, status, in_states)
        return self.field_write_stmt_state(stmt_id, stmt, status, in_states)

    def is_non_regular_array_empty(self, state: State):
        if state.state_type == STATE_TYPE_KIND.REGULAR:
            return False
        return not any(state.array)

    def array_read_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol_index = status.defined_symbol
        defined_symbol: Symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        defined_states = set()
        # new_array_symbol = None
        # new_array_symbol_index = None

        array_symbol_index = status.used_symbols[0]
        index_symbol_index = status.used_symbols[1]
        array_symbol: Symbol = self.frame.symbol_state_space[array_symbol_index]
        if not isinstance(array_symbol, Symbol):
            return P2ResultFlag()

        array_state_indexes = self.read_used_states(array_symbol_index, in_states)
        index_state_indexes = self.read_used_states(index_symbol_index, in_states)
        index_values = set()

        for index_state_index in index_state_indexes:
            index_state = self.frame.symbol_state_space[index_state_index]
            if not isinstance(index_state, State):
                continue

            this_value = index_state.value
            if (
                this_value is not None
                and not isinstance(this_value, bool)
                and len(str(this_value)) > 0
                and re.match(r'^-?\d+$', str(this_value))
            ):
                index_values.add(int(this_value))
            else:
                index_values = set()
                break

        if len(index_values) == 0:
            # collect all states in array
            defined_states = set()
            for each_array_state_index in array_state_indexes:
                array_state = self.frame.symbol_state_space[each_array_state_index]
                if not isinstance(array_state, State):
                    continue
                if array_state.tangping_elements:
                    defined_states.update(array_state.tangping_elements)
                elif array_state.array:
                    for tmp_value_set in array_state.array:
                        defined_states.update(tmp_value_set)
                else:
                    self.make_state_index_tangping_and_ensure_not_empty(each_array_state_index, status, stmt_id, stmt)
                    defined_states.update(array_state.tangping_elements)

        else:
            # find the array index values
            for each_array_state_index in array_state_indexes:
                array_state = self.frame.symbol_state_space[each_array_state_index]
                if not isinstance(array_state, State):
                    continue

                # 躺平，返回整个数组
                if array_state.tangping_flag:
                    defined_states.update(array_state.tangping_elements)
                    continue
                if self.is_non_regular_array_empty(array_state):
                    self.make_state_index_tangping_and_ensure_not_empty(each_array_state_index, status, stmt_id, stmt)
                    defined_states.update(array_state.tangping_elements)
                    continue

                # for index_value in index_set:
                current_round_state_collection = set()
                for each_index_value in index_values:
                    array_length = len(array_state.array)
                    # 处理下标是负数时的情况
                    if each_index_value >= 0:
                        real_index_value = each_index_value
                    else:
                        real_index_value = array_length + each_index_value

                    if (
                        real_index_value >= 0 and
                        real_index_value < array_length and
                        array_state.array[real_index_value]
                    ):
                        array_index_set: set = array_state.array[real_index_value]
                        for element_symbol_index in array_index_set:
                            current_round_state_collection.add(element_symbol_index)

                if len(current_round_state_collection) == 0:
                    self.make_state_index_tangping_and_ensure_not_empty(each_array_state_index, status, stmt_id, stmt)
                    current_round_state_collection.update(array_state.tangping_elements)
                defined_states.update(current_round_state_collection)

        if defined_states:
            defined_symbol.states = defined_states
        elif self.sfg:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(array_symbol_index),
                self.make_symbol_sfg_node(defined_symbol_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(index_symbol_index),
                self.make_symbol_sfg_node(defined_symbol_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )
        return P2ResultFlag()

    def array_write_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        array_index = status.used_symbols[0]
        index_index = status.used_symbols[1]
        source_index = status.used_symbols[2]

        array_states = self.read_used_states(array_index, in_states)
        index_states = self.read_used_states(index_index, in_states)
        source_states = self.read_used_states(source_index, in_states)

        defined_symbol_index = status.defined_symbol
        defined_array_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_array_symbol, Symbol):
            return P2ResultFlag()

        defined_states = set()
        index_values = set()
        for index_state_index in index_states:
            index_state = self.frame.symbol_state_space[index_state_index]
            if not isinstance(index_state, State):
                continue

            this_value = index_state.value
            if (
                this_value is not None
                and not isinstance(this_value, bool)
                and len(str(this_value)) > 0
                and re.match(r'^-?\d+$', str(this_value))
            ):
                index_values.add(int(this_value))
            else:
                index_values = set()
                break

        if len(index_values) == 0:
            # collect all states in array
            defined_states = set()
            for each_array_state_index in array_states:
                array_state = self.frame.symbol_state_space[each_array_state_index]
                if not isinstance(array_state, State):
                    continue
                if array_state.tangping_flag and source_states.issubset(array_state.tangping_elements):
                    defined_states.add(each_array_state_index)
                    continue
                new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, each_array_state_index, stmt, array_override=array_state.array)
                new_array_state: State = self.frame.symbol_state_space[new_array_state_index]

                self.make_state_tangping(new_array_state)
                new_array_state.tangping_elements.update(source_states)
                new_array_state.tangping_elements = self.widen_state_indexes(
                    new_array_state.tangping_elements, config.MAX_TANGPING_ELEMENTS, stmt_id, stmt, status
                )
                defined_states.add(new_array_state_index)
        else:
            for array_state_index in array_states:
                array_state = self.frame.symbol_state_space[array_state_index]
                if not isinstance(array_state, State):
                    continue

                tangping_flag = array_state.tangping_flag
                tmp_array = []
                if not tangping_flag:
                    tmp_array = array_state.array.copy()
                    for each_index_value in index_values:
                        array_length = len(tmp_array)
                        if each_index_value < 0:
                            each_index_value = array_length + each_index_value

                        if each_index_value < 0:
                            tangping_flag = True
                            break

                        # Only copy a slot that this write changes.  A shallow
                        # list copy otherwise shares its sets with historical
                        # states and mutates them in place.
                        if each_index_value < len(tmp_array):
                            old_slot = tmp_array[each_index_value]
                            if old_slot is not None:
                                tmp_array[each_index_value] = set(old_slot)

                        # 数组下标越界，将数组扩展
                        if not util.add_to_list_with_default_set(
                            tmp_array, each_index_value, source_states, max_len=config.MAX_ARRAY_LEN
                        ):
                            tangping_flag = True

                if tangping_flag or self.is_non_regular_array_empty(array_state):
                    if array_state.tangping_flag and source_states.issubset(array_state.tangping_elements):
                        defined_states.add(array_state_index)
                        continue
                    new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_index, stmt, array_override=array_state.array)
                    new_array_state: State = self.frame.symbol_state_space[new_array_state_index]

                    self.make_state_tangping(new_array_state)
                    new_array_state.tangping_elements.update(source_states)
                    new_array_state.tangping_elements = self.widen_state_indexes(
                        new_array_state.tangping_elements, config.MAX_TANGPING_ELEMENTS, stmt_id, stmt, status
                    )
                    if self.sfg:
                        for source_state in source_states:
                            self.sfg.add_edge(
                                self.make_state_sfg_node(new_array_state_index),
                                self.make_state_sfg_node(source_state),
                                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.STATE_INCLUSION, name=stmt.operation)
                            )
                    defined_states.add(new_array_state_index)

                elif tmp_array != array_state.array:
                    new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_index, stmt, array_override=tmp_array)
                    new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
                    defined_states.add(new_array_state_index)
                else:
                    defined_states.add(array_state_index)

        defined_array_symbol.states = defined_states

        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND and len(defined_states) == 0:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(source_index),
                self.make_symbol_sfg_node(array_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )

        return P2ResultFlag()

    def array_insert_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        array_index = status.used_symbols[0]
        source_index = status.used_symbols[1]
        index_index = status.used_symbols[2]

        array_states = self.read_used_states(array_index, in_states)
        source_states = self.read_used_states(source_index, in_states)
        index_states = self.read_used_states(index_index, in_states)

        defined_array_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(defined_array_symbol, Symbol):
            return P2ResultFlag()

        defined_symbol_states = set()

        for array_state_index in array_states:
            array_state = self.frame.symbol_state_space[array_state_index]
            if not (array_state and isinstance(array_state, State)):
                continue

            tmp_array = None

            tangping_flag = array_state.tangping_flag
            if not tangping_flag:
                tmp_array = array_state.array.copy()
                for index_state_index in index_states:
                    index_state = self.frame.symbol_state_space[index_state_index]
                    if not (index_state and isinstance(index_state, State)):
                        continue
                    index_value = index_state.value
                    parsed_idx = util.str_to_int(index_value) if not isinstance(index_value, bool) else None

                    if parsed_idx is not None and -config.MAX_ARRAY_LEN <= parsed_idx < config.MAX_ARRAY_LEN:
                        index_value = parsed_idx
                        array_length = len(tmp_array)

                        if index_value >= 0:
                            real_index_value = index_value
                        else:
                            real_index_value = max(0, array_length + index_value)

                        if real_index_value >= array_length:
                            tmp_array.extend([set() for _ in range(real_index_value - array_length)])

                        tmp_array.insert(real_index_value, set(source_states))

                    # 下标值非法或超限，将数组变成崩溃状态
                    else:
                        tangping_flag = True
                        break

            if tangping_flag:
                new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_index, stmt, array_override=array_state.array)
                new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
                self.make_state_tangping(new_array_state)
                new_array_state.tangping_elements.update(source_states)
                defined_symbol_states.add(new_array_state_index)

            elif tmp_array != array_state.array:
                new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_index, stmt, array_override=tmp_array)
                new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
                defined_symbol_states.add(new_array_state_index)

        defined_array_symbol.states = defined_symbol_states
        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(source_index),
                self.make_symbol_sfg_node(array_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )
        return P2ResultFlag()

    def array_append_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        used_array_index = status.used_symbols[0]
        used_array_states: set = self.read_used_states(used_array_index, in_states)

        source_index = status.used_symbols[1]
        source_states: set = self.read_used_states(source_index, in_states)

        defined_array_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(defined_array_symbol, Symbol):
            return P2ResultFlag()

        defined_symbol_states = set()

        for array_state_index in used_array_states:
            array_state = self.frame.symbol_state_space[array_state_index]
            if not (array_state and isinstance(array_state, State)):
                continue

            new_target_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_index, stmt, array_override=array_state.array if array_state.tangping_flag else None)
            new_target_state: State = self.frame.symbol_state_space[new_target_state_index]
            if array_state.tangping_flag or len(new_target_state.array) >= config.MAX_ARRAY_LEN:
                if not new_target_state.tangping_flag:
                    self.make_state_tangping(new_target_state)
                new_target_state.tangping_elements.update(source_states)
                new_target_state.tangping_elements = self._cap_tangping_elements(new_target_state.tangping_elements)
            else:
                new_target_state.array.append(set(source_states))
            defined_symbol_states.add(new_target_state_index)

        defined_array_symbol.states = defined_symbol_states
        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(source_index),
                self.make_symbol_sfg_node(used_array_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )

        return P2ResultFlag()

    def array_extend_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        used_array_index = status.used_symbols[0]
        used_array = self.frame.symbol_state_space[used_array_index]
        used_array_states: set = self.read_used_states(used_array_index, in_states)

        source_index = status.used_symbols[1]
        source_states: set = self.read_used_states(source_index, in_states)

        defined_array_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(defined_array_symbol, Symbol):
            return P2ResultFlag()

        defined_symbol_states = set()

        array_state_to_extend: list[set] = []
        extend_tangping = False
        extend_tangping_elements = set()
        for source_state_index in source_states:
            source_state = self.frame.symbol_state_space[source_state_index]
            if not (source_state and isinstance(source_state, State)):
                continue
            if source_state.tangping_flag or source_state.tangping_elements:
                extend_tangping = True
                extend_tangping_elements.update(source_state.tangping_elements)
            tmp_array = source_state.array
            for index in range(len(tmp_array)):
                util.add_to_list_with_default_set(array_state_to_extend, index, tmp_array[index], max_len=config.MAX_ARRAY_LEN)

        for target_state_index in used_array_states:
            target_state = self.frame.symbol_state_space[target_state_index]
            if not (target_state and isinstance(target_state, State)):
                continue

            if array_state_to_extend or extend_tangping:
                new_target_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, target_state_index, stmt)
                new_target_state: State = self.frame.symbol_state_space[new_target_state_index]
                if extend_tangping and not new_target_state.tangping_flag:
                    self.make_state_tangping(new_target_state)
                if new_target_state.tangping_flag:
                    new_target_state.tangping_elements.update(extend_tangping_elements)
                    for element in array_state_to_extend:
                        new_target_state.tangping_elements.update(element)
                    new_target_state.tangping_elements = self._cap_tangping_elements(new_target_state.tangping_elements)
                else:
                    if len(new_target_state.array) + len(array_state_to_extend) > config.MAX_ARRAY_LEN:
                        self.make_state_tangping(new_target_state)
                        for element in array_state_to_extend:
                            new_target_state.tangping_elements.update(element)
                        new_target_state.tangping_elements = self._cap_tangping_elements(new_target_state.tangping_elements)
                    else:
                        new_target_state.array.extend(s.copy() for s in array_state_to_extend)
                defined_symbol_states.add(new_target_state_index)
            else:
                new_target_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, target_state_index, stmt)
                defined_symbol_states.add(new_target_state_index)

        defined_array_symbol.states = defined_symbol_states
        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(source_index),
                self.make_symbol_sfg_node(used_array_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )
        return P2ResultFlag()

    def record_extend_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        receiver_state_index = status.used_symbols[0]
        receiver_symbol = self.frame.symbol_state_space[receiver_state_index]
        receiver_states = self.read_used_states(receiver_state_index, in_states)

        source_index = status.used_symbols[1]
        source = self.frame.symbol_state_space[source_index]
        source_states = self.read_used_states(source_index, in_states)

        defined_symbol = self.frame.symbol_state_space[status.defined_symbol]  # copy on write
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()
        if not source_states:
            defined_symbol.states = set(receiver_states)
            return P2ResultFlag()

        for each_receiver_state_index in receiver_states:
            each_receiver_state = self.frame.symbol_state_space[each_receiver_state_index]
            if not isinstance(each_receiver_state, State):
                continue

            for source_state_index in source_states:
                each_source_state = self.frame.symbol_state_space[source_state_index]
                if not isinstance(each_source_state, State):
                    continue
                if each_source_state.tangping_flag:
                    new_receiver_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, each_receiver_state_index, stmt)
                    new_receiver_state: State = self.frame.symbol_state_space[new_receiver_state_index]
                    if not each_receiver_state.tangping_flag:
                        self.make_state_tangping(new_receiver_state)
                    new_receiver_state.tangping_elements.update(each_source_state.tangping_elements)
                    defined_symbol.states.add(new_receiver_state_index)
                    continue

                if each_receiver_state.tangping_flag:
                    new_receiver_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, each_receiver_state_index, stmt)
                    new_receiver_state: State = self.frame.symbol_state_space[new_receiver_state_index]
                    for each_field_set in each_source_state.fields.values():
                        new_receiver_state.tangping_elements.update(each_field_set)
                    defined_symbol.states.add(new_receiver_state_index)
                    continue

                new_receiver_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, each_receiver_state_index, stmt)
                new_receiver_state: State = self.frame.symbol_state_space[new_receiver_state_index]
                for each_field in each_source_state.fields:
                    util.add_to_dict_with_default_set(new_receiver_state.fields, each_field,
                                                      each_source_state.fields[each_field])
                    new_receiver_state.fields[each_field] = self.widen_state_indexes(
                        new_receiver_state.fields[each_field], config.MAX_FIELD_STATES, stmt_id, stmt, status
                    )
                defined_symbol.states.add(new_receiver_state_index)

        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(source_index),
                self.make_symbol_sfg_node(receiver_state_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )
        return P2ResultFlag()

    @staticmethod
    def _parse_nonneg_int(value):
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value if value >= 0 else None
        if isinstance(value, str) and value.isdigit():
            return int(value)
        return None

    def slice_write_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        start_set = set()
        end_set = set()
        step_set = set()
        source_states_set = set()

        array_symbol_index = status.used_symbols[0]
        source_symbol_index = status.used_symbols[1]
        start_symbol_index = status.used_symbols[2]
        end_symbol_index = status.used_symbols[3]
        step_symbol_index = status.used_symbols[4]

        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(source_symbol_index),
                self.make_symbol_sfg_node(array_symbol_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )

        used_array_symbol = self.frame.symbol_state_space[array_symbol_index]
        used_source_symbol = self.frame.symbol_state_space[source_symbol_index]
        used_start_symbol = self.frame.symbol_state_space[start_symbol_index]
        used_end_symbol = self.frame.symbol_state_space[end_symbol_index]
        used_step_symbol = self.frame.symbol_state_space[step_symbol_index]

        array_state_indexes = self.read_used_states(array_symbol_index, in_states)
        source_state_indexes = self.read_used_states(source_symbol_index, in_states)
        start_state_indexes = self.read_used_states(start_symbol_index, in_states) if used_start_symbol else [-1]
        end_state_indexes = self.read_used_states(end_symbol_index, in_states) if used_end_symbol else [-1]
        step_state_indexes = self.read_used_states(step_symbol_index, in_states) if used_step_symbol else [-1]

        defined_array_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(defined_array_symbol, Symbol):
            return P2ResultFlag()

        defined_symbol_states = set()

        for source_state_index in source_state_indexes:
            source_state = self.frame.symbol_state_space[source_state_index]
            if not isinstance(source_state, State):
                continue
            if source_state.value:
                source_states_set.add(source_state_index)
            elif source_state.array:
                for array_content in source_state.array:
                    source_states_set.update(array_content)

        if not source_states_set:
            return P2ResultFlag()

        for each_array_state_index in array_state_indexes:
            array_state = self.frame.symbol_state_space[each_array_state_index]
            if not isinstance(array_state, State):
                continue

            tmp_array = set()
            tangping_flag = array_state.tangping_flag
            if not tangping_flag:
                tmp_array = array_state.array.copy()
                for start_state_index in start_state_indexes:
                    start_state = self.frame.symbol_state_space[start_state_index]
                    if used_start_symbol and (not isinstance(start_state, State) or start_state.state_type == STATE_TYPE_KIND.ANYTHING):
                        tangping_flag = True
                        break

                    for end_state_index in end_state_indexes:
                        end_state = self.frame.symbol_state_space[end_state_index]
                        if used_end_symbol and (not isinstance(end_state, State) or end_state.state_type == STATE_TYPE_KIND.ANYTHING):
                            tangping_flag = True
                            break

                        for step_state_index in step_state_indexes:
                            step_state = self.frame.symbol_state_space[step_state_index]
                            if used_step_symbol and (not isinstance(step_state, State) or step_state.state_type == STATE_TYPE_KIND.ANYTHING):
                                tangping_flag = True
                                break

                            array_length = len(array_state.array)
                            if not used_start_symbol:
                                start_value = str(0)
                            else:
                                start_value = start_state.value

                            if not used_end_symbol:
                                end_value = str(array_length)
                            else:
                                end_value = end_state.value

                            if not used_step_symbol:
                                step_value = str(1)
                            else:
                                step_value = step_state.value

                            start_value = self._parse_nonneg_int(start_value)
                            end_value = self._parse_nonneg_int(end_value)
                            step_value = self._parse_nonneg_int(step_value)
                            if start_value is not None and end_value is not None and step_value is not None and step_value != 0:
                                try:
                                    tmp_array[start_value:end_value:step_value] = [{idx} for idx in source_states_set]
                                except ValueError:
                                    tangping_flag = True
                                    break
                            else:
                                tangping_flag = True
                                break
                            if tangping_flag:
                                break
                        if tangping_flag:
                            break
                    if tangping_flag:
                        break

            if tangping_flag:
                new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, each_array_state_index, stmt, array_override=array_state.array)
                new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
                self.make_state_tangping(new_array_state)
                new_array_state.tangping_elements.update(source_state_indexes)
                new_array_state.tangping_elements = self._cap_tangping_elements(new_array_state.tangping_elements)
                defined_symbol_states.add(new_array_state_index)

            elif len(tmp_array) > 0 and tmp_array != array_state.array:
                new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, each_array_state_index, stmt)
                new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
                new_array_state.array = tmp_array
                defined_symbol_states.add(new_array_state_index)

        defined_array_symbol.states = defined_symbol_states
        return P2ResultFlag()

    def slice_read_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_states = set()
        start_set = set()
        end_set = set()
        step_set = set()
        new_array_symbol = None
        new_array_symbol_index = None

        array_symbol_index = status.used_symbols[0]
        start_symbol_index = status.used_symbols[1]
        end_symbol_index = status.used_symbols[2]
        step_symbol_index = status.used_symbols[3]

        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(array_symbol_index),
                self.make_symbol_sfg_node(status.defined_symbol),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )

        used_array_symbol = self.frame.symbol_state_space[array_symbol_index]
        if not isinstance(used_array_symbol, Symbol):  # TODO 暂时不处理<string>[1:3]
            return P2ResultFlag()
        used_start_symbol = self.frame.symbol_state_space[start_symbol_index]
        used_end_symbol = self.frame.symbol_state_space[end_symbol_index]
        used_step_symbol = self.frame.symbol_state_space[step_symbol_index]

        array_state_indexes = self.read_used_states(array_symbol_index, in_states)
        start_state_indexes = self.read_used_states(start_symbol_index, in_states) if used_start_symbol else [-1]
        end_state_indexes = self.read_used_states(end_symbol_index, in_states) if used_end_symbol else [-1]
        step_state_indexes = self.read_used_states(step_symbol_index, in_states) if used_step_symbol else [-1]

        target_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(target_symbol, Symbol):
            return P2ResultFlag()

        for each_array_state_index in array_state_indexes:
            array_state = self.frame.symbol_state_space[each_array_state_index]
            if not isinstance(array_state, State):
                continue

            if array_state.tangping_flag:
                defined_states.update(array_state.tangping_elements)
                continue

            tmp_array: list = []

            tangping_flag = True
            for start_state_index in start_state_indexes:
                start_state = self.frame.symbol_state_space[start_state_index]
                if used_start_symbol and (not isinstance(start_state, State) or start_state.state_type == STATE_TYPE_KIND.ANYTHING):
                    break

                for end_state_index in end_state_indexes:
                    end_state = self.frame.symbol_state_space[end_state_index]
                    if used_end_symbol and (not isinstance(end_state, State) or end_state.state_type == STATE_TYPE_KIND.ANYTHING):
                        break

                    for step_state_index in step_state_indexes:
                        step_state = self.frame.symbol_state_space[step_state_index]
                        if used_step_symbol and (not isinstance(step_state, State) or step_state.state_type == STATE_TYPE_KIND.ANYTHING):
                            break

                        array_length = len(array_state.array)
                        if not used_start_symbol:
                            start_value = str(0)
                        else:
                            start_value = start_state.value

                        if not used_end_symbol:
                            end_value = str(array_length)
                        else:
                            end_value = end_state.value

                        if not used_step_symbol:
                            step_value = str(1)
                        else:
                            step_value = step_state.value

                        start_value = self._parse_nonneg_int(start_value)
                        end_value = self._parse_nonneg_int(end_value)
                        step_value = self._parse_nonneg_int(step_value)
                        if start_value is not None and end_value is not None and step_value is not None and step_value != 0:
                            if (
                                start_value < end_value <= array_length and
                                array_state.array[start_value:end_value:step_value]
                            ):
                                tmp_array = array_state.array[start_value:end_value:step_value]
                                defined_state_index = self.create_state_and_add_space(
                                    status=status,
                                    stmt_id=stmt_id,
                                    source_symbol_id=target_symbol.symbol_id,
                                    data_type=LIAN_INTERNAL.ARRAY,
                                    access_path=[AccessPoint()]
                                )
                                self.update_access_path_state_id(defined_state_index)
                                defined_state: State = self.frame.symbol_state_space[defined_state_index]
                                defined_state.array = tmp_array

                                defined_states.add(defined_state_index)
                                tangping_flag = False
                            else:
                                break

                        if tangping_flag:
                            break
                    if tangping_flag:
                        break
                if tangping_flag:
                    break

            if not tangping_flag:
                continue

            # tangping
            if util.is_empty(new_array_symbol_index):
                new_array_symbol: Symbol = used_array_symbol

            # new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, each_array_state_index, stmt)
            new_array_state_index = each_array_state_index
            new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
            new_path: list = array_state.access_path.copy()
            new_path.append(AccessPoint(
                kind=ACCESS_POINT_KIND.FIELD_ELEMENT,
                key=util.read_stmt_field(target_symbol.name)
            ))
            source_index = self.create_state_and_add_space(
                status,
                stmt_id,
                source_symbol_id=array_state.source_symbol_id,
                source_state_id=array_state.source_state_id,
                state_type=STATE_TYPE_KIND.ANYTHING,
                access_path=new_path
            )
            self.update_access_path_state_id(source_index)

            self.make_state_tangping(new_array_state)
            new_array_state.tangping_elements.add(source_index)
            defined_states.update(new_array_state.tangping_elements)
            new_array_symbol.states.discard(each_array_state_index)
            new_array_symbol.states.add(new_array_state_index)

        target_symbol.states = defined_states

        return P2ResultFlag()

    def change_field_read_receiver_state(
        self, stmt_id, stmt, status, receiver_symbol_index, receiver_state_index, receiver_state,
        field_name, defined_states, is_tangping=False
    ):
        if receiver_state.tangping_elements:
            defined_states.update(receiver_state.tangping_elements)
            return

        receiver_symbol = self.frame.symbol_state_space[receiver_symbol_index]
        # new_receiver_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, receiver_state_index, stmt)

        if (not field_name) or is_tangping:
            # self.make_state_tangping(new_receiver_state)
            self.make_state_index_tangping_and_ensure_not_empty(receiver_state_index, status, stmt_id, stmt)

        if receiver_state.tangping_elements:
            defined_states.update(receiver_state.tangping_elements)

        elif defined_states:
            if receiver_state.tangping_flag:
                receiver_state.tangping_elements.update(defined_states)
            else:
                receiver_state.fields[field_name] = set(defined_states)

        else:
            # if receiver_symbol.name.startswith(LIAN_INTERNAL.VARIABLE_DECL_PREF):
            source_index = self.create_state_and_add_space(
                status, stmt_id=stmt_id,
                source_symbol_id=receiver_state.source_symbol_id,
                source_state_id=receiver_state.source_state_id,
                state_type=STATE_TYPE_KIND.ANYTHING,
                access_path=self.copy_and_extend_access_path(
                    original_access_path=receiver_state.access_path,
                    access_point=AccessPoint(
                        kind=ACCESS_POINT_KIND.FIELD_ELEMENT,
                        key=field_name
                    )
                ),
                parent_state=receiver_state,
                parent_state_index=receiver_state_index,
                edge_name=field_name,
            )
            # else:
            # source_index = self.create_state_and_add_space(
            #     status, stmt_id=stmt_id,
            #     source_symbol_id=receiver_state.source_symbol_id,
            #     source_state_id=receiver_state.source_state_id,
            #     state_type=STATE_TYPE_KIND.ANYTHING,
            #     access_path=[AccessPoint(
            #         kind=ACCESS_POINT_KIND.TOP_LEVEL,
            #         key=receiver_symbol.name
            #     ),
            #         AccessPoint(
            #             kind=ACCESS_POINT_KIND.FIELD_ELEMENT,
            #             key=field_name
            #         )],
            #     parent_state=receiver_state,
            #     parent_state_index=receiver_state_index,
            #     edge_name=field_name,
            # )
            self.update_access_path_state_id(source_index)

            if receiver_state.tangping_flag:
                receiver_state.tangping_elements.add(source_index)
            else:
                receiver_state.fields[field_name] = {source_index}

            defined_states.add(source_index)

        receiver_symbol.states.discard(receiver_state_index)
        receiver_symbol.states.add(receiver_state_index)

    def field_read_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        space = self.frame.symbol_state_space
        space_list = space.space
        receiver_symbol_index = status.used_symbols[0]
        field_index = status.used_symbols[1]
        receiver_symbol: Symbol = space_list[receiver_symbol_index] if (type(receiver_symbol_index) is int and 0 <= receiver_symbol_index < len(space_list)) else space[receiver_symbol_index]
        field_symbol: Symbol = space_list[field_index] if (type(field_index) is int and 0 <= field_index < len(space_list)) else space[field_index]
        if not isinstance(receiver_symbol, Symbol):  # TODO: 暂时未处理<string>.format的形式
            return
        receiver_states = self.read_used_states(receiver_symbol_index, in_states)
        field_states = self.read_used_states(field_index, in_states)
        defined_symbol_index = status.defined_symbol
        defined_symbol = space_list[defined_symbol_index] if (type(defined_symbol_index) is int and 0 <= defined_symbol_index < len(space_list)) else space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        defined_states = set()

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
                    "defined_states": defined_states
                }
            )
            app_return = self.event_manager.notify(event)
            if er.should_block_event_requester(app_return):
                defined_symbol.states = getattr(event.out_data, "defined_states", defined_states)
                return P2ResultFlag()
        # else:
        # receiver_states = event.out_data.receiver_states

        for receiver_state_index in receiver_states:
            each_defined_states = set()
            each_receiver_state = space_list[receiver_state_index] if (type(receiver_state_index) is int and 0 <= receiver_state_index < len(space_list)) else space[receiver_state_index]
            if not isinstance(each_receiver_state, State):
                continue
            if isinstance(receiver_symbol, Symbol):
                self.tag_key_state_flag(stmt_id, receiver_symbol.symbol_id, receiver_state_index)
            for each_field_state_index in field_states:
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
                        field_name, each_defined_states, is_tangping=True
                    )
                    continue

                elif field_name in each_receiver_state.fields:
                    index_set = each_receiver_state.fields.get(field_name, set())
                    each_defined_states.update(index_set)
                    continue

                elif self.is_state_a_unit(each_receiver_state):
                    import_symbols = self.loader.get_unit_export_symbols(each_receiver_state.value)

                    if import_symbols and field_name in import_symbols:
                        import_symbol = import_symbols[field_name]
                        if import_symbol.symbol_type == LIAN_SYMBOL_KIND.METHOD_KIND:
                            data_type = LIAN_INTERNAL.METHOD_DECL
                        elif import_symbol.symbol_type == LIAN_SYMBOL_KIND.CLASS_KIND:
                            data_type = LIAN_INTERNAL.CLASS_DECL
                        else:
                            data_type = LIAN_INTERNAL.UNIT

                        state_index = self.create_state_and_add_space(
                            status, stmt_id=stmt_id,
                            source_symbol_id=import_symbol.symbol_id,
                            source_state_id=each_receiver_state.source_state_id,
                            data_type=data_type,
                            value=import_symbol.symbol_id,
                            # access_path = self.copy_and_extend_access_path(
                            #     each_receiver_state.access_path,
                            #     AccessPoint(
                            #         key=import_symbol.symbol_name,
                            #     )
                            # )
                            access_path=[AccessPoint(key=import_symbol.symbol_name)]
                        )
                        self.update_access_path_state_id(state_index)
                        each_defined_states.add(state_index)

                elif self.is_state_a_class_decl(each_receiver_state):
                    first_found_class_id = -1  # 记录从下往上找到该方法的第一个class_id。最后只返回该class中所有的同名方法，不继续向上找。
                    class_id_val = each_receiver_state.value
                    if isinstance(class_id_val, str) and class_id_val.lstrip("-").isdigit():
                        class_id_val = int(class_id_val)
                    class_methods = self.loader.get_methods_in_class(class_id_val)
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
                                    # access_path=[AccessPoint(key=method.name)]
                                    access_path = self.copy_and_extend_access_path(
                                        each_receiver_state.access_path,
                                        AccessPoint(
                                            key=method.name,
                                        )
                                    )
                                )
                                self.update_access_path_state_id(state_index)
                                each_defined_states.add(state_index)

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
                    field_name, each_defined_states, is_tangping=False
                )
            defined_states |= each_defined_states

        defined_symbol.states = defined_states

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
                    "defined_states": defined_states
                }
            )
            self.event_manager.notify(event)

        return P2ResultFlag()

    def field_write_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):

        def tangping():
            if receiver_state.tangping_flag and source_states.issubset(receiver_state.tangping_elements):
                defined_symbol_states.add(receiver_state_index)
                return receiver_state
            new_receiver_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, receiver_state_index, stmt)
            new_receiver_state: State = self.frame.symbol_state_space[new_receiver_state_index]
            self.make_state_tangping(new_receiver_state)
            new_receiver_state.tangping_elements.update(source_states)
            new_receiver_state.tangping_elements = self.widen_state_indexes(
                new_receiver_state.tangping_elements, config.MAX_TANGPING_ELEMENTS, stmt_id, stmt, status
            )
            status.defined_states.discard(receiver_state_index)
            defined_symbol_states.discard(receiver_state_index)
            defined_symbol_states.add(new_receiver_state_index)
            return new_receiver_state

        receiver_index = status.used_symbols[0]
        field_index = status.used_symbols[1]
        source_index = status.used_symbols[2]
        source_symbol = self.frame.symbol_state_space[source_index]
        if source_symbol and isinstance(source_symbol, Symbol):
            if source_symbol.name.startswith(LIAN_INTERNAL.METHOD_DECL_PREF):
                is_anonymous = True

        receiver_states = self.read_used_states(receiver_index, in_states)
        field_states = self.read_used_states(field_index, in_states)
        source_states = self.read_used_states(source_index, in_states)
        receiver_symbol: Symbol = self.frame.symbol_state_space[receiver_index]
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        if len(receiver_states) == 0 or len(source_states) == 0 or len(field_states) == 0:
            if receiver_states:
                defined_symbol.states = set(receiver_states)
            if self.sfg and len(source_states) == 0:
                self.sfg.add_edge(
                    self.make_used_symbol_sfg_node(source_index),
                    self.make_symbol_sfg_node(receiver_index),
                    self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
                )
            return P2ResultFlag()

        defined_symbol_states = set()

        for receiver_state_index in receiver_states:
            receiver_state = self.frame.symbol_state_space[receiver_state_index]
            if not (receiver_state and isinstance(receiver_state, State)):
                continue

            if receiver_state.tangping_flag:
                tangping()
                continue

            # TODO: Here we need to leverage type system to filter out false positives
            for each_field_index in field_states:
                each_field_state = self.frame.symbol_state_space[each_field_index]
                if not (each_field_state and isinstance(each_field_state, State)):
                    continue

                if len(str(each_field_state.value)) == 0 or each_field_state.state_type == STATE_TYPE_KIND.ANYTHING:
                    tangping()
                    continue

                field_key = str(each_field_state.value)
                if field_key not in receiver_state.fields and len(receiver_state.fields) >= config.MAX_STATE_FIELDS:
                    tangping()
                    continue
                new_receiver_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, receiver_state_index, stmt)
                new_receiver_state: State = self.frame.symbol_state_space[new_receiver_state_index]

                for each_source_state_index in source_states:
                    each_source_state = self.frame.symbol_state_space[each_source_state_index]
                    if not (each_source_state and isinstance(each_source_state, State)):
                        continue

                    self.update_access_path_state_id(each_source_state_index)
                    if self.sfg:
                        self.sfg.add_edge(
                            self.make_state_sfg_node_with_no_context(new_receiver_state_index),
                            self.make_state_sfg_node_with_no_context(each_source_state_index),
                            self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.STATE_INCLUSION, name=each_field_state.value)
                        )

                new_receiver_state.fields[field_key] = set(self.widen_state_indexes(
                    source_states, config.MAX_FIELD_STATES, stmt_id, stmt, status
                ))
                defined_symbol_states.add(new_receiver_state_index)

        defined_symbol.states = defined_symbol_states
        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_FIELD_WRITE_AFTER,
                {
                    "resolver": self.resolver,
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "receiver_states": receiver_states,
                    "receiver_symbol": receiver_symbol,
                    "frame": self.frame,
                    "field_states": field_states,
                    "source_states": source_states,
                    "in_states": in_states,
                    "defined_symbol": defined_symbol,
                    "state_analysis": self,
                    "defined_states": defined_symbol_states
                }
            )
            self.event_manager.notify(event)

        return P2ResultFlag()

    def field_addr_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        # data_type_index = status.used_symbols[0]
        # name_index = status.used_symbols[1]
        # data_type = self.frame.symbol_state_space[data_type_index]
        # name = self.frame.symbol_state_space[name_index]
        # data_type_states = self.read_used_states(data_type_index, in_states)
        # name_states = self.read_used_states(name_index, in_states)

        # defined_symbol_index = status.defined_symbol
        # defined_symbol: Symbol = self.frame.symbol_state_space[defined_symbol_index]
        # defined_symbol.states = {
        #     self.create_state_and_add_space(
        #         status, stmt_id,
        #         source_symbol_id=defined_symbol.symbol_id,
        #         data_type=LianInternal.U32
        #     )
        # }
        return P2ResultFlag()
