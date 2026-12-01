#!/usr/bin/env python3

import re

from lian.config import config
from lian.config.constants import LIAN_INTERNAL, SFG_EDGE_KIND, STATE_TYPE_KIND
from lian.util import util
from lian.common_structs import P2ResultFlag, State, StmtStatus, Symbol


class ArrayStmtsMixin:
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

        for field_state_id in field_states:
            field_state = self.frame.symbol_state_space[field_state_id]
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

    def is_state_array_empty(self, state: State):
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

        for index_state_id in index_state_indexes:
            index_state = self.frame.symbol_state_space[index_state_id]
            if not isinstance(index_state, State):
                continue

            this_value = index_state.value
            if this_value and len(str(this_value)) > 0 and re.match(r'^-?\d+$', (str(this_value))):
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
                if self.is_state_array_empty(array_state):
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
        else:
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
        for index_state_id in index_states:
            index_state = self.frame.symbol_state_space[index_state_id]
            if not isinstance(index_state, State):
                continue

            this_value = index_state.value
            if this_value and  re.match(r'^-?\d+$', (str(this_value))) and this_value != '':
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
                if array_state.tangping_flag and (
                    source_states.issubset(array_state.tangping_elements)
                    or len(array_state.tangping_elements) >= config.MAX_TANGPING_ELEMENTS
                ):
                    defined_states.add(each_array_state_index)
                    continue
                new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, each_array_state_index, stmt, array_override=array_state.array)
                new_array_state: State = self.frame.symbol_state_space[new_array_state_index]

                self.make_state_tangping(new_array_state)
                new_array_state.tangping_elements.update(source_states)
                new_array_state.tangping_elements = self._cap_tangping_elements(new_array_state.tangping_elements)
                defined_states.add(new_array_state_index)
        else:
            for array_state_id in array_states:
                array_state = self.frame.symbol_state_space[array_state_id]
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

                if tangping_flag or self.is_state_array_empty(array_state):
                    if array_state.tangping_flag and (
                        source_states.issubset(array_state.tangping_elements)
                        or len(array_state.tangping_elements) >= config.MAX_TANGPING_ELEMENTS
                    ):
                        defined_states.add(array_state_id)
                        continue
                    new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_id, stmt, array_override=array_state.array)
                    new_array_state: State = self.frame.symbol_state_space[new_array_state_index]

                    self.make_state_tangping(new_array_state)
                    new_array_state.tangping_elements.update(source_states)
                    new_array_state.tangping_elements = self._cap_tangping_elements(new_array_state.tangping_elements)
                    for source_state in source_states:
                        self.sfg.add_edge(
                            self.make_state_sfg_node(new_array_state_index),
                            self.make_state_sfg_node(source_state),
                            self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.STATE_INCLUSION, name=stmt.operation)
                        )
                    defined_states.add(new_array_state_index)

                elif tmp_array != array_state.array:
                    new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_id, stmt, array_override=tmp_array)
                    new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
                    defined_states.add(new_array_state_index)

        defined_array_symbol.states = defined_states

        if self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND and len(defined_states) == 0:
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

        for array_state_id in array_states:
            array_state = self.frame.symbol_state_space[array_state_id]
            if not (array_state and isinstance(array_state, State)):
                continue

            tmp_array = None

            tangping_flag = array_state.tangping_flag
            if not tangping_flag:
                tmp_array = array_state.array.copy()
                for index_state_id in index_states:
                    index_state = self.frame.symbol_state_space[index_state_id]
                    if not (index_state and isinstance(index_state, State)):
                        continue
                    index_value = index_state.value

                    if index_value.isdigit():
                        index_value = int(index_value)
                        array_length = len(tmp_array)

                        # 处理下标是负数时的情况
                        if index_value >= 0:
                            real_index_value = index_value
                        else:
                            real_index_value = array_length + index_value

                        # 数组下标越界，将数组扩展
                        if real_index_value >= array_length:
                            tmp_array.extend([set() for _ in range(real_index_value + 1 - array_length)])

                        tmp_array.insert(real_index_value, source_states)

                    # 下标值非法，将数组变成崩溃状态
                    else:
                        tangping_flag = True
                        break

            if tangping_flag:
                new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_id, stmt, array_override=array_state.array)
                new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
                self.make_state_tangping(new_array_state)
                new_array_state.tangping_elements.update(source_states)
                defined_symbol_states.add(new_array_state_index)

            elif tmp_array != array_state.array:
                new_array_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, array_state_id, stmt, array_override=tmp_array)
                new_array_state: State = self.frame.symbol_state_space[new_array_state_index]
                defined_symbol_states.add(new_array_state_index)

        defined_array_symbol.states = defined_symbol_states
        if self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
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
            if array_state.tangping_flag:
                new_target_state.tangping_elements.update(source_states)
            else:
                new_target_state.array.append(source_states)
            defined_symbol_states.add(new_target_state_index)

        defined_array_symbol.states = defined_symbol_states
        if self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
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
        source_array = self.frame.symbol_state_space[used_array_index]
        source_states: set = self.read_used_states(source_index, in_states)

        defined_array_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(defined_array_symbol, Symbol):
            return P2ResultFlag()

        defined_symbol_states = set()

        array_state_to_extend: list[set] = []
        for target_state_index in used_array_states:
            target_state = self.frame.symbol_state_space[target_state_index]
            if not (target_state and isinstance(target_state, State)):
                continue

            for source_state_index in source_states:
                source_state = self.frame.symbol_state_space[source_state_index]
                if not (source_state and isinstance(source_state, State)):
                    continue

                tmp_array = source_state.array
                for index in range(len(tmp_array)):
                    array_length = len(array_state_to_extend)
                    util.add_to_list_with_default_set(array_state_to_extend, index, tmp_array[index])

            if array_state_to_extend:
                new_target_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, target_state_index, stmt)
                new_target_state: State = self.frame.symbol_state_space[new_target_state_index]
                if new_target_state.tangping_flag:
                    for element in array_state_to_extend:
                        new_target_state.tangping_elements.update(element)
                else:
                    new_target_state.array.extend(array_state_to_extend)
                defined_symbol_states.add(new_target_state_index)
            else:
                new_target_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, target_state_index, stmt)
                new_target_state: State = self.frame.symbol_state_space[new_target_state_index]
                defined_symbol_states.add(new_target_state_index)

        defined_array_symbol.states = defined_symbol_states
        if self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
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
                    if each_receiver_state.tangping_flag:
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
                    new_receiver_state.fields[each_field] = self.frame.symbol_state_space.cap_state_indexes(
                        new_receiver_state.fields[each_field], config.MAX_FIELD_STATES
                    )
                defined_symbol.states.add(new_receiver_state_index)

        if self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(source_index),
                self.make_symbol_sfg_node(receiver_state_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )
        return P2ResultFlag()
