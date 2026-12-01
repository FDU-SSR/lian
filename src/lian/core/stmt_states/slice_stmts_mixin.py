#!/usr/bin/env python3

from lian.config import config
from lian.config.constants import (
    ACCESS_POINT_KIND,
    LIAN_INTERNAL,
    SFG_EDGE_KIND,
    STATE_TYPE_KIND,
)
from lian.util import util
from lian.common_structs import AccessPoint, P2ResultFlag, State, StmtStatus, Symbol


class SliceStmtsMixin:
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

        if self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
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
        start_state_indexes = self.read_used_states(start_symbol_index, in_states)
        end_state_indexes = self.read_used_states(end_symbol_index, in_states)
        step_state_indexes = self.read_used_states(step_symbol_index, in_states)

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
            return

        for each_array_state_index in array_state_indexes:
            array_state = self.frame.symbol_state_space[each_array_state_index]
            if not isinstance(array_state, State):
                continue

            tmp_array = set()
            tangping_flag = array_state.tangping_flag
            if not tangping_flag:
                tmp_array = array_state.array.copy()
                for start_state_id in start_state_indexes:
                    start_state = self.frame.symbol_state_space[start_state_id]
                    if not isinstance(start_state, State) or start_state.state_type == STATE_TYPE_KIND.ANYTHING:
                        tangping_flag = True
                        break

                    for end_state_id in end_state_indexes:
                        end_state = self.frame.symbol_state_space[end_state_id]
                        if not isinstance(end_state, State) or end_state.state_type == STATE_TYPE_KIND.ANYTHING:
                            tangping_flag = True
                            break

                        for step_state_id in step_state_indexes:
                            step_state = self.frame.symbol_state_space[step_state_id]
                            if not isinstance(step_state, State) or step_state.state_type == STATE_TYPE_KIND.ANYTHING:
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

        if self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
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
        start_state_indexes = self.read_used_states(start_symbol_index, in_states)
        end_state_indexes = self.read_used_states(end_symbol_index, in_states)
        step_state_indexes = self.read_used_states(step_symbol_index, in_states)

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
            for start_state_id in start_state_indexes:
                start_state = self.frame.symbol_state_space[start_state_id]
                if not isinstance(start_state, State) or start_state.state_type == STATE_TYPE_KIND.ANYTHING:
                    break

                for end_state_id in end_state_indexes:
                    end_state = self.frame.symbol_state_space[end_state_id]
                    if not isinstance(end_state, State) or end_state.state_type == STATE_TYPE_KIND.ANYTHING:
                        break

                    for step_state_id in step_state_indexes:
                        step_state = self.frame.symbol_state_space[step_state_id]
                        if not isinstance(step_state, State) or step_state.state_type == STATE_TYPE_KIND.ANYTHING:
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
                                start_value < end_value < array_length and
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
