#!/usr/bin/env python3

import ast
import operator as python_operator

import lian.events.event_return as er
from lian.config import config, type_table
from lian.config.constants import (
    ACCESS_POINT_KIND,
    CONDITION_FLAG,
    EVENT_KIND,
    LIAN_INTERNAL,
    SFG_EDGE_KIND,
    STATE_TYPE_KIND,
)
from lian.events.handler_template import EventData
from lian.util import util
from lian.common_structs import AccessPoint, P2ResultFlag, State, StmtStatus, Symbol


_CONCRETE_BINARY_OPERATORS = {
    "==": python_operator.eq,
    "!=": python_operator.ne,
    "<": python_operator.lt,
    "<=": python_operator.le,
    ">": python_operator.gt,
    ">=": python_operator.ge,
    "&&": lambda left, right: bool(left) and bool(right),
    "||": lambda left, right: bool(left) or bool(right),
}


def _coerce_concrete_binary_value(value, data_type):
    if not isinstance(value, str):
        return value
    if data_type == LIAN_INTERNAL.INT:
        value = ast.literal_eval(value)
        if not isinstance(value, (bool, int)):
            raise ValueError("not an integer literal")
    elif data_type == LIAN_INTERNAL.FLOAT:
        value = ast.literal_eval(value)
        if not isinstance(value, (int, float)):
            raise ValueError("not a numeric literal")
    elif data_type == LIAN_INTERNAL.BOOL:
        if value == LIAN_INTERNAL.TRUE:
            return True
        if value == LIAN_INTERNAL.FALSE:
            return False
    elif data_type == LIAN_INTERNAL.NULL:
        if value == LIAN_INTERNAL.NULL:
            return None
    return value


class BasicStmtsMixin:
    def regular_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        if stmt.operation == "return_stmt" and self.event_manager.has_handlers(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_RETURN_STMT_AFTER,
                {
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "in_states": in_states,
                    "frame": self.frame,
                    "state_analysis": self,
                },
            )
            self.event_manager.notify(event)
            if getattr(event.out_data, "interruption_flag", False):
                return event.out_data
        return P2ResultFlag()

    def await_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        if status.defined_symbol >= 0 and status.used_symbols and status.used_symbols[0] >= 0:
            defined_symbol = self.frame.symbol_state_space[status.defined_symbol]
            if isinstance(defined_symbol, Symbol):
                used_states = self.read_used_states(status.used_symbols[0], in_states)
                defined_symbol.states = set(used_states)
                if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
                    self.sfg.add_edge(
                        self.make_used_symbol_sfg_node(status.used_symbols[0]),
                        self.make_symbol_sfg_node(status.defined_symbol),
                        self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation),
                    )
        return P2ResultFlag()

    def control_flow_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        if not status.used_symbols:
            return P2ResultFlag()
        condition_index = status.used_symbols[0]
        condition_states = self.read_used_states(condition_index, in_states)

        condition_flag = CONDITION_FLAG.NO_PATH
        for each_state_index in condition_states:
            each_state = self.frame.symbol_state_space[each_state_index]
            if not isinstance(each_state, State):
                continue
            if len(each_state.fields) != 0 or len(each_state.array) != 0 or len(each_state.tangping_elements) != 0:
                condition_flag |= CONDITION_FLAG.TRUE_PATH
            else:
                if each_state.value == LIAN_INTERNAL.FALSE:
                    condition_flag |= CONDITION_FLAG.FALSE_PATH
                elif isinstance(each_state.value, int) and each_state.value == 0:
                    condition_flag |= CONDITION_FLAG.FALSE_PATH
                else:
                    condition_flag |= CONDITION_FLAG.TRUE_PATH

            if condition_flag == CONDITION_FLAG.ANY_PATH:
                break

        return P2ResultFlag(condition_path_flag=condition_flag)

    def forin_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        receiver_index = status.used_symbols[0]
        receiver_symbol = self.frame.symbol_state_space[receiver_index]
        receiver_states = self.read_used_states(receiver_index, in_states)

        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        defined_symbol_states = set()

        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            edge_type = SFG_EDGE_KIND.INDIRECT_SYMBOL_FLOW
            if stmt.operation == "for_value_stmt":
                edge_type = SFG_EDGE_KIND.SYMBOL_FLOW
            # flows from receiver to defined symbol
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(receiver_index),
                self.make_symbol_sfg_node(defined_symbol_index),
                self.make_stmt_sfg_edge(stmt_id, edge_type, name=stmt.operation)
            )

        for receiver_state_index in receiver_states:
            receiver_state = self.frame.symbol_state_space[receiver_state_index]
            if not isinstance(receiver_state, State):
                continue

            if receiver_state.tangping_elements:
                defined_symbol_states.update(receiver_state.tangping_elements)

            # 根据receiver类型进行分发. array / dict
            # 处理array
            elif receiver_state.array:
                receiver_array = receiver_state.array
                if isinstance(receiver_array, list):
                    for element in receiver_array:
                        defined_symbol_states.update(element)
                else:
                    defined_symbol_states.update(receiver_array)
            else:
                if stmt.operation == "for_value_stmt":
                    if receiver_state.fields:
                        # 遍历fields.values()，逐个处理元素
                        for val in receiver_state.fields.values():
                            if isinstance(val, set):
                                # 若元素是集合，拆解后加入（用update添加多个元素）
                                defined_symbol_states.update(val)
                            else:
                                # 若元素是普通可哈希类型，直接添加（用add添加单个元素）
                                defined_symbol_states.add(val)
                        continue

                source_index = self.create_state_and_add_space(
                    status=status,
                    stmt_id=stmt_id,
                    data_type=receiver_state.data_type,
                    source_symbol_id=defined_symbol.symbol_id,
                    state_type=STATE_TYPE_KIND.ANYTHING,
                )
                defined_symbol_states.add(source_index)

        defined_symbol.states = defined_symbol_states
        return P2ResultFlag()

    def import_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        return P2ResultFlag()

    def from_import_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        return self.import_stmt_state(stmt_id, stmt, status, in_states)

    def export_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        return P2ResultFlag()

    def export_from_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        return P2ResultFlag()

    def require_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        name_symbol_index = status.used_symbols[0]
        name_symbol = self.frame.symbol_state_space[name_symbol_index]
        name_state_indexes = self.read_used_states(name_symbol_index, in_states)

        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        result = set()
        require_values = set()
        for each_index in name_state_indexes:
            each_name_state = self.frame.symbol_state_space[each_index]
            if isinstance(each_name_state, State) and each_name_state.value:
                require_values.add(each_name_state.value)

        for each_value in require_values:
            state_index = self.create_state_and_add_space(
                status,
                stmt_id,
                source_symbol_id=defined_symbol.symbol_id,
                data_type=LIAN_INTERNAL.REQUIRED_MODULE,
                value=each_value,
                access_path=[AccessPoint(
                    kind=ACCESS_POINT_KIND.REQUIRED_MODULE
                )]
            )
            self.update_access_path_state_id(state_index)

            result.add(state_index)

        defined_symbol.states = result
        return P2ResultFlag()

    def compute_two_states(
        self, stmt, state1, state2, defined_symbol: Symbol,
        result_state_cache=None
    ):
        symbol_id = defined_symbol.symbol_id
        if util.is_empty(state1) or util.is_empty(state2):
            return set()

        status = self.frame.stmt_id_to_status[stmt.stmt_id]
        value1 = state1.value
        state_type1 = state1.state_type
        data_type1 = state1.data_type
        value2 = state2.value
        state_type2 = state2.state_type
        data_type2 = state2.data_type
        operator = stmt.operator

        if not (state_type1 == state_type2 == STATE_TYPE_KIND.REGULAR):
            return set()

        if not (
            value1 is not None and type_table.is_builtin_type(data_type1)
            and value2 is not None and type_table.is_builtin_type(data_type2)
        ):
            return set()

        value = None
        data_type = state1.data_type

        tmp_value1 = value1
        tmp_value2 = value2

        is_bool = True if operator in ["and", "or"] else False
        is_string = False
        if data_type1 == LIAN_INTERNAL.STRING:
            value1 = str(value1)
            if not value1.isdigit():
                is_string = True
        if not is_string:
            if data_type2 == LIAN_INTERNAL.STRING:
                value2 = str(value2)
                if not value2.isdigit():
                    is_string = True

        if not is_bool and is_string:
            tmp_value1 = f'"{tmp_value1}"'
            tmp_value2 = f'"{tmp_value2}"'
            data_type = LIAN_INTERNAL.STRING
        else:
            is_float = False
            if data_type1 == LIAN_INTERNAL.FLOAT or data_type2 == LIAN_INTERNAL.FLOAT:
                is_float = True
                data_type = LIAN_INTERNAL.FLOAT
            else:
                data_type = LIAN_INTERNAL.INT

            tmp_value1 = f'{tmp_value1}'
            tmp_value2 = f'{tmp_value2}'

        concrete_operator = _CONCRETE_BINARY_OPERATORS.get(operator)
        if data_type1 == LIAN_INTERNAL.STRING or data_type2 == LIAN_INTERNAL.STRING:
            concrete_operator = None
        if concrete_operator is not None:
            try:
                concrete_value1 = _coerce_concrete_binary_value(value1, data_type1)
                concrete_value2 = _coerce_concrete_binary_value(value2, data_type2)
                value = concrete_operator(concrete_value1, concrete_value2)
                data_type = LIAN_INTERNAL.INT
            except (SyntaxError, TypeError, ValueError):
                value = None

        if value is None:
            s1 = str(value1)
            s2 = str(value2)
            if len(s1) + len(s2) > config.MAX_BINARY_STRING_LEN:
                return set()
            value = s1 + str(operator) + s2
            data_type = LIAN_INTERNAL.STRING

        if value is not None:
            cache_key = None
            # Binary result states carry no operand-specific provenance, so a
            # concrete value needs only one state per value at this definition.
            # Dedup is not limited to bool: chained bit ops (e.g. bit_reverse)
            # otherwise materialize the Cartesian product of operand states.
            if result_state_cache is not None:
                try:
                    cache_key = (value, data_type)
                    hash(cache_key)
                except TypeError:
                    cache_key = None
                if cache_key is not None and cache_key in result_state_cache:
                    return {result_state_cache[cache_key]}

            result_state_index = self.create_state_and_add_space(
                status, stmt_id=stmt.stmt_id, source_symbol_id=symbol_id, value=value, data_type=data_type,
                access_path=[AccessPoint(
                    kind=ACCESS_POINT_KIND.BINARY_ASSIGN,
                    key=defined_symbol.name
                )]
            )
            self.update_access_path_state_id(result_state_index)
            if cache_key is not None:
                result_state_cache[cache_key] = result_state_index

            return {result_state_index}

        return set()

    def assign_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        space = self.frame.symbol_state_space
        space_list = space.space
        operand_index = status.used_symbols[0]
        operand_symbol = space_list[operand_index] if (type(operand_index) is int and 0 <= operand_index < len(space_list)) else space[operand_index]
        operand_states = self.read_used_states(operand_index, in_states)
        def_idx = status.defined_symbol
        defined_symbol = space_list[def_idx] if (type(def_idx) is int and 0 <= def_idx < len(space_list)) else space[def_idx]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        source_symbol_id = -1
        if isinstance(operand_symbol, Symbol):
            source_symbol_id = operand_symbol.symbol_id

        if self.sfg and self.frame.stmt_counters[stmt_id] == config.FIRST_ROUND:
            if isinstance(operand_symbol, Symbol):
                self.sfg.add_edge(
                    self.make_used_symbol_sfg_node(operand_index),
                    self.make_symbol_sfg_node(def_idx),
                    self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
                )

        # only one operand
        if util.isna(stmt.operand2):
            # compute unary operation
            # 形如 a = b

            if util.isna(stmt.operator):

                defined_symbol.states = operand_states
                return P2ResultFlag()

            tmp_index = self.create_state_and_add_space(
                status,
                stmt_id,
                value=None,
                data_type="",
                source_symbol_id=source_symbol_id,
                state_type=STATE_TYPE_KIND.ANYTHING
            )
            defined_symbol.states = {tmp_index}

            return P2ResultFlag()

        # two operands
        operand2_index = status.used_symbols[1]
        operand2_states = self.read_used_states(operand2_index, in_states)
        new_states = set()
        regular_op1 = []
        for operand_state_index in operand_states:
            operand_state = space_list[operand_state_index] if (type(operand_state_index) is int and 0 <= operand_state_index < len(space_list)) else space[operand_state_index]
            if isinstance(operand_state, State) and operand_state.state_type == STATE_TYPE_KIND.REGULAR:
                regular_op1.append(operand_state)
        regular_op2 = []
        for operand2_state_index in operand2_states:
            operand2_state = space_list[operand2_state_index] if (type(operand2_state_index) is int and 0 <= operand2_state_index < len(space_list)) else space[operand2_state_index]
            if isinstance(operand2_state, State) and operand2_state.state_type == STATE_TYPE_KIND.REGULAR:
                regular_op2.append(operand2_state)

        if len(regular_op1) * len(regular_op2) <= config.MAX_BINARY_OPERAND_PAIRS:
            result_state_cache = {}
            exceeded = False
            for operand_state in regular_op1:
                for operand2_state in regular_op2:
                    new_states.update(
                        self.compute_two_states(
                            stmt, operand_state, operand2_state, defined_symbol,
                            result_state_cache
                        )
                    )
                    if len(new_states) > config.MAX_BINARY_RESULT_STATES:
                        status.defined_states.difference_update(new_states)
                        new_states = set()
                        exceeded = True
                        break
                if exceeded:
                    break

        # if new_states is empty
        if not new_states:
            state_index = self.create_state_and_add_space(
                status, stmt_id,
                value=None,
                data_type="",
                source_symbol_id=source_symbol_id,
                state_type=STATE_TYPE_KIND.ANYTHING
            )
            new_states = {state_index}

        defined_symbol.states = new_states
        return P2ResultFlag()

    def del_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        return P2ResultFlag()

    def unset_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        target_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(target_symbol, Symbol):
            return P2ResultFlag()

        target_symbol.states = set()
        return P2ResultFlag()

    def global_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        global_symbol_index = status.defined_symbol
        # self.frame_stack.global_bit_vector_manager.add_bit_id()
        global_symbol = self.frame.symbol_state_space[global_symbol_index]
        if not isinstance(global_symbol, Symbol):
            return P2ResultFlag()

        state_index = self.create_state_and_add_space(
            status, stmt_id, source_symbol_id=global_symbol.symbol_id,
            data_type=util.read_stmt_field(stmt.data_type),
            state_type=STATE_TYPE_KIND.ANYTHING,
            access_path=[AccessPoint(
                kind=ACCESS_POINT_KIND.EXTERNAL,
                key=util.read_stmt_field(stmt.name),
            )]
        )
        self.update_access_path_state_id(state_index)
        global_symbol.states = {state_index}

        return P2ResultFlag()

    def nonlocal_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        state_index = self.create_state_and_add_space(
            status, stmt_id,
            source_symbol_id=defined_symbol.symbol_id,
            data_type=util.read_stmt_field(stmt.data_type),
            state_type=STATE_TYPE_KIND.ANYTHING,
            access_path=[AccessPoint(
                kind=ACCESS_POINT_KIND.EXTERNAL,
                key=util.read_stmt_field(stmt.name),
            )]
        )
        self.update_access_path_state_id(state_index)
        defined_symbol.states = {state_index}

        return P2ResultFlag()

    def type_cast_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        source_symbol_index = status.used_symbols[0]
        source_symbol = self.frame.symbol_state_space[source_symbol_index]
        source_states = self.read_used_states(source_symbol_index, in_states)

        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        data_type = util.read_stmt_field(stmt.data_type)

        defined_states = set()
        for source_state_index in source_states:
            source_state = self.frame.symbol_state_space[source_state_index]
            if not isinstance(source_state, State):
                continue

            if source_state.data_type == str(data_type):
                defined_states.add(source_state_index)

        if len(defined_states) == 0:
            if self.sfg:
                self.sfg.add_edge(
                    self.make_used_symbol_sfg_node(source_symbol_index),
                    self.make_symbol_sfg_node(defined_symbol_index),
                    self.make_stmt_sfg_edge(stmt_id, edge_type=SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
                )
            source_symbol_id = -1
            if isinstance(source_symbol, Symbol):
                source_symbol_id = source_symbol.symbol_id
            new_state = self.create_state_and_add_space(
                status, stmt_id, source_symbol_id=source_symbol_id,
                data_type=str(data_type),
                state_type=STATE_TYPE_KIND.ANYTHING,
            )
            defined_states = {new_state}

        defined_symbol.states = defined_states
        return P2ResultFlag()

    def type_alias_decl_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        source_symbol_index = status.used_symbols[0]
        source_symbol = self.frame.symbol_state_space[source_symbol_index]
        if not isinstance(source_symbol, Symbol):
            return P2ResultFlag()

        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        data_type = util.read_stmt_field(stmt.data_type)
        state_index = self.create_state_and_add_space(
            status, stmt_id, source_symbol_id=source_symbol.symbol_id,
            data_type=str(data_type)
        )
        defined_symbol.states = {state_index}
        return P2ResultFlag()

    def phi_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        used_symbol_indexes = status.used_symbols
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        for each_index in used_symbol_indexes:
            states = self.read_used_states(each_index, in_states)
            defined_symbol.states.update(states)

        return P2ResultFlag()

    def namespace_decl_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        state_index = self.create_state_and_add_space(
            status, stmt_id,
            source_symbol_id=defined_symbol.symbol_id,
            data_type=LIAN_INTERNAL.NAMESPACE_DECL,
            value=stmt_id,
            access_path=[AccessPoint(
                key=util.read_stmt_field(stmt.name),
            )]
        )
        self.update_access_path_state_id(state_index)
        defined_symbol.states = {state_index}

        return P2ResultFlag()

    def class_decl_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        state_index = self.create_state_and_add_space(
            status, stmt_id,
            source_symbol_id=defined_symbol.symbol_id,
            data_type=LIAN_INTERNAL.CLASS_DECL,
            value=stmt_id,
            access_path=[AccessPoint(
                key=util.read_stmt_field(stmt.name),
            )]
        )
        self.update_access_path_state_id(state_index)
        defined_symbol.states = {state_index}

        return P2ResultFlag()

    def parameter_decl_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol_index = status.defined_symbol
        parameter_name_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if isinstance(parameter_name_symbol, Symbol):
            parameter_state_index = self.create_state_and_add_space(
                status, stmt_id,
                source_symbol_id=parameter_name_symbol.symbol_id,
                data_type=util.read_stmt_field(stmt.data_type),
                state_type=STATE_TYPE_KIND.ANYTHING,
                access_path=[AccessPoint(
                    key=util.read_stmt_field(stmt.name),
                )]
            )
            self.update_access_path_state_id(parameter_state_index)
            parameter_name_symbol.states = {parameter_state_index}

            if len(status.used_symbols) > 0:
                default_value_index = status.used_symbols[0]
                default_value = self.frame.symbol_state_space[default_value_index]
                if isinstance(default_value, Symbol):
                    value_state_indexes = self.read_used_states(default_value_index, in_states)
                    for default_value_state_index in value_state_indexes:
                            util.add_to_dict_with_default_set(
                                self.frame.method_summary_template.used_external_symbols,
                                default_value.symbol_id,
                                {default_value_state_index}
                            )
                elif isinstance(default_value, State):
                    parameter_name_symbol.states.add(default_value_index)

        return P2ResultFlag()

    def variable_decl_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        # variable_name_symbol: Symbol = self.frame.symbol_state_space[status.defined_symbol]
        # variable_state_index = self.create_state_and_add_space(
        #     status, stmt_id,
        #     source_symbol_id=variable_name_symbol.symbol_id,
        #     data_type = util.read_stmt_field(stmt.data_type),
        #     state_type = StateTypeKind.UNINIT,
        #     access_path=[AccessPoint(
        #         key = util.read_stmt_field(stmt.name),
        #     )]
        # )
        # self.update_access_path(variable_state_index)
        # variable_name_symbol.states = {variable_state_index}

        return P2ResultFlag()

    def method_decl_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        method_name_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if isinstance(method_name_symbol, Symbol):
            method_state_index = self.create_state_and_add_space(
                status,
                stmt_id,
                source_symbol_id=method_name_symbol.symbol_id,
                value=stmt_id,
                data_type=LIAN_INTERNAL.METHOD_DECL,
                access_path=[AccessPoint(
                    key=util.read_stmt_field(stmt.name),
                )]
            )
            self.update_access_path_state_id(method_state_index)
            method_name_symbol.states = {method_state_index}

        return P2ResultFlag()

    def new_object_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()
        if not status.used_symbols:
            self.create_unsolved_state_and_update_symbol(
                status,
                stmt_id,
                defined_symbol,
                data_type=util.read_stmt_field(stmt.data_type),
            )
            return P2ResultFlag()
        type_index = status.used_symbols[0]
        type_states = self.read_used_states(type_index, in_states)
        args = self.prepare_args(stmt_id, stmt, status, in_states)
        p2result_flag = P2ResultFlag()
        type_state_to_new_index = {}
        type_state_to_callee_methods = {}

        app_return = er.config_event_unprocessed()
        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_NEW_OBJECT_BEFORE, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_NEW_OBJECT_BEFORE,
                {
                    "resolver": self.resolver,
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "frame": self.frame,
                    "in_states": in_states,
                    "state_analysis": self,
                    "defined_symbol": defined_symbol,
                    "defined_states": defined_symbol.states,
                    "type_states": type_states,
                    "type_state_to_new_index": type_state_to_new_index,
                    "type_state_to_callee_methods": type_state_to_callee_methods,
                    "p2result_flag": p2result_flag,
                    "args": args
                }
            )
            app_return = self.event_manager.notify(event)

        # 如果需要先去分析callee，先中断
        if p2result_flag.interruption_flag:
            return p2result_flag

        if er.is_event_unprocessed(app_return):
            for each_state_index in type_states:
                each_state = self.frame.symbol_state_space[each_state_index]
                if not isinstance(each_state, State):
                    continue
                init_state_index = self.create_state_and_add_space(
                    status,
                    stmt_id,
                    source_symbol_id=defined_symbol.symbol_id,
                    data_type=LIAN_INTERNAL.CLASS_DECL,
                    value=each_state.value,
                    parent_state=each_state,
                    parent_state_index=each_state_index,
                    access_path=[AccessPoint(
                        key=each_state.value,
                    )]
                )
                self.update_access_path_state_id(init_state_index)
                defined_symbol.states.add(init_state_index)


        p2result_flag = P2ResultFlag()
        if self.event_manager.has_handlers(EVENT_KIND.P2STATE_NEW_OBJECT_AFTER, self.lang):
            event = EventData(
                self.lang,
                EVENT_KIND.P2STATE_NEW_OBJECT_AFTER,
                {
                    "resolver": self.resolver,
                    "stmt_id": stmt_id,
                    "stmt": stmt,
                    "status": status,
                    "frame": self.frame,
                    "in_states": in_states,
                    "state_analysis": self,
                    "defined_symbol": defined_symbol,
                    "defined_states": defined_symbol.states,
                    "type_states": type_states,
                    "type_state_to_new_index": type_state_to_new_index,
                    "type_state_to_callee_methods": type_state_to_callee_methods,
                    "p2result_flag": p2result_flag,
                    "args": args
                }
            )
            self.event_manager.notify(event)

        return p2result_flag

    def new_array_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()
        init_state_index = self.create_state_and_add_space(
            status, stmt_id, source_symbol_id=defined_symbol.symbol_id, data_type=LIAN_INTERNAL.ARRAY,
            access_path=[AccessPoint(
                key=util.read_stmt_field(stmt.data_type),
            )]
        )
        self.update_access_path_state_id(init_state_index)
        defined_symbol.states = {init_state_index}

        return P2ResultFlag()

    def new_record_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        init_state_index = self.create_state_and_add_space(
            status, stmt_id, source_symbol_id=defined_symbol.symbol_id, data_type=LIAN_INTERNAL.RECORD,
            access_path=[AccessPoint(
                key=util.read_stmt_field(stmt.data_type),
            )]
        )
        self.update_access_path_state_id(init_state_index)
        defined_symbol.states = {init_state_index}

        return P2ResultFlag()

    def new_set_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        init_state_index = self.create_state_and_add_space(
            status, stmt_id, source_symbol_id=defined_symbol.symbol_id, data_type=LIAN_INTERNAL.SET,
            access_path=[AccessPoint(
                key=util.read_stmt_field(stmt.data_type),
            )]
        )
        self.update_access_path_state_id(init_state_index)
        defined_symbol.states = {init_state_index}

        return P2ResultFlag()

    def addr_of_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        if not status.used_symbols:
            return P2ResultFlag()

        source_symbol_index = status.used_symbols[0]
        defined_symbol_index = status.defined_symbol

        if source_symbol_index < 0 or defined_symbol_index < 0:
            return P2ResultFlag()

        source_symbol = self.frame.symbol_state_space[source_symbol_index]
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(source_symbol, Symbol) or not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        new_state_indexes = set()
        source_state_indexes = self.read_used_states(source_symbol_index, in_states)
        for source_state_index in source_state_indexes:
            source_state = self.frame.symbol_state_space[source_state_index]
            if not isinstance(source_state, State):
                continue

            state_index = self.create_state_and_add_space(
                status, stmt_id,
                source_symbol_id=source_symbol.symbol_id,
                value=source_symbol.symbol_id,
                access_path=self.copy_and_extend_access_path(
                    source_state.access_path,
                    AccessPoint(kind=ACCESS_POINT_KIND.ADDR_OF)
                ),
                parent_state=source_state,
                parent_state_index=source_state_index,
                edge_name=stmt.operation,
            )
            self.update_access_path_state_id(state_index)
            new_state_indexes.add(state_index)

        if not new_state_indexes:
            state_index = self.create_state_and_add_space(
                status, stmt_id,
                source_symbol_id=source_symbol.symbol_id,
                value=source_symbol.symbol_id,
                state_type=STATE_TYPE_KIND.UNSOLVED,
                access_path=[
                    AccessPoint(key=source_symbol.name),
                    AccessPoint(kind=ACCESS_POINT_KIND.ADDR_OF),
                ],
            )
            self.update_access_path_state_id(state_index)
            new_state_indexes.add(state_index)

        defined_symbol.states = new_state_indexes

        return P2ResultFlag()

    def mem_read_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        address_index = status.used_symbols[0]
        address_symbol: Symbol = self.frame.symbol_state_space[address_index]
        old_id_list = self.obtain_states(address_index)
        address_id_list = self.read_used_states(address_index, in_states)

        target_states = set()
        reachable_symbol_defs = self.frame.symbol_bit_vector_manager.explain(status.in_symbol_bits)
        for symbol_id_index in address_id_list:
            symbol_id_state = self.frame.symbol_state_space[symbol_id_index]
            if not isinstance(symbol_id_state, State):
                continue

            if symbol_id_state.state_type == STATE_TYPE_KIND.ANYTHING:
                index = self.create_state_and_add_space(
                    status,
                    stmt_id,
                    source_symbol_id=symbol_id_state.source_symbol_id,
                    parent_state=symbol_id_state,
                    parent_state_index=symbol_id_index,
                    access_path=self.copy_and_extend_access_path(
                        symbol_id_state.access_path,
                        AccessPoint(
                            kind=ACCESS_POINT_KIND.MEM_READ
                        )
                    )
                )
                self.update_access_path_state_id(index)
                target_states.add(index)
                continue

            symbol_id = symbol_id_state.value
            if not isinstance(symbol_id, int) or symbol_id not in self.frame.defined_symbols:
                index = self.create_state_and_add_space(
                    status,
                    stmt_id,
                    source_symbol_id=stmt_id,
                    state_type=STATE_TYPE_KIND.UNSOLVED,
                    parent_state=symbol_id_state,
                    parent_state_index=symbol_id_index
                )
                target_states.add(index)
                continue

            all_defs = self.frame.defined_symbols[symbol_id] & reachable_symbol_defs
            for def_node in all_defs:
                reachable_status = self.frame.stmt_id_to_status[def_node.stmt_id]
                defined_symbol_index = self.find_defined_symbol_index_in_status(
                    reachable_status,
                    def_node.symbol_id,
                )
                if defined_symbol_index == -1:
                    continue

                defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
                if isinstance(defined_symbol, Symbol):
                    target_states.update(defined_symbol.states)

        defined_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()
        defined_symbol.states = target_states

        return P2ResultFlag()

    def mem_write_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        address_symbol_index = status.used_symbols[0]
        source_symbol_index = status.used_symbols[1]
        # address_symbol = self.frame.symbol_state_space[address_symbol_index]
        # old_source_states = self.obtain_states(source_symbol_index)
        source_states = self.read_used_states(source_symbol_index, in_states)
        address_states = self.read_used_states(address_symbol_index, in_states)

        implicitly_defined_symbols = {}

        reachable_defs = self.frame.symbol_bit_vector_manager.explain(status.in_symbol_bits)
        for state_index in address_states:
            state = self.frame.symbol_state_space[state_index]
            if util.is_empty(state) or not isinstance(state, State):
                continue
            symbol_id = state.value
            if not isinstance(symbol_id, int) or symbol_id not in self.frame.defined_symbols:
                # TODO: need to deal with such a case
                continue
            all_defs = self.frame.defined_symbols[symbol_id] & reachable_defs

            for def_node in all_defs:
                target_status = self.frame.stmt_id_to_status[def_node.stmt_id]
                defined_symbol_index = self.find_defined_symbol_index_in_status(
                    target_status,
                    def_node.symbol_id,
                )
                if defined_symbol_index == -1:
                    continue

                defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
                if not isinstance(defined_symbol, Symbol):
                    continue

                new_symbol = defined_symbol.copy(stmt_id)
                new_symbol.states = source_states
                implicitly_defined_symbols[def_node.symbol_id] = self.frame.symbol_state_space.add(new_symbol)

        status.implicitly_defined_symbols = list(implicitly_defined_symbols.values())

        return P2ResultFlag()
