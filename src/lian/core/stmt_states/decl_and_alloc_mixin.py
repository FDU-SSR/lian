#!/usr/bin/env python3

import lian.events.event_return as er
from lian.config.constants import (
    ACCESS_POINT_KIND,
    EVENT_KIND,
    LIAN_INTERNAL,
    SFG_EDGE_KIND,
    STATE_TYPE_KIND,
)
from lian.events.handler_template import EventData
from lian.util import util
from lian.common_structs import AccessPoint, P2ResultFlag, State, StmtStatus, Symbol


class DeclAndAllocMixin:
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
                else:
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

            if symbol_id_state.value in self.frame.defined_symbols:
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
            if symbol_id not in self.frame.defined_symbols:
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
            if symbol_id not in self.frame.defined_symbols:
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
