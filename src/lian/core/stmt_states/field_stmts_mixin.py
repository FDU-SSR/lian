#!/usr/bin/env python3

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
from lian.common_structs import AccessPoint, P2ResultFlag, State, StmtStatus, Symbol


class FieldStmtsMixin:
    def is_state_fields_empty(self, state: State):
        if not state.fields:
            return True
        for each_field_set in state.fields.values():
            if each_field_set:
                return False
        return True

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
                receiver_state.fields[field_name] = defined_states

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
        receiver_symbol_index = status.used_symbols[0]
        field_index = status.used_symbols[1]
        receiver_symbol: Symbol = self.frame.symbol_state_space[receiver_symbol_index]
        field_symbol: Symbol = self.frame.symbol_state_space[field_index]
        if not isinstance(receiver_symbol, Symbol):  # TODO: 暂时未处理<string>.format的形式
            return
        receiver_states = self.read_used_states(receiver_symbol_index, in_states)
        field_states = self.read_used_states(field_index, in_states)
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        defined_states = set()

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
            defined_symbol.states = event.out_data.defined_states
            return P2ResultFlag()
        # else:
        # receiver_states = event.out_data.receiver_states

        for receiver_state_index in receiver_states:
            each_defined_states = set()
            each_receiver_state = self.frame.symbol_state_space[receiver_state_index]
            if not isinstance(each_receiver_state, State):
                continue
            if isinstance(receiver_symbol, Symbol):
                self.tag_key_state_flag(stmt_id, receiver_symbol.symbol_id, receiver_state_index)
            for each_field_state_index in field_states:
                each_field_state = self.frame.symbol_state_space[each_field_state_index]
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
                    class_methods = self.loader.get_methods_in_class(each_receiver_state.value)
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

                # 创建一个新的receiver_symbol，只创建一次。并将更新后的receiver_states赋给它
                self.change_field_read_receiver_state(
                    stmt_id, stmt, status, receiver_symbol_index, receiver_state_index, each_receiver_state,
                    field_name, each_defined_states, is_tangping=False
                )
            defined_states |= each_defined_states

        defined_symbol.states = defined_states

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
        app_return = self.event_manager.notify(event)

        return P2ResultFlag()

    def field_write_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):

        def tangping():
            if receiver_state.tangping_flag and (
                source_states.issubset(receiver_state.tangping_elements)
                or len(receiver_state.tangping_elements) >= config.MAX_TANGPING_ELEMENTS
            ):
                defined_symbol_states.add(receiver_state_index)
                return receiver_state
            new_receiver_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, receiver_state_index, stmt)
            new_receiver_state: State = self.frame.symbol_state_space[new_receiver_state_index]
            self.make_state_tangping(new_receiver_state)
            new_receiver_state.tangping_elements.update(source_states)
            new_receiver_state.tangping_elements = self._cap_tangping_elements(new_receiver_state.tangping_elements)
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

        if len(receiver_states) == 0 or len(source_states) == 0:
            self.sfg.add_edge(
                self.make_used_symbol_sfg_node(source_index),
                self.make_symbol_sfg_node(receiver_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.SYMBOL_FLOW, name=stmt.operation)
            )
            return P2ResultFlag()

        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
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
                    self.sfg.add_edge(
                        self.make_state_sfg_node_with_no_context(new_receiver_state_index),
                        self.make_state_sfg_node_with_no_context(each_source_state_index),
                        self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.STATE_INCLUSION, name=each_field_state.value)
                    )

                new_receiver_state.fields[field_key] = self.frame.symbol_state_space.cap_state_indexes(
                    source_states, config.MAX_FIELD_STATES
                )
                defined_symbol_states.add(new_receiver_state_index)

        defined_symbol.states = defined_symbol_states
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
