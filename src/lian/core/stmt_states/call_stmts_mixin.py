#!/usr/bin/env python3

import lian.events.event_return as er
from lian.config import config
from lian.config.constants import (
    ACCESS_POINT_KIND,
    EVENT_KIND,
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
)
from lian.events.handler_template import EventData
from lian.util import util
from lian.common_structs import (
    AccessPoint,
    CallSite,
    InterruptionData,
    P2ResultFlag,
    State,
    StmtStatus,
    Symbol,
    SymbolStateSpace,
)


class CallStmtsMixin:
    def trigger_extern_callee(
        self, stmt_id, stmt, status: StmtStatus, in_states, unsolved_callee_states, name_symbol, defined_symbol, args
    ):
        p2result_flag = P2ResultFlag()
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
            unsolved_state_index = self.create_state_and_add_space(
                status, stmt_id,
                source_symbol_id=defined_symbol.symbol_id,
                state_type=STATE_TYPE_KIND.UNSOLVED,
                data_type=util.read_stmt_field(stmt.data_type),  # LianInternal.RETURN_VALUE,
                access_path=[AccessPoint(
                    kind=ACCESS_POINT_KIND.CALL_RETURN,
                    key=util.read_stmt_field(defined_symbol.name)
                )],
                # args=args
            )
            self.update_access_path_state_id(unsolved_state_index)
            defined_symbol.states = {unsolved_state_index}

        return None

    def call_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]

        if not status.used_symbols:
            return P2ResultFlag()
        name_index = status.used_symbols[0]
        name_symbol = self.frame.symbol_state_space[name_index]
        if not isinstance(name_symbol, Symbol):
            return P2ResultFlag()

        name_states = self.read_used_states(name_index, in_states)
        unsolved_callee_states = set()
        args = self.prepare_args(stmt_id, stmt, status, in_states)
        callee_info = self.frame.stmt_id_to_callee_info.get(stmt_id)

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
            each_state = self.frame.symbol_state_space[each_state_index]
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
            name_index = status.used_symbols[0]
            name_symbol = self.frame.symbol_state_space[name_index]
            if not isinstance(name_symbol, Symbol):
                return P2ResultFlag()
            return_access_path = []
            for index in name_symbol.states:
                name_state = self.frame.symbol_state_space[index]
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
            callee_summary = callee_summary.copy()

            callee_compact_space: SymbolStateSpace = self.loader.get_symbol_state_space_summary_p2(each_callee_id)
            if util.is_empty(callee_compact_space):
                continue
            callee_compact_space = callee_compact_space.copy()

            self.apply_callee_semantic_summary(
                stmt_id, stmt, each_callee_id, args, callee_summary,
                callee_compact_space, this_state_set, new_object_flag
            )

        return P2ResultFlag()

    def object_call_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        """
        <field_read: target, receiver_object, field>
        target = receiver_symbol.field

        通过state_bit_vector_manager拿到receiver_states的state id对应的最新的state
        """
        if len(status.used_symbols) < 2:
            return
        receiver_symbol_index = status.used_symbols[0]
        field_index = status.used_symbols[1]
        receiver_symbol: Symbol = self.frame.symbol_state_space[receiver_symbol_index]
        field_symbol: Symbol = self.frame.symbol_state_space[field_index]
        if not isinstance(receiver_symbol, Symbol):
            return
        receiver_states = self.read_used_states(receiver_symbol_index, in_states)
        field_states = self.read_used_states(field_index, in_states)
        defined_symbol_index = status.defined_symbol
        defined_symbol = self.frame.symbol_state_space[defined_symbol_index]
        if not isinstance(defined_symbol, Symbol):
            return P2ResultFlag()

        named_states = set()
        receiver_callee_dict = {}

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
            defined_symbol.states = event.out_data.defined_states
            return P2ResultFlag()

        for receiver_state_index in receiver_states:
            each_defined_states = set()
            each_receiver_state = self.frame.symbol_state_space[receiver_state_index]
            if not isinstance(each_receiver_state, State):
                continue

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

            named_states |= each_defined_states
            util.add_to_dict_with_default_set(receiver_callee_dict, receiver_state_index, each_defined_states)

        defined_symbol.states = named_states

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
        app_return = self.event_manager.notify(event)
        args = self.prepare_args(stmt_id, stmt, status, in_states)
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
                        this_state_set.update(
                            self.resolver.collect_newest_states_by_state_ids(self.frame, status, each_receiver_state.state_id)
                        )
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
