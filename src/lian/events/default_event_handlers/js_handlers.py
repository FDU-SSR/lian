#!/usr/bin/env python3

from lian.common_structs import State
from lian.events.handler_template import EventData, EventHandlerManager
import lian.events.event_return as er
from lian.config.constants import (
    EVENT_KIND,
    LIAN_INTERNAL,
    JS_PROTOTYPE
)

def field_read_prototype(data: EventData):
    in_data = data.in_data
    stmt_id = in_data.stmt_id
    status = in_data.status
    field_name = status.field_name
    receiver_states = in_data.receiver_states
    frame = in_data.frame
    resolver = in_data.resolver
    target_set = set()

    if field_name == JS_PROTOTYPE.PROTOTYPE:
        for receiver_state_index in receiver_states:
            receiver_state = frame.symbol_state_space[receiver_state_index]
            if not isinstance(receiver_state, State):
                continue
            if JS_PROTOTYPE.PROTOTYPE in receiver_state.fields:
                target_set.update(receiver_state.fields[JS_PROTOTYPE.PROTOTYPE])

    else:
        available_state_defs = None
        for receiver_state_index in receiver_states:
            receiver_state = frame.symbol_state_space[receiver_state_index]
            if not isinstance(receiver_state, State):
                continue

            if field_name in receiver_state.fields:
                index_set = receiver_state.fields.get(field_name, set())
                target_set.update(index_set)

            elif JS_PROTOTYPE.PROTO in receiver_state.fields:
                if available_state_defs is None:
                    available_state_defs = frame.state_bit_vector_manager.explain(status.in_state_bits)
                proto_index_set = receiver_state.fields[JS_PROTOTYPE.PROTO]
                visited_proto = set()
                while proto_index_set:
                    newest_proto_index_set = resolver.collect_newest_states_by_state_indexes(
                        frame, stmt_id, proto_index_set, available_state_defs
                    )
                    next_proto_set = set()
                    found = False
                    for each_proto_index in newest_proto_index_set:
                        if each_proto_index in visited_proto:
                            continue
                        visited_proto.add(each_proto_index)
                        proto_state = frame.symbol_state_space[each_proto_index]
                        if not isinstance(proto_state, State):
                            continue
                        if field_name in proto_state.fields:
                            target_set.update(proto_state.fields[field_name])
                            found = True
                            break
                        elif JS_PROTOTYPE.PROTO in proto_state.fields:
                            next_proto_set.update(proto_state.fields[JS_PROTOTYPE.PROTO])
                    if found:
                        break
                    proto_index_set = next_proto_set

    if target_set:
        for target_index in target_set:
            in_data.defined_states.add(target_index)
        data.out_data = in_data
        return er.EventHandlerReturnKind.STOP_REQUESTERS
    return er.EventHandlerReturnKind.UNPROCESSED

def method_decl_prototype(data: EventData):
    in_data = data.in_data
    stmt_id = in_data.stmt_id
    symbol_id = in_data.symbol_id
    frame = in_data.frame
    index = in_data.external_state_index
    index_set = {index}

    app_return = er.config_event_unprocessed()
    if frame.loader.is_method_decl(symbol_id) or frame.loader.is_class_decl(symbol_id):
        prototype_state = State(
            stmt_id = stmt_id,
            source_symbol_id = symbol_id,
            data_type = LIAN_INTERNAL.PROTOTYPE,
            fields = {JS_PROTOTYPE.CONSTRUCTOR: index_set}
        )
        prototype_index = frame.symbol_state_space.add(prototype_state)
        method_state = frame.symbol_state_space[index]
        if isinstance(method_state, State):
            method_state.fields[JS_PROTOTYPE.PROTOTYPE] = {prototype_index}

        data.out_data = data.in_data
        app_return = er.config_continue_event_processing(app_return)

    return app_return


def new_object_proto(data: EventData):
    in_data = data.in_data
    frame = in_data.frame
    app_return = er.config_event_unprocessed()
    defined_states = in_data.defined_states
    type_states = in_data.type_states
    for defined_state_index in defined_states:
        defined_state = frame.symbol_state_space[defined_state_index]
        if not isinstance(defined_state, State):
            continue
        for type_state_index in type_states:
            type_state = frame.symbol_state_space[type_state_index]
            if not isinstance(type_state, State):
                continue

            if type_state.value == defined_state.value:
                if JS_PROTOTYPE.PROTOTYPE in type_state.fields:
                    prototype = type_state.fields[JS_PROTOTYPE.PROTOTYPE]
                    if not isinstance(prototype, set):
                        continue

                    defined_state.fields[JS_PROTOTYPE.PROTO] = set(prototype)
                    app_return = er.config_continue_event_processing(app_return)
    data.out_data = data.in_data
    return app_return


class JavaScriptPlugin(EventHandlerManager):
    langs = ("javascript",)

    def enable(self):
        from lian.events.default_event_handlers import add_var_decl, basic

        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, basic.unify_this)
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, add_var_decl.adjust_variable_decls)
        self.on(EVENT_KIND.P2STATE_FIELD_READ_BEFORE, field_read_prototype, priority=-10)
        self.on(EVENT_KIND.P2STATE_GENERATE_EXTERNAL_STATES, method_decl_prototype)
        self.on(EVENT_KIND.P2STATE_NEW_OBJECT_BEFORE, new_object_proto, priority=0)

