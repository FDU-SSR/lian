#!/usr/bin/env python3
"""Language plugin for ArkTS/ABC bytecode preprocessing and ArkUI modeling."""

import re

from lian.common_structs import ComputeFrame, P2ResultFlag, State
from lian.config.constants import EVENT_KIND
from lian.events import event_return as er
from lian.events.default_event_handlers import (
    abc_arkui_component,
    add_var_decl,
    this_field_read,
    this_field_write,
)
from lian.events.handler_template import EventData, EventHandlerManager
from lian.externs.modeling import abc_arkui
from lian.lang.code_preprocessor import prepare_code
from lian.util import util
from lian.util.loader import Loader


def preprocess_abc_loop(data: EventData):
    code = data.in_data
    label_pattern = re.compile(r"^jump_label_\d+:")
    jmp_pattern = re.compile(r"jmp\s+(jump_label_\d+)")
    defined_labels = set()
    processed_lines = []

    for line in code.splitlines():
        label_match = label_pattern.match(line.strip())
        if label_match:
            defined_labels.add(label_match.group(0)[:-1])
        jmp_match = jmp_pattern.search(line)
        if jmp_match and jmp_match.group(1) in defined_labels:
            line = line.replace("jmp", "jmp_loop")
        processed_lines.append(line)

    data.out_data = "\n".join(processed_lines)
    return er.EventHandlerReturnKind.SUCCESS


def prepare_abc_unflattened_gir(data: EventData):
    anon_map = getattr(data.context, "anonymous_func_to_scope", None) if data.context is not None else None
    data.out_data = prepare_code(anon_map).run(data.in_data)
    return er.EventHandlerReturnKind.SUCCESS


def find_abc_lex_vars(data: EventData):
    data.out_data = prepare_code().find_lex_var(data.in_data)
    return er.EventHandlerReturnKind.SUCCESS


def appstorage_read_and_write(data: EventData):
    frame: ComputeFrame = data.in_data.frame
    name_states = getattr(data.in_data, "name_states", None) or getattr(data.in_data, "receiver_states", None)
    args = getattr(data.in_data, "args", None)
    space = getattr(data.in_data, "space", None) or frame.symbol_state_space
    if not name_states or args is None:
        return er.config_event_unprocessed()
    positional_args = args.positional_args
    loader: Loader = frame.loader
    defined_symbol = data.in_data.defined_symbol

    if not positional_args:
        return er.config_event_unprocessed()
    arg0 = list(positional_args[0])
    if not arg0:
        return er.config_event_unprocessed()
    arg0_state = space[arg0[0].index_in_space]
    if not isinstance(arg0_state, State):
        return er.config_event_unprocessed()
    arg0_access_path = util.access_path_formatter(arg0_state.access_path)
    class_members = dict(loader.convert_class_id_to_members(1000086) or {})
    app_return = er.config_event_unprocessed()
    arg_index_set = set()
    if len(positional_args) >= 2:
        for arg in positional_args[1]:
            arg_index_set.add(arg.index_in_space)

    for state_index in name_states:
        state = space[state_index]
        if not isinstance(state, State):
            continue
        access_path = util.access_path_formatter(state.access_path)
        if access_path == "AppStorage.SetOrCreate(key, value)" and len(positional_args) >= 2:
            class_members[arg0_access_path] = arg_index_set
            loader.save_class_id_to_members(1000086, class_members)
            data.out_data = P2ResultFlag()
            app_return = er.config_block_event_requester(app_return)
            break
        elif access_path == "AppStorage.Get":
            read_members = loader.convert_class_id_to_members(1000086)
            if isinstance(read_members, dict) and arg0_access_path in read_members:
                defined_symbol.states = set(read_members[arg0_access_path])
                data.out_data = P2ResultFlag()
                app_return = er.config_block_event_requester(app_return)
            break
    return app_return


class AbcPlugin(EventHandlerManager):
    langs = ("abc",)

    def enable(self):
        self.on(EVENT_KIND.ORIGINAL_SOURCE_CODE_READY, preprocess_abc_loop)
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, add_var_decl.adjust_variable_decls, priority=0)
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, prepare_abc_unflattened_gir, priority=10)
        self.on(EVENT_KIND.GIR_LIST_GENERATED, find_abc_lex_vars, priority=10)
        self.on(EVENT_KIND.P2STATE_FIELD_READ_AFTER, this_field_read.read_from_this_class)
        self.on(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, this_field_write.write_to_this_class)
        self.on(EVENT_KIND.P2STATE_RETURN_STMT_AFTER, abc_arkui.model_ability_on_create_return)
        self.on(EVENT_KIND.P2STATE_CALL_STMT_BEFORE, appstorage_read_and_write)
        self.on(EVENT_KIND.P2STATE_NEW_OBJECT_AFTER, abc_arkui_component.model_arkui_component_parent)
