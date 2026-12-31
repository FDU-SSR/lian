#!/usr/bin/env python3
"""Language plugin for Python preprocessing and semantic hooks."""

import re

from lian.config.constants import EVENT_KIND
from lian.events import event_return as er
from lian.events.default_event_handlers import (
    add_var_decl,
    basic,
    this_field_read,
    this_field_write,
)
from lian.events.handler_template import EventData, EventHandlerManager
from lian.externs.modeling import python_call


def preprocess_python_import_statements(data: EventData):
    code = data.in_data
    lines = code.splitlines()
    replacements = {}
    processed_lines = []

    for line in lines:
        stripped_line = line.lstrip()
        leading_spaces = line[:len(line) - len(stripped_line)]

        if stripped_line.startswith("import "):
            import_names = re.sub(r"^import", "", stripped_line, count=1)
            import_names = [name.strip() for name in import_names.split(",")]
            new_imports = []
            for name in import_names:
                if "." in name:
                    new_name = name.replace(".", "_")
                    replacements[name] = new_name
                    new_imports.append(f"{leading_spaces}from {name} import {new_name}")
                else:
                    new_imports.append(f"{leading_spaces}import {name}")
            processed_lines.extend(new_imports)
        else:
            for old_name, new_name in replacements.items():
                old_name_esc = re.escape(old_name)
                if re.search(rf"\b{old_name_esc}\b", line):
                    line = re.sub(rf"\b{old_name_esc}\b", new_name, line)
            processed_lines.append(line)

    data.out_data = "\n".join(processed_lines)
    return er.EventHandlerReturnKind.SUCCESS


class PythonPlugin(EventHandlerManager):
    langs = ("python",)

    def enable(self):
        self.on(EVENT_KIND.ORIGINAL_SOURCE_CODE_READY, preprocess_python_import_statements)
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, basic.unify_python_self)
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, add_var_decl.adjust_variable_decls)
        self.on(EVENT_KIND.P2STATE_FIELD_READ_AFTER, this_field_read.read_from_this_class)
        self.on(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, this_field_write.write_to_this_class)
        self.on(EVENT_KIND.P2STATE_CALL_STMT_BEFORE, python_call.dispatch)
