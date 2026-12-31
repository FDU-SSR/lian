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
    import_entry_re = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\s+as\s+[A-Za-z_]\w*)?$")

    for line in lines:
        stripped_line = line.lstrip()
        leading_spaces = line[:len(line) - len(stripped_line)]

        if stripped_line.startswith("import "):
            code_part, hash_sep, comment = stripped_line.partition("#")
            if code_part.rstrip().endswith("\\") or "(" in code_part or ";" in code_part:
                processed_lines.append(line)
                continue

            import_names = [name.strip() for name in code_part[len("import "):].split(",")]
            if not import_names or not all(import_entry_re.match(name) for name in import_names):
                processed_lines.append(line)
                continue

            new_imports = []
            for name in import_names:
                if "." in name and not re.search(r"\bas\b", name):
                    new_name = name.replace(".", "_")
                    replacements[name] = new_name
                    new_imports.append(f"from {name} import {new_name}")
                else:
                    new_imports.append(f"import {name}")

            suffix = f" {hash_sep}{comment}" if hash_sep else ""
            processed_lines.append(f"{leading_spaces}{'; '.join(new_imports)}{suffix}")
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
