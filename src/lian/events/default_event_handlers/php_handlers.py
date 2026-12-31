#!/usr/bin/env python3
"""Language plugin for PHP source preprocessing and GIR normalization."""

import re

from lian.config.constants import EVENT_KIND
from lian.events import event_return as er
from lian.events.default_event_handlers import add_var_decl, basic
from lian.events.handler_template import EventData, EventHandlerManager


def remove_php_comments(data: EventData):
    code = data.in_data
    code = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), code, flags=re.DOTALL)
    code = re.sub(r"//.*?\n", "\n", code)
    data.out_data = code
    return er.EventHandlerReturnKind.SUCCESS


def preprocess_php_namespace(data: EventData):
    code = data.in_data
    pattern = r"^(?P<indent>\s*)namespace\s+(?P<name>[^;]+);(?P<after_indent>\s*)(?P<code>.*?)(?=\n\s*namespace\s+|\Z|\?>)"

    def replacer(match):
        indent = match.group("indent")
        name = match.group("name").strip()
        after_indent = match.group("after_indent")
        body = match.group("code").strip()
        return f"{indent}namespace {name} {{\n{indent}{after_indent}{body}\n{indent}}}\n"

    data.out_data = re.sub(pattern, replacer, code, flags=re.DOTALL | re.MULTILINE)
    return er.EventHandlerReturnKind.SUCCESS


def preprocess_php_namespace_2(data: EventData):
    code = data.in_data
    namespace_pattern = r"namespace\s+(\S+)\s*\{((?:(?!namespace\s+\S+\s*\{).)*)\}"

    def replacer(match):
        namespace_name = match.group(1)
        namespace_content = match.group(2).strip()
        pattern = r"\b(?<!\\)([a-zA-Z_][a-zA-Z0-9_]*(\\[a-zA-Z_][a-zA-Z0-9_]*))\b"

        def inner_replacer(inner_match):
            return f"\\{namespace_name}\\{inner_match.group(1)}"

        modified_content = re.sub(pattern, inner_replacer, namespace_content, flags=re.MULTILINE | re.DOTALL)
        return f"namespace {namespace_name} {{\n{modified_content}\n}}"

    data.out_data = re.sub(namespace_pattern, replacer, code, flags=re.MULTILINE | re.DOTALL)
    return er.EventHandlerReturnKind.SUCCESS


class PhpPlugin(EventHandlerManager):
    langs = ("php",)

    def enable(self):
        self.on(EVENT_KIND.ORIGINAL_SOURCE_CODE_READY, remove_php_comments, priority=-20)
        self.on(EVENT_KIND.ORIGINAL_SOURCE_CODE_READY, preprocess_php_namespace, priority=-10)
        self.on(EVENT_KIND.ORIGINAL_SOURCE_CODE_READY, preprocess_php_namespace_2, priority=0)
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, basic.unify_this)
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, add_var_decl.adjust_variable_decls)
