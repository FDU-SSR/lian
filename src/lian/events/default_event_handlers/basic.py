#!/usr/bin/env python3

import re

from lian.events.handler_template import EventData
import lian.events.event_return as er
from lian.config.constants import (
    LIAN_INTERNAL
)

WORD_CHARACTERS_CONFIG = {
    'php'           : r'a-zA-Z0-9_$',
    'javascript'    : r'a-zA-Z0-9_$',

    "default"       : r'a-zA-Z0-9_'
}

THIS_NAME_CONFIG = {
    "php"           : "$this",
    "default"       : "this",
}

def replace_percent_symbol_in_mock(data: EventData):
    code = data.in_data
    pattern = r'([a-zA-Z0-9])%([a-zA-Z])'
    def replacement(match):
        a = match.group(1)
        b = match.group(2)
        return f'{a}_1_{b}'
    data.out_data = re.sub(pattern, replacement, code)

    return er.EventHandlerReturnKind.SUCCESS

def replace_this(obj, this_name):
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            if isinstance(item, (list, dict)):
                replace_this(item, this_name)
            elif isinstance(item, str) and item == this_name:
                obj[i] = LIAN_INTERNAL.THIS

    elif isinstance(obj, dict):
        for key, value in obj.items():
            if key == "attrs":
                continue

            if isinstance(value, (list, dict)):
                replace_this(value, this_name)
            elif isinstance(value, str) and value == this_name:
                obj[key] = LIAN_INTERNAL.THIS

def unify_this(data: EventData):
    code = data.in_data
    this_name = THIS_NAME_CONFIG.get(data.lang, THIS_NAME_CONFIG["default"])
    replace_this(code, this_name)
    data.out_data = code
    return er.EventHandlerReturnKind.SUCCESS

def find_python_method_first_parameter(method_decl):
    if "method_decl" not in method_decl:
        return ""
    method_decl = method_decl["method_decl"]
    if "attrs" in method_decl and "staticmethod" in method_decl["attrs"]:
        return ""
    if "parameters" in method_decl:
        parameters = method_decl["parameters"]
        counter = 0
        while counter < len(parameters):
            stmt = parameters[counter]
            if "parameter_decl" in stmt:
                method_decl["parameters"] = parameters[counter + 1 :]
                return stmt["parameter_decl"].get("name", "")

            counter += 1
    return ""

def adjust_python_self(obj, first_parameter_name = "", new_name = LIAN_INTERNAL.THIS, under_class_decl = False):
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            if isinstance(item, (list, dict)):
                adjust_python_self(item, first_parameter_name, new_name, under_class_decl)
            elif under_class_decl and isinstance(item, str) and item == first_parameter_name:
                obj[i] = LIAN_INTERNAL.THIS

    elif isinstance(obj, dict):
        if "class_decl" in obj:
            current_class = obj["class_decl"]
            if "methods" in current_class:
                for each_method in current_class["methods"]:
                    first_one = find_python_method_first_parameter(each_method)
                    method_body = each_method.get("method_decl", {}).get("body")
                    attrs = each_method.get("method_decl", {}).get("attrs") or ()
                    if first_one and method_body is not None and "staticmethod" not in attrs:
                        adjust_python_self(method_body, first_one, under_class_decl = True)
            if "nested" in current_class:
                adjust_python_self(current_class["nested"], first_parameter_name, new_name, False)

        elif "method_decl" in obj:
            method_dict = obj["method_decl"]
            if "body" in method_dict and "staticmethod" not in (method_dict.get("attrs") or ()):
                adjust_python_self(method_dict["body"])
        else:
            for key, value in obj.items():
                if key == "attrs":
                    continue
                if isinstance(value, (list, dict)):
                    adjust_python_self(value, first_parameter_name, new_name, under_class_decl)
                elif first_parameter_name and isinstance(value, str) and value == first_parameter_name:
                    obj[key] = LIAN_INTERNAL.THIS

def unify_python_self(data: EventData):
    code  = data.in_data
    adjust_python_self(code)
    data.out_data = code
    return er.EventHandlerReturnKind.SUCCESS

def add_main_func(data: EventData):
    in_data = data.in_data
    out_data = []
    top_stmts = []
    regular_stmts = []
    last_stmt_id = -1
    length = len(in_data)
    index = 0
    exclude_stmts = ("import_stmt", "from_import_stmt", "export_stmt", "type_alias_decl")

    while index < length:
        stmt = in_data[index]
        last_stmt_id = max(last_stmt_id, stmt["stmt_id"])
        if stmt["parent_stmt_id"] == 0:
            if stmt["operation"].endswith("_decl") or stmt["operation"] in exclude_stmts:
                # if stmt["operation"] == "method_decl":
                #     top_stmts.append(stmt)
                regular_stmts.append(stmt)
                index += 1
            else:
                top_stmts.append(stmt)
                index += 1
                while index < length and in_data[index]["parent_stmt_id"] != 0:
                    cur_top_stmt = in_data[index]
                    top_stmts.append(cur_top_stmt)
                    last_stmt_id = max(last_stmt_id, cur_top_stmt["stmt_id"])
                    index += 1
        else:
            regular_stmts.append(stmt)
            index += 1
    out_data = regular_stmts

    if len(top_stmts) == 0:
        return

    main_method_stmt_id = last_stmt_id + 1
    main_method_body_id = last_stmt_id + 2
    out_data.append({
        'operation': 'method_decl',
        'parent_stmt_id': 0,
        'stmt_id': main_method_stmt_id,
        'name': LIAN_INTERNAL.UNIT_INIT,
        'body': main_method_body_id
    })

    out_data.append({
        'operation': 'block_start',
        'stmt_id': main_method_body_id,
        'parent_stmt_id': main_method_stmt_id
    })

    for stmt in top_stmts:
        if stmt["parent_stmt_id"] == 0:
            stmt["parent_stmt_id"] = main_method_body_id
        out_data.append(stmt)

    out_data.append({
        'operation': 'block_end',
        'stmt_id': main_method_body_id,
        'parent_stmt_id': main_method_stmt_id
    })

    data.out_data = out_data
    return er.EventHandlerReturnKind.SUCCESS
