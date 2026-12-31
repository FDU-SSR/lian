#!/usr/bin/env python3

import lian.lang.c_parser as c_parser
from lian.config import config
from lian.config.constants import LIAN_INTERNAL
from lian.lang.c_parser import _InitListCall, _ParseCall


class Parser(c_parser.Parser):
    IDENTIFIER_NODE_TYPES = c_parser.Parser.IDENTIFIER_NODE_TYPES | frozenset({
        "namespace_identifier",
        "auto",
        "destructor_name",
        "operator_name",
    })

    CPP_CAST_NAMES = frozenset({
        "static_cast",
        "dynamic_cast",
        "reinterpret_cast",
        "const_cast",
    })

    CLASS_TYPE_MAP = {
        "class_specifier": "class",
        "struct_specifier": "struct",
        "union_specifier": "union",
    }

    STRUCT_TYPE_MAP = CLASS_TYPE_MAP

    CPP_KEYWORD_MODIFIERS = frozenset({
        "virtual",
        "inline",
        "constexpr",
        "consteval",
        "constinit",
        "mutable",
        "friend",
        "static",
        "explicit",
    })

    CPP_MODIFIER_NODE_TYPES = (
        "virtual_specifier",
        "explicit_function_specifier",
        "noexcept",
        "ref_qualifier",
        "lambda_specifier",
    )

    CPP_PRIMITIVE_TYPES = frozenset({
        "void", "bool", "char", "wchar_t", "char8_t", "char16_t", "char32_t",
        "short", "int", "long", "float", "double", "signed", "unsigned", "auto",
        "int8_t", "int16_t", "int32_t", "int64_t",
        "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "size_t", "ssize_t", "ptrdiff_t", "uintptr_t", "intptr_t",
    })

    def init(self):
        super().init()
        self.class_bases_by_type = {}
        self._class_context_stack = []
        self._in_function_depth = 0

        self.CONSTANTS_MAP.update({
            "nullptr": LIAN_INTERNAL.NULL,
            "NULL": LIAN_INTERNAL.NULL,
        })

        self.LITERAL_MAP.update({
            "this": self.this_literal,
            "null": self.null_literal,
            "raw_string_literal": self.raw_string_literal,
            "user_defined_literal": self.user_defined_literal,
        })

        self.EXPRESSION_HANDLER_MAP.update({
            "qualified_identifier": self.qualified_identifier_expression,
            "new_expression": self.new_expression,
            "delete_expression": self.delete_expression,
            "lambda_expression": self.lambda_expression,
            "co_await_expression": self.co_await_expression,
            "fold_expression": self.fold_expression,
            "parameter_pack_expansion": self.parameter_pack_expansion,
            "template_function": self.template_function_expression,
            "condition_clause": self.condition_clause,
        })

        self.DECLARATION_HANDLER_MAP.update({
            "class_specifier": self.class_specifier,
            "struct_specifier": self.class_specifier,
            "union_specifier": self.class_specifier,
            "namespace_definition": self.namespace_definition,
            "template_declaration": self.template_declaration,
            "template_instantiation": self.ignore_declaration,
            "using_declaration": self.using_declaration,
            "alias_declaration": self.alias_declaration,
            "namespace_alias_definition": self.namespace_alias_definition,
            "linkage_specification": self.linkage_specification,
            "friend_declaration": self.ignore_declaration,
            "concept_definition": self.ignore_declaration,
            "static_assert_declaration": self.static_assert_declaration,
            "optional_parameter_declaration": self.parameter_declaration,
            "variadic_parameter_declaration": self.parameter_declaration,
            "explicit_object_parameter_declaration": self.explicit_object_parameter_declaration,
            "module_declaration": self.module_declaration,
            "import_declaration": self.import_declaration,
            "export_declaration": self.export_declaration,
            "enum_specifier": self.enum_declaration,
        })

        self.STATEMENT_HANDLER_MAP.update({
            "for_range_loop": self.for_range_loop,
            "try_statement": self.try_statement,
            "throw_statement": self.throw_statement,
            "co_return_statement": self.return_statement,
            "co_yield_statement": self.co_yield_statement,
        })

    # ---------- Shared C++ Helpers ----------

    def _strip_template_name(self, node):
        cur = node
        while cur is not None:
            if cur.type == "dependent_name":
                inner = self.first_named_child(cur)
                if inner is not None:
                    cur = inner
                    continue
            if cur.type in ("template_type", "template_function", "template_method"):
                name_node = self.find_child_by_field(cur, "name")
                if name_node is not None:
                    cur = name_node
                    continue
            break
        return self.read_node_text(cur) if cur is not None else ""

    def _extract_field_name(self, field_node):
        return self._strip_template_name(field_node)

    def _flatten_qualified_identifier(self, node):
        is_global = False
        segments = []
        cur = node
        while cur is not None and cur.type == "qualified_identifier":
            scope = self.find_child_by_field(cur, "scope")
            name_node = self.find_child_by_field(cur, "name")
            if scope is None:
                is_global = True
                if name_node is not None:
                    if name_node.type == "qualified_identifier":
                        cur = name_node
                        continue
                    segments.append(name_node)
                break
            segments.append(scope)
            if name_node is None:
                break
            if name_node.type == "qualified_identifier":
                cur = name_node
                continue
            segments.append(name_node)
            break
        return is_global, segments

    def _emit_qualified_prefix(self, segments, statements, node):
        if not segments:
            return ""
        cur = self._strip_template_name(segments[0])
        for seg in segments[1:]:
            field_name = self._strip_template_name(seg)
            tmp = self.tmp_variable()
            self.append_stmts(
                statements,
                node,
                {"field_read": {"target": tmp, "receiver_object": cur, "field": field_name}},
            )
            cur = tmp
        return cur

    def _format_qualified_name(self, node):
        if node is None:
            return ""
        if node.type == "qualified_identifier":
            _, segs = self._flatten_qualified_identifier(node)
            parts = []
            for seg in segs:
                if seg.type == "operator_cast":
                    cast_type = self.find_child_by_field(seg, "type")
                    type_text = self._format_qualified_name(cast_type) if cast_type else ""
                    parts.append(f"operator {type_text}".strip())
                else:
                    parts.append(self._strip_template_name(seg))
            return "::".join(p for p in parts if p)
        if node.type == "operator_cast":
            cast_type = self.find_child_by_field(node, "type")
            type_text = self._format_qualified_name(cast_type) if cast_type else ""
            return f"operator {type_text}".strip()
        if node.type in ("template_type", "template_function", "template_method", "dependent_name"):
            return self._strip_template_name(node)
        return self.read_node_text(node)

    def _next_declarator(self, node):
        nxt = super()._next_declarator(node)
        if nxt is not None:
            return nxt
        if node is not None and node.type in (
            "reference_declarator",
            "abstract_reference_declarator",
            "variadic_declarator",
            "pointer_type_declarator",
        ):
            return self.first_named_child(node)
        return None

    def extract_declarator_name(self, node):
        if node is None:
            return ""
        if node.type in ("qualified_identifier", "destructor_name", "operator_name", "operator_cast"):
            return self._format_qualified_name(node)
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type in ("qualified_identifier", "destructor_name", "operator_name", "operator_cast"):
                return self._format_qualified_name(current)
            if current.type in ("identifier", "type_identifier", "field_identifier"):
                return self.read_node_text(current)
            children = current.named_children
            if children:
                stack.extend(reversed(children))
        return ""

    def search_for_modifiers(self, input_node, modifiers):
        if input_node is None:
            return
        super().search_for_modifiers(input_node, modifiers)
        for node_type in self.CPP_MODIFIER_NODE_TYPES:
            for child in self.find_children_by_type(input_node, node_type):
                text = self.read_node_text(child).strip()
                if text and text not in modifiers:
                    modifiers.append(text)
        for child in input_node.children:
            if not child.is_named:
                text = self.read_node_text(child).strip()
                if text in self.CPP_KEYWORD_MODIFIERS and text not in modifiers:
                    modifiers.append(text)

    def _extract_reference_suffix(self, node):
        text = self.read_node_text(node).lstrip()
        if text.startswith("&&"):
            return "&&"
        if text.startswith("&"):
            return "&"
        return "&"

    def _extract_nested_namespace_parts(self, name_node):
        if name_node is None:
            return []
        if name_node.type == "nested_namespace_specifier":
            parts = [
                self.read_node_text(c)
                for c in name_node.named_children
                if not self.is_comment(c)
            ]
            return [p for p in parts if p]
        raw = self.read_node_text(name_node).strip()
        return [p.strip() for p in raw.split("::") if p.strip()]

    def _extract_template_arg_text(self, template_args_node):
        if template_args_node is None:
            return ""
        named = [c for c in template_args_node.named_children if not self.is_comment(c)]
        if not named:
            return ""
        return self.read_node_text(named[0]).strip()

    def _unwrap_structured_binding(self, declarator):
        cur = declarator
        while cur is not None:
            if cur.type == "structured_binding_declarator":
                return cur
            if cur.type in ("reference_declarator", "parenthesized_declarator"):
                cur = self.first_named_child(cur)
                continue
            break
        return None

    def _emit_structured_binding(self, node, binding_node, source_expr, statements):
        names = [
            self.read_node_text(c)
            for c in binding_node.named_children
            if not self.is_comment(c)
        ]
        if not names:
            return source_expr
        last_name = ""
        for idx, ident in enumerate(names):
            if not ident:
                continue
            self.append_stmts(
                statements,
                node,
                {"variable_decl": {"attrs": [], "data_type": "auto", "name": ident}},
            )
            self.append_stmts(
                statements,
                node,
                {"array_read": {"target": ident, "array": source_expr, "index": str(idx)}},
            )
            last_name = ident
        return last_name or source_expr

    def _is_cpp_value_class_type(self, type_node, shadow_type):
        if type_node is None or not shadow_type:
            return False
        if shadow_type.endswith(("*", "&")) or "[" in shadow_type:
            return False
        if type_node.type in ("primitive_type", "placeholder_type_specifier", "enum_specifier"):
            return False
        base = shadow_type.split("::")[-1].strip()
        if base in self.CPP_PRIMITIVE_TYPES:
            return False
        return True

    def _parse_arg_list(self, args_node, statements):
        arg_list = []
        if args_node is None or args_node.named_child_count == 0:
            return arg_list
        for child in args_node.named_children:
            if self.is_comment(child):
                continue
            arg_val = yield _ParseCall(child, statements)
            if arg_val is not None:
                arg_list.append(arg_val)
        return arg_list

    # ---------- Literals ----------

    def null_literal(self, node, statements, replacement):
        return LIAN_INTERNAL.NULL

    def raw_string_literal(self, node, statements, replacement):
        return self.read_node_text(node)

    def user_defined_literal(self, node, statements, replacement):
        for child in node.named_children:
            if child.type in ("number_literal", "string_literal", "raw_string_literal", "char_literal"):
                return (yield _ParseCall(child, statements, replacement))
        return self.read_node_text(node)

    def concatenated_string(self, node, statements, replacement):
        replacement = []
        ret = ""
        for child in node.named_children:
            if child.type == "string_literal":
                parsed = yield _ParseCall(child, statements, replacement)
                q = parsed.find('"')
                if q != -1 and parsed.endswith('"'):
                    ret += parsed[q + 1:-1]
                else:
                    ret += parsed[1:-1]
            elif child.type == "raw_string_literal":
                content = self.find_child_by_type(child, "raw_string_content")
                if content is not None:
                    ret += self.read_node_text(content)
                else:
                    ret += self.read_node_text(child)

        if replacement:
            for expr, value in replacement:
                ret = ret.replace(self.read_node_text(expr), value)

        ret = self.handle_hex_string(ret)
        return self.escape_string(ret)

    # ---------- Expressions ----------

    def qualified_identifier_expression(self, node, statements):
        _, segs = self._flatten_qualified_identifier(node)
        if not segs:
            return ""
        if len(segs) == 1:
            return self._strip_template_name(segs[0])
        receiver = self._emit_qualified_prefix(segs[:-1], statements, node)
        field_name = self._strip_template_name(segs[-1])
        tmp = self.tmp_variable()
        self.append_stmts(
            statements,
            node,
            {"field_read": {"target": tmp, "receiver_object": receiver, "field": field_name}},
        )
        return tmp

    def _assign_qualified_identifier(self, node, left, shadow_operator, shadow_right, statements):
        _, segs = self._flatten_qualified_identifier(left)
        if not segs:
            return shadow_right
        if len(segs) == 1:
            name = self._strip_template_name(segs[0])
            if not shadow_operator:
                self.append_stmts(statements, node, {"assign_stmt": {"target": name, "operand": shadow_right}})
            else:
                self.append_stmts(
                    statements,
                    node,
                    {"assign_stmt": {"target": name, "operator": shadow_operator, "operand": name, "operand2": shadow_right}},
                )
            return name

        receiver = self._emit_qualified_prefix(segs[:-1], statements, left)
        field_name = self._strip_template_name(segs[-1])
        if not shadow_operator:
            self.append_stmts(
                statements,
                node,
                {"field_write": {"receiver_object": receiver, "field": field_name, "source": shadow_right}},
            )
            return shadow_right

        tmp_var = self.tmp_variable()
        self.append_stmts(
            statements,
            node,
            {"field_read": {"target": tmp_var, "receiver_object": receiver, "field": field_name}},
        )
        tmp_var2 = self.tmp_variable()
        self.append_stmts(
            statements,
            node,
            {"assign_stmt": {"target": tmp_var2, "operator": shadow_operator, "operand": tmp_var, "operand2": shadow_right}},
        )
        self.append_stmts(
            statements,
            node,
            {"field_write": {"receiver_object": receiver, "field": field_name, "source": tmp_var2}},
        )
        return tmp_var2

    def template_function_expression(self, node, statements):
        return self._strip_template_name(node)

    def call_expression(self, node, statements):
        function = self.find_child_by_field(node, "function")
        arguments = self.find_child_by_field(node, "arguments")

        # Unwrap (a.*pmf)(1) where parenthesized_expression wraps a field_expression.
        if function is not None and function.type == "parenthesized_expression":
            inner = self.first_named_child(function)
            if inner is not None and inner.type == "field_expression":
                function = inner

        # C++ named casts: static_cast<T>(x), dynamic_cast<T>(x), reinterpret_cast<T>(x), const_cast<T>(x).
        if function is not None and function.type == "template_function":
            base_name = self._strip_template_name(function)
            if base_name in self.CPP_CAST_NAMES:
                arg_list = yield from self._parse_arg_list(arguments, statements)
                cast_type = self._extract_template_arg_text(self.find_child_by_field(function, "arguments"))
                src = arg_list[0] if arg_list else ""
                tmp = self.tmp_variable()
                self.append_stmts(
                    statements,
                    node,
                    {"type_cast_stmt": {"target": tmp, "data_type": cast_type, "source": src}},
                )
                return tmp

        # Functional primitive cast: int(x).
        if function is not None and function.type == "primitive_type":
            arg_list = yield from self._parse_arg_list(arguments, statements)
            src = arg_list[0] if arg_list else ""
            tmp = self.tmp_variable()
            self.append_stmts(
                statements,
                node,
                {"type_cast_stmt": {"target": tmp, "data_type": self.read_node_text(function), "source": src}},
            )
            return tmp

        is_object_call = False
        shadow_object = None
        shadow_field = None
        shadow_name = None

        if function is not None and function.type == "field_expression":
            shadow_object = yield _ParseCall(self.find_child_by_field(function, "argument"), statements)
            shadow_field = self._extract_field_name(self.find_child_by_field(function, "field"))
            is_object_call = True
        elif function is not None and function.type == "qualified_identifier":
            _, segs = self._flatten_qualified_identifier(function)
            if len(segs) == 1:
                shadow_name = self._strip_template_name(segs[0])
            elif len(segs) >= 2:
                shadow_object = self._emit_qualified_prefix(segs[:-1], statements, node)
                shadow_field = self._strip_template_name(segs[-1])
                is_object_call = True
            else:
                shadow_name = self._format_qualified_name(function)
        elif function is not None and function.type == "template_function":
            shadow_name = self._strip_template_name(function)
        else:
            shadow_name = yield _ParseCall(function, statements)

        arg_list = yield from self._parse_arg_list(arguments, statements)

        tmp_return = self.tmp_variable()
        if is_object_call:
            self.append_stmts(
                statements,
                node,
                {"object_call_stmt": {"target": tmp_return, "receiver": shadow_object, "name": shadow_field, "positional_args": arg_list}},
            )
        else:
            self.append_stmts(
                statements,
                node,
                {"call_stmt": {"target": tmp_return, "name": shadow_name, "positional_args": arg_list}},
            )
        return tmp_return

    def new_expression(self, node, statements):
        placement = self.find_child_by_field(node, "placement")
        if placement is not None:
            yield from self._parse_arg_list(placement, statements)

        type_node = self.find_child_by_field(node, "type")
        base_type = self._format_qualified_name(type_node) if type_node is not None else ""
        new_decl = self.find_child_by_field(node, "declarator")
        if new_decl is None:
            new_decl = self.find_child_by_type(node, "new_declarator")
        args_node = self.find_child_by_field(node, "arguments")

        tmp = self.tmp_variable()
        if new_decl is not None:
            len_node = self.find_child_by_field(new_decl, "length")
            if len_node is None:
                len_node = self.first_named_child(new_decl)
            payload = {"data_type": base_type, "target": tmp}
            if len_node is not None:
                shadow_len = yield _ParseCall(len_node, statements)
                if shadow_len != "" and shadow_len is not None:
                    payload["length"] = shadow_len
            self.append_stmts(statements, node, {"new_array": payload})
            if args_node is not None:
                index = 0
                for child in args_node.named_children:
                    if self.is_comment(child):
                        continue
                    if index >= config.MAX_ARRAY_LEN and self.is_pure_literal_initializer_node(child):
                        index += 1
                        continue
                    val = yield _ParseCall(child, statements)
                    self.append_stmts(
                        statements,
                        node,
                        {"array_write": {"array": tmp, "index": str(index), "source": val}},
                    )
                    index += 1
            return tmp

        arg_list = yield from self._parse_arg_list(args_node, statements)
        self.append_stmts(
            statements,
            node,
            {"new_object": {"data_type": base_type, "positional_args": arg_list, "target": tmp}},
        )
        return tmp

    def delete_expression(self, node, statements):
        target = self.first_named_child(node)
        shadow_target = (yield _ParseCall(target, statements)) if target is not None else ""
        self.append_stmts(statements, node, {"del_stmt": {"name": shadow_target}})
        return ""

    def lambda_expression(self, node, statements):
        tmp_func = self.tmp_method()
        attrs = ["lambda"]
        params = []
        body_stmts = []
        ret_type = ""
        type_params = ""

        captures = self.find_child_by_field(node, "captures")
        if captures is not None:
            for cap in captures.named_children:
                if cap.type == "lambda_capture_initializer":
                    left = self.find_child_by_field(cap, "left")
                    right = self.find_child_by_field(cap, "right")
                    cap_name = self.read_node_text(left) if left is not None else ""
                    cap_val = (yield _ParseCall(right, statements)) if right is not None else ""
                    if cap_name:
                        body_stmts.append({"variable_decl": {"attrs": [], "data_type": "auto", "name": cap_name}})
                        body_stmts.append({"assign_stmt": {"target": cap_name, "operand": cap_val}})

        tparams_node = self.find_child_by_field(node, "template_parameters")
        if tparams_node is not None:
            raw_tparams = self.read_node_text(tparams_node).strip()
            type_params = raw_tparams[1:-1].strip() if raw_tparams.startswith("<") and raw_tparams.endswith(">") else raw_tparams

        # Handles both PyPI abstract_function_declarator and bundled cpp.so lambda_declarator.
        decl = self.find_child_by_field(node, "declarator")
        if decl is not None:
            self.search_for_modifiers(decl, attrs)
            param_list = self.find_child_by_field(decl, "parameters")
            if param_list is not None:
                for p in param_list.named_children:
                    if not self.is_comment(p):
                        yield _ParseCall(p, params)
            trailing = self.find_child_by_type(decl, "trailing_return_type")
            if trailing is not None:
                t_inner = self.first_named_child(trailing)
                ret_type = self.read_node_text(t_inner) if t_inner is not None else ""

        body = self.find_child_by_field(node, "body")
        if body is not None:
            self._in_function_depth += 1
            try:
                yield _ParseCall(body, body_stmts)
            finally:
                self._in_function_depth -= 1

        method_payload = {
            "attrs": attrs,
            "data_type": ret_type,
            "name": tmp_func,
            "parameters": params,
            "body": body_stmts,
        }
        if type_params:
            method_payload["type_parameters"] = type_params
        self.append_stmts(statements, node, {"method_decl": method_payload})
        return tmp_func

    def condition_clause(self, node, statements):
        init = self.find_child_by_field(node, "initializer")
        if init is not None:
            yield _ParseCall(init, statements)
        value = self.find_child_by_field(node, "value")
        if value is not None:
            return (yield _ParseCall(value, statements))
        return ""

    def co_await_expression(self, node, statements):
        arg = self.find_child_by_field(node, "argument") or self.first_named_child(node)
        val = (yield _ParseCall(arg, statements)) if arg is not None else ""
        tmp = self.tmp_variable()
        self.append_stmts(statements, node, {"await_stmt": {"target": tmp, "operand": val}})
        return tmp

    def fold_expression(self, node, statements):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")
        shadow_left = (yield _ParseCall(left, statements)) if left is not None else None
        shadow_right = (yield _ParseCall(right, statements)) if right is not None else None
        if shadow_left is not None and shadow_right is not None:
            op_node = self.find_child_by_field(node, "operator")
            op = self.read_node_text(op_node) if op_node is not None else ""
            tmp = self.tmp_variable()
            self.append_stmts(
                statements,
                node,
                {"assign_stmt": {"target": tmp, "operator": op, "operand": shadow_left, "operand2": shadow_right}},
            )
            return tmp
        return shadow_left if shadow_left is not None else (shadow_right or "")

    def parameter_pack_expansion(self, node, statements):
        pattern = self.find_child_by_field(node, "pattern") or self.first_named_child(node)
        if pattern is not None:
            return (yield _ParseCall(pattern, statements))
        return ""

    # ---------- Declarations ----------

    def ignore_declaration(self, node, statements):
        return ""

    def _route_member_stmts(self, sub_stmts, gir_node, init_body, static_init_body, access):
        for stmt in sub_stmts:
            if not isinstance(stmt, dict) or not stmt:
                continue
            op = next(iter(stmt))
            payload = stmt[op]
            if op == "method_decl":
                if isinstance(payload, dict) and access:
                    attrs = payload.setdefault("attrs", [])
                    if isinstance(attrs, list) and access not in attrs:
                        attrs.append(access)
                gir_node["methods"].append(stmt)
            elif op == "variable_decl":
                if isinstance(payload, dict) and access:
                    attrs = payload.setdefault("attrs", [])
                    if isinstance(attrs, list) and access not in attrs:
                        attrs.append(access)
                gir_node["fields"].append(stmt)
            elif op == "assign_stmt":
                target = payload.get("target")
                operand = payload.get("operand")
                if target and operand is not None and "operator" not in payload:
                    if static_init_body is not None:
                        static_init_body.append(stmt)
                    else:
                        init_body.append({
                            "field_write": {
                                "receiver_object": LIAN_INTERNAL.THIS,
                                "field": target,
                                "source": operand,
                            }
                        })
                else:
                    init_body.append(stmt)
            elif op in ("class_decl", "struct_decl", "union_decl", "enum_decl", "type_alias_decl", "import_stmt", "from_import_stmt"):
                gir_node["nested"].append(stmt)
            else:
                init_body.append(stmt)

    def _parse_class_field_declaration(self, field_decl, gir_node, init_body, static_init_body, current_access):
        # Pure method prototypes or declarations inside classes: skip.
        declarators = self.find_children_by_field(field_decl, "declarator")
        decl_type = self.find_child_by_field(field_decl, "type")
        if decl_type is None:
            return

        if not declarators:
            if decl_type.type in ("class_specifier", "struct_specifier", "union_specifier", "enum_specifier"):
                nested_stmts = []
                yield _ParseCall(decl_type, nested_stmts)
                gir_node["nested"].extend(nested_stmts)
            return

        attrs = [current_access]
        self.search_for_modifiers(field_decl, attrs)
        is_static = "static" in attrs
        if decl_type.type in ("struct_specifier", "class_specifier"):
            attrs.append(self.CLASS_TYPE_MAP[decl_type.type])
        elif decl_type.type == "union_specifier":
            attrs.append("union")

        if decl_type.type in ("class_specifier", "struct_specifier", "union_specifier") and self.find_child_by_field(decl_type, "body"):
            nested_stmts = []
            shadow_decl_type = yield _ParseCall(decl_type, nested_stmts)
            gir_node["nested"].extend(nested_stmts)
        else:
            shadow_decl_type = self._format_qualified_name(decl_type)

        default_val_node = self.find_child_by_field(field_decl, "default_value")
        target_init = static_init_body if is_static else init_body

        for declarator in declarators:
            if declarator.type == "function_declarator" or self.find_first_node_by_type(declarator, "function_declarator") is not None:
                if self.extract_function_pointer_declarator(declarator, shadow_decl_type) is None:
                    continue

            type_attr = []
            shadow_decl_type_copy = shadow_decl_type
            attr_copy = attrs.copy()
            cur_decl = declarator
            while cur_decl is not None:
                child_decl = self._next_declarator(cur_decl)
                if cur_decl.type == "pointer_declarator":
                    shadow_decl_type_copy += "*"
                    type_attr = ["pointer"]
                elif cur_decl.type == "reference_declarator":
                    shadow_decl_type_copy += self._extract_reference_suffix(cur_decl)
                    type_attr = ["reference"]
                elif cur_decl.type == "array_declarator":
                    if type_attr != ["array"]:
                        shadow_decl_type_copy += self.array_declarator_suffix(cur_decl)
                        type_attr = ["array"]
                if child_decl is None:
                    break
                cur_decl = child_decl

            field_name = self.extract_declarator_name(declarator)
            if not field_name:
                continue
            attr_copy.extend(type_attr)
            self.append_stmts(
                gir_node["fields"],
                field_decl,
                {"variable_decl": {"attrs": attr_copy, "data_type": shadow_decl_type_copy, "name": field_name}},
            )
            if default_val_node is not None and len(declarators) == 1:
                val = yield _ParseCall(default_val_node, target_init)
                if is_static:
                    self.append_stmts(
                        target_init,
                        field_decl,
                        {"assign_stmt": {"target": field_name, "operand": val}},
                    )
                else:
                    self.append_stmts(
                        target_init,
                        field_decl,
                        {"field_write": {"receiver_object": LIAN_INTERNAL.THIS, "field": field_name, "source": val}},
                    )

    def class_specifier(self, node, statements):
        name_node = self.find_child_by_field(node, "name")
        clean_name = self._format_qualified_name(name_node) if name_node is not None else ""
        body = self.find_child_by_field(node, "body")
        if body is None:
            return clean_name

        kind = self.CLASS_TYPE_MAP.get(node.type, "class")
        attrs = [kind]
        self.search_for_modifiers(node, attrs)
        shadow_name = clean_name or self.tmp_class()

        supers = []
        base_simple_names = set()
        base_clause = self.find_child_by_type(node, "base_class_clause")
        if base_clause is not None:
            for child in base_clause.named_children:
                if self.is_comment(child) or child.type == "access_specifier":
                    continue
                base_name = self._format_qualified_name(child)
                if base_name:
                    supers.append(base_name)
                    base_simple_names.add(base_name.split("::")[-1])

        gir_node = {
            "attrs": attrs,
            "name": shadow_name,
            "supers": supers,
            "fields": [],
            "methods": [],
            "nested": [],
        }
        init_body = []
        static_init_body = []
        current_access = "private" if node.type == "class_specifier" else "public"

        self._class_context_stack.append((shadow_name, base_simple_names))
        try:
            for child in body.named_children:
                ctype = child.type
                if self.is_comment(child):
                    continue
                if ctype == "access_specifier":
                    acc = self.read_node_text(child).rstrip(":").strip()
                    if acc in ("public", "private", "protected"):
                        current_access = acc
                elif ctype == "field_declaration":
                    yield from self._parse_class_field_declaration(
                        child, gir_node, init_body, static_init_body, current_access
                    )
                elif ctype == "function_definition":
                    sub = []
                    yield _ParseCall(child, sub)
                    self._route_member_stmts(sub, gir_node, init_body, None, current_access)
                elif ctype == "template_declaration":
                    sub = []
                    yield _ParseCall(child, sub)
                    self._route_member_stmts(sub, gir_node, init_body, None, current_access)
                elif ctype in (
                    "class_specifier", "struct_specifier", "union_specifier",
                    "enum_specifier", "type_definition", "alias_declaration", "using_declaration",
                ):
                    sub = []
                    yield _ParseCall(child, sub)
                    gir_node["nested"].extend(sub)
                elif ctype == "declaration":
                    sub = []
                    yield _ParseCall(child, sub)
                    is_static = any(
                        self.read_node_text(c).strip() == "static"
                        for c in child.children
                        if not c.is_named
                    )
                    self._route_member_stmts(
                        sub, gir_node, init_body, static_init_body if is_static else None, current_access
                    )
                elif ctype in ("friend_declaration", "static_assert_declaration", "default_method_clause", "delete_method_clause"):
                    continue
                else:
                    sub = []
                    yield _ParseCall(child, sub)
                    self._route_member_stmts(sub, gir_node, init_body, None, current_access)
        finally:
            self._class_context_stack.pop()

        if init_body:
            gir_node["methods"].insert(0, {"method_decl": {"name": LIAN_INTERNAL.CLASS_INIT, "body": init_body}})
        if static_init_body:
            gir_node["methods"].insert(0, {"method_decl": {"name": LIAN_INTERNAL.CLASS_STATIC_INIT, "body": static_init_body}})

        self.struct_fields_by_type[shadow_name] = self.get_struct_field_names(gir_node)
        self.class_bases_by_type[shadow_name] = base_simple_names
        self.append_stmts(statements, node, {f"{kind}_decl": gir_node})
        return shadow_name

    def _parse_member_initializer_list(self, init_list_node, owner_class, new_body):
        if init_list_node is None:
            return
        bases = set()
        if owner_class and owner_class in self.class_bases_by_type:
            bases.update(self.class_bases_by_type[owner_class])
        if self._class_context_stack:
            bases.update(self._class_context_stack[-1][1])

        for fi in self.find_children_by_type(init_list_node, "field_initializer"):
            named = [c for c in fi.named_children if not self.is_comment(c)]
            if not named:
                continue
            target_node = named[0]
            args_node = named[1] if len(named) > 1 else None
            target_name = self._format_qualified_name(target_node)
            simple_name = target_name.split("::")[-1]
            arg_list = yield from self._parse_arg_list(args_node, new_body)

            if simple_name in bases or ("::" in target_name and simple_name != owner_class):
                tmp = self.tmp_variable()
                self.append_stmts(
                    new_body,
                    fi,
                    {"call_stmt": {"target": tmp, "name": target_name, "positional_args": arg_list}},
                )
            else:
                if len(arg_list) == 1:
                    src = arg_list[0]
                elif len(arg_list) > 1:
                    tmp = self.tmp_variable()
                    self.append_stmts(
                        new_body,
                        fi,
                        {"call_stmt": {"target": tmp, "name": simple_name, "positional_args": arg_list}},
                    )
                    src = tmp
                else:
                    src = ""
                self.append_stmts(
                    new_body,
                    fi,
                    {"field_write": {"receiver_object": LIAN_INTERNAL.THIS, "field": simple_name, "source": src}},
                )

    def _find_operator_cast_info(self, func_decl):
        if func_decl is None:
            return None, None
        if func_decl.type == "operator_cast":
            return "", func_decl
        if func_decl.type == "qualified_identifier":
            _, segs = self._flatten_qualified_identifier(func_decl)
            if segs and segs[-1].type == "operator_cast":
                prefix = "::".join(self._strip_template_name(s) for s in segs[:-1])
                return prefix, segs[-1]
        return None, None

    def function_declaration(self, node, statements):
        modifiers = []
        self.search_for_modifiers(node, modifiers)
        func_decl = self.find_child_by_field(node, "declarator")
        if not func_decl:
            return
        if attr_spec := self.find_child_by_type(func_decl, "attribute_specifier"):
            attr_arg_list = self.find_child_by_type(attr_spec, "argument_list")
            if attr_arg_list is not None and attr_arg_list.named_child_count > 0:
                for a in attr_arg_list.named_children:
                    shadow_a = yield _ParseCall(a, statements)
                    if shadow_a:
                        modifiers.append(shadow_a)

        # Handle C++ conversion operators: operator bool() const / Foo::operator int()
        op_prefix, op_cast = self._find_operator_cast_info(func_decl)
        if op_cast is not None:
            cast_type_node = self.find_child_by_field(op_cast, "type")
            cast_type = self._format_qualified_name(cast_type_node) if cast_type_node is not None else ""
            shadow_name = f"{op_prefix}::operator {cast_type}" if op_prefix else f"operator {cast_type}"
            abs_fn = self.find_child_by_field(op_cast, "declarator")
            all_parameters = []
            if abs_fn is not None:
                self.search_for_modifiers(abs_fn, modifiers)
                params = self.find_child_by_field(abs_fn, "parameters")
                if params is not None:
                    for p in params.named_children:
                        if not self.is_comment(p):
                            yield _ParseCall(p, all_parameters)
            new_body = []
            body = self.find_child_by_field(node, "body")
            if body is not None:
                self._in_function_depth += 1
                try:
                    yield _ParseCall(body, new_body)
                finally:
                    self._in_function_depth -= 1
            self.append_stmts(
                statements,
                node,
                {"method_decl": {
                    "attrs": modifiers,
                    "data_type": cast_type,
                    "name": shadow_name,
                    "parameters": all_parameters,
                    "body": new_body,
                }},
            )
            return

        # Older C grammars GNU __attribute__ workaround.
        probe = func_decl
        while probe is not None and probe.type != "function_declarator":
            probe = self._next_declarator(probe)
        if probe is not None:
            pname = self.find_child_by_field(probe, "declarator")
            call = self.find_child_by_type(probe, "call_expression")
            if pname is not None and self.read_node_text(pname) == "__attribute__" and call is not None:
                attribute = node.text[probe.start_byte - node.start_byte:call.start_byte - node.start_byte]
                modifiers.append(attribute.decode("utf8").strip())
                start = probe.start_byte - node.start_byte
                end = call.start_byte - node.start_byte
                source = node.text[:start] + b" " * (end - start) + node.text[end:]
                row, column = node.start_point
                tree = self.ast_parser.parse(b"\n" * row + b" " * column + source)
                node = tree.root_node.named_children[0]

        mytype = self.find_child_by_field(node, "type")
        shadow_type = self._format_qualified_name(mytype) if mytype is not None else ""

        child = self.find_child_by_field(node, "declarator")
        while child is not None and child.type != "function_declarator":
            if child.type == "pointer_declarator":
                shadow_type += "*"
                if LIAN_INTERNAL.POINTER not in modifiers:
                    modifiers.append(LIAN_INTERNAL.POINTER)
            elif child.type == "reference_declarator":
                shadow_type += self._extract_reference_suffix(child)
                if "reference" not in modifiers:
                    modifiers.append("reference")
            child = self._next_declarator(child)
        if child is None:
            return

        self.search_for_modifiers(child, modifiers)
        trailing = self.find_child_by_type(child, "trailing_return_type")
        if trailing is not None:
            t_inner = self.first_named_child(trailing)
            if t_inner is not None:
                shadow_type = self.read_node_text(t_inner).strip()

        name_node = self.find_child_by_field(child, "declarator")
        if name_node is None:
            return
        shadow_name = self._format_qualified_name(name_node)
        owner_class = shadow_name.split("::")[-2] if "::" in shadow_name else (
            self._class_context_stack[-1][0] if self._class_context_stack else ""
        )

        all_parameters = []
        parameters = self.find_child_by_field(child, "parameters")
        if parameters is not None and parameters.named_child_count > 0:
            for p in parameters.named_children:
                if not self.is_comment(p):
                    yield _ParseCall(p, all_parameters)

        new_body = []
        if self.find_child_by_type(node, "default_method_clause") is not None:
            if "default" not in modifiers:
                modifiers.append("default")
        elif self.find_child_by_type(node, "delete_method_clause") is not None:
            if "delete" not in modifiers:
                modifiers.append("delete")
        else:
            init_list = self.find_child_by_type(node, "field_initializer_list")
            if init_list is not None:
                yield from self._parse_member_initializer_list(init_list, owner_class, new_body)
            body = self.find_child_by_field(node, "body")
            if body is not None:
                self._in_function_depth += 1
                try:
                    yield _ParseCall(body, new_body)
                finally:
                    self._in_function_depth -= 1

        self.append_stmts(
            statements,
            node,
            {"method_decl": {
                "attrs": modifiers,
                "data_type": shadow_type,
                "name": shadow_name,
                "parameters": all_parameters,
                "body": new_body,
            }},
        )

    def explicit_object_parameter_declaration(self, node, statements):
        inner = self.find_child_by_type(node, "parameter_declaration")
        if inner is None:
            return
        sub = []
        yield _ParseCall(inner, sub)
        for stmt in sub:
            if "parameter_decl" in stmt:
                attrs = stmt["parameter_decl"].setdefault("attrs", [])
                if "explicit_this" not in attrs:
                    attrs.append("explicit_this")
        statements.extend(sub)

    def parameter_declaration(self, node, statements):
        modifiers = []
        type_modifiers = []
        self.search_for_modifiers(node, modifiers)

        mytype = self.find_child_by_field(node, "type")
        if mytype is None:
            return
        shadow_type = self._format_qualified_name(mytype)
        if mytype.type == "struct_specifier":
            type_modifiers = ["struct"]
            shadow_type = shadow_type.replace("struct ", "")
        elif mytype.type == "class_specifier":
            type_modifiers = ["class"]
            shadow_type = shadow_type.replace("class ", "")
        elif mytype.type == "union_specifier":
            type_modifiers = ["union"]
            shadow_type = shadow_type.replace("union ", "")
        elif mytype.type == "enum_specifier":
            type_modifiers = ["enum"]
            shadow_type = shadow_type.replace("enum ", "")

        declarator = self.find_child_by_field(node, "declarator")
        if declarator is not None:
            cur = declarator
            while child_declarator := self._next_declarator(cur):
                if child_declarator.type == "function_declarator" and not self.find_child_by_field_type(
                    child_declarator, "declarator", "pointer_declarator"
                ):
                    break
                self.search_for_modifiers(cur, modifiers)
                if cur.type in ("array_declarator", "abstract_array_declarator"):
                    shadow_type += "[]"
                    type_modifiers = ["array"]
                elif cur.type in ("pointer_declarator", "abstract_pointer_declarator"):
                    shadow_type += "*"
                    type_modifiers = ["pointer"]
                elif cur.type in ("reference_declarator", "abstract_reference_declarator"):
                    shadow_type += self._extract_reference_suffix(cur)
                    type_modifiers = ["reference"]
                elif cur.type == "variadic_declarator":
                    if LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER not in modifiers:
                        modifiers.append(LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER)
                elif cur.type == "function_declarator":
                    fn_ptr = self.find_child_by_field_type(cur, "declarator", "pointer_declarator")
                    if not fn_ptr:
                        break
                    shadow_type += self.read_node_text(cur)
                    type_modifiers = ["pointer"]
                    cur = fn_ptr
                    continue
                cur = child_declarator

            if cur.type in ("abstract_array_declarator", "array_declarator"):
                shadow_type += "[]"
                type_modifiers = ["array"]
            elif cur.type in ("abstract_pointer_declarator", "pointer_declarator"):
                shadow_type += "*"
                type_modifiers = ["pointer"]
            elif cur.type in ("abstract_reference_declarator", "reference_declarator"):
                shadow_type += self._extract_reference_suffix(cur)
                type_modifiers = ["reference"]
            elif cur.type == "variadic_declarator":
                if LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER not in modifiers:
                    modifiers.append(LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER)

        shadow_name = self.extract_declarator_name(declarator)
        if not shadow_name and declarator is not None and not declarator.type.startswith("abstract_"):
            shadow_name = self.read_node_text(declarator)

        modifiers.extend(type_modifiers)
        payload = {"attrs": modifiers, "data_type": shadow_type, "name": shadow_name}

        default_val = self.find_child_by_field(node, "default_value")
        if default_val is not None:
            shadow_default = yield _ParseCall(default_val, statements)
            if shadow_default is not None and shadow_default != "":
                payload["default_value"] = shadow_default

        self.append_stmts(statements, node, {"parameter_decl": payload})

    def _try_extract_vexing_parse_ctor_args(self, node, func_decl, mytype, shadow_type):
        if self._in_function_depth <= 0 or func_decl.type != "function_declarator":
            return None, None
        if not self._is_cpp_value_class_type(mytype, shadow_type):
            return None, None
        name_node = self.find_child_by_field(func_decl, "declarator")
        params_node = self.find_child_by_field(func_decl, "parameters")
        if name_node is None or params_node is None or name_node.type != "identifier":
            return None, None
        named_params = [c for c in params_node.named_children if not self.is_comment(c)]
        if not named_params:
            return None, None
        args = []
        for p in named_params:
            if p.type != "parameter_declaration":
                return None, None
            if self.find_child_by_field(p, "declarator") is not None:
                return None, None
            p_type = self.find_child_by_field(p, "type")
            if p_type is None or p_type.type in ("primitive_type", "struct_specifier", "class_specifier", "union_specifier", "enum_specifier"):
                return None, None
            arg_text = self._format_qualified_name(p_type)
            if not arg_text:
                return None, None
            args.append(arg_text)
        return self.read_node_text(name_node), args

    def variable_declaration(self, node, statements):
        modifiers = []
        self.search_for_modifiers(node, modifiers)
        mytype = self.find_child_by_field(node, "type")
        if mytype is None:
            return ""

        shadow_mytype = self._format_qualified_name(mytype)
        self.search_for_modifiers(mytype, modifiers)
        if mytype.type == "enum_specifier":
            shadow_mytype = yield _ParseCall(mytype, statements)
        elif mytype.type in ("class_specifier", "struct_specifier", "union_specifier"):
            shadow_mytype = yield _ParseCall(mytype, statements)

        declarators = self.find_children_by_field(node, "declarator")
        node_direct_value = self.find_child_by_field(node, "value")
        last_name = ""

        for declarator in declarators:
            shadow_type = shadow_mytype
            value = self.find_child_by_field(declarator, "value")
            if value is None and node_direct_value is not None and len(declarators) == 1:
                value = node_direct_value

            binding = self._unwrap_structured_binding(
                self.find_child_by_field(declarator, "declarator")
                if declarator.type == "init_declarator"
                else declarator
            )
            if binding is not None:
                if value is None:
                    continue
                if value.type == "initializer_list":
                    src = yield _InitListCall(value, statements, [shadow_type])
                else:
                    src = yield _ParseCall(value, statements)
                last_name = self._emit_structured_binding(node, binding, src, statements)
                continue

            fn_ptr = self.extract_function_pointer_declarator(declarator, shadow_type)
            if fn_ptr:
                shadow_type = fn_ptr["data_type"]
                name = fn_ptr["name"]
                array_list = ["array"] * fn_ptr.get("array_dims", 0)
            else:
                array_list = []
                array_suffix = ""
                is_func_proto = False
                cur = declarator
                while child_decl := self._next_declarator(cur):
                    if cur.type == "array_declarator":
                        array_list.append("array")
                        if not array_suffix:
                            array_suffix = self.array_declarator_suffix(cur)
                    elif cur.type == "function_declarator":
                        is_func_proto = True
                        break
                    elif cur.type == "pointer_declarator":
                        shadow_type += "*"
                    elif cur.type == "reference_declarator":
                        shadow_type += self._extract_reference_suffix(cur)
                    cur = child_decl
                if is_func_proto:
                    ctor_name, ctor_args = self._try_extract_vexing_parse_ctor_args(node, cur, mytype, shadow_type)
                    if ctor_name and ctor_args is not None:
                        tmp = self.tmp_variable()
                        self.append_stmts(
                            statements,
                            node,
                            {"new_object": {"data_type": shadow_type, "positional_args": ctor_args, "target": tmp}},
                        )
                        self.append_stmts(
                            statements,
                            node,
                            {"variable_decl": {"attrs": list(modifiers), "data_type": shadow_type, "name": ctor_name}},
                        )
                        self.append_stmts(
                            statements,
                            node,
                            {"assign_stmt": {"target": ctor_name, "operand": tmp, "data_type": shadow_type}},
                        )
                        last_name = ctor_name
                    continue
                shadow_type += array_suffix
                name = self.extract_declarator_name(cur) or self.read_node_text(cur)

            if not name:
                continue
            array_list.append(shadow_type)
            decl_attrs = list(modifiers)

            has_init = value is not None
            shadow_value = None
            if value is None:
                pass
            elif value.type == "argument_list":
                arg_list = yield from self._parse_arg_list(value, statements)
                if self._is_cpp_value_class_type(mytype, shadow_type):
                    tmp = self.tmp_variable()
                    self.append_stmts(
                        statements,
                        node,
                        {"new_object": {"data_type": shadow_type, "positional_args": arg_list, "target": tmp}},
                    )
                    shadow_value = tmp
                elif arg_list:
                    shadow_value = arg_list[0]
                else:
                    has_init = False
            elif value.type == "initializer_list":
                if self._is_cpp_value_class_type(mytype, shadow_type) and not array_list[:-1] and shadow_type not in self.struct_fields_by_type:
                    arg_list = yield from self._parse_arg_list(value, statements)
                    tmp = self.tmp_variable()
                    self.append_stmts(
                        statements,
                        node,
                        {"new_object": {"data_type": shadow_type, "positional_args": arg_list, "target": tmp}},
                    )
                    shadow_value = tmp
                else:
                    shadow_value = yield _InitListCall(value, statements, array_list)
            else:
                shadow_value = yield _ParseCall(value, statements)

            self.append_stmts(
                statements,
                node,
                {"variable_decl": {"attrs": decl_attrs, "data_type": shadow_type, "name": name}},
            )
            if has_init:
                self.append_stmts(
                    statements,
                    node,
                    {"assign_stmt": {"target": name, "operand": shadow_value, "data_type": shadow_type}},
                )
            last_name = name

        return last_name

    def namespace_definition(self, node, statements):
        body = self.find_child_by_field(node, "body")
        name_node = self.find_child_by_field(node, "name")
        parts = self._extract_nested_namespace_parts(name_node)

        if not parts:
            # Anonymous namespace: emit declarations directly into enclosing scope.
            if body is not None:
                for child in body.named_children:
                    if not self.is_comment(child):
                        yield _ParseCall(child, statements)
            return ""

        inner_body = []
        if body is not None:
            for child in body.named_children:
                if not self.is_comment(child):
                    yield _ParseCall(child, inner_body)

        wrapped = inner_body
        for seg in reversed(parts):
            wrapped = [{"namespace_decl": {"name": seg, "body": wrapped}}]
        # Preserve source coordinates on the outermost namespace_decl.
        outer = wrapped[0]["namespace_decl"]
        self.append_stmts(statements, node, {"namespace_decl": outer})
        return "::".join(parts)

    def template_declaration(self, node, statements):
        params_node = self.find_child_by_field(node, "parameters")
        raw_tparams = self.read_node_text(params_node).strip() if params_node is not None else ""
        tparams = raw_tparams[1:-1].strip() if raw_tparams.startswith("<") and raw_tparams.endswith(">") else raw_tparams

        target = None
        for child in node.named_children:
            if child == params_node or self.is_comment(child) or child.type == "requires_clause":
                continue
            target = child
            break
        if target is None:
            return ""

        sub_stmts = []
        res = yield _ParseCall(target, sub_stmts)
        if tparams:
            target_ops = ("class_decl", "struct_decl", "union_decl", "method_decl", "type_alias_decl", "variable_decl")
            for stmt in sub_stmts:
                if not isinstance(stmt, dict) or not stmt:
                    continue
                op = next(iter(stmt))
                if op in target_ops and isinstance(stmt[op], dict):
                    existing = stmt[op].get("type_parameters")
                    stmt[op]["type_parameters"] = f"{tparams}; {existing}" if existing else tparams
                    break
        statements.extend(sub_stmts)
        return res

    def using_declaration(self, node, statements):
        is_namespace = any(
            not c.is_named and self.read_node_text(c).strip() == "namespace"
            for c in node.children
        )
        target = self.first_named_child(node)
        if target is None:
            return ""
        if is_namespace:
            parts = self._extract_nested_namespace_parts(target)
            source = ".".join(parts) if parts else self.read_node_text(target).replace("::", ".")
            self.append_stmts(statements, node, {"from_import_stmt": {"source": source, "name": "*"}})
            return source

        if target.type == "qualified_identifier":
            _, segs = self._flatten_qualified_identifier(target)
            names = [self._strip_template_name(s) for s in segs if self._strip_template_name(s)]
            if len(names) >= 2:
                self.append_stmts(
                    statements,
                    node,
                    {"from_import_stmt": {"source": ".".join(names[:-1]), "name": names[-1]}},
                )
                return names[-1]
            if names:
                self.append_stmts(statements, node, {"import_stmt": {"name": names[0]}})
                return names[0]
        name = self._format_qualified_name(target)
        self.append_stmts(statements, node, {"import_stmt": {"name": name}})
        return name

    def alias_declaration(self, node, statements):
        name_node = self.find_child_by_field(node, "name")
        type_node = self.find_child_by_field(node, "type")
        name = self.read_node_text(name_node) if name_node is not None else ""
        dtype = self.read_node_text(type_node).strip() if type_node is not None else ""
        if name:
            self.append_stmts(statements, node, {"type_alias_decl": {"name": name, "data_type": dtype}})
        return name

    def namespace_alias_definition(self, node, statements):
        name_node = self.find_child_by_field(node, "name")
        alias = self.read_node_text(name_node) if name_node is not None else ""
        target = next(
            (c for c in node.named_children if c != name_node and not self.is_comment(c)),
            None,
        )
        parts = self._extract_nested_namespace_parts(target)
        dotted = ".".join(parts) if parts else (self.read_node_text(target).replace("::", ".") if target is not None else "")
        if alias and dotted:
            self.append_stmts(statements, node, {"import_stmt": {"name": dotted, "alias": alias}})
        return alias

    def linkage_specification(self, node, statements):
        body = self.find_child_by_field(node, "body")
        if body is None:
            return ""
        if body.type == "declaration_list":
            for child in body.named_children:
                if not self.is_comment(child):
                    yield _ParseCall(child, statements)
            return ""
        return (yield _ParseCall(body, statements))

    def static_assert_declaration(self, node, statements):
        cond_node = self.find_child_by_field(node, "condition")
        msg_node = self.find_child_by_field(node, "message")
        payload = {}
        if cond_node is not None:
            payload["condition"] = yield _ParseCall(cond_node, statements)
        if msg_node is not None:
            payload["message"] = yield _ParseCall(msg_node, statements)
        self.append_stmts(statements, node, {"assert_stmt": payload})
        return ""

    def enum_declaration(self, node, statements):
        attrs = []
        if any(not c.is_named and self.read_node_text(c).strip() in ("class", "struct") for c in node.children):
            attrs.append("scoped")

        name_node = self.find_child_by_field(node, "name")
        name = self._format_qualified_name(name_node) if name_node is not None else self.tmp_variable()

        base_node = self.find_child_by_field(node, "base") or self.find_child_by_field(node, "underlying_type")
        if base_node is not None:
            attrs.append(self.read_node_text(base_node).strip())
        if attr_spec := self.find_child_by_type(node, "attribute_specifier"):
            attrs.append(self.read_node_text(attr_spec))

        body = self.find_child_by_field(node, "body")
        if body is not None:
            enum_constants = []
            for enumerator in self.find_children_by_type(body, "enumerator"):
                en_name = self.find_child_by_field(enumerator, "name")
                en_val = self.find_child_by_field(enumerator, "value")
                shadow_en_name = self.read_node_text(en_name)
                if en_val is not None:
                    tmp_stmts = []
                    shadow_en_val = yield _ParseCall(en_val, tmp_stmts)
                    if shadow_en_val is None or shadow_en_val == "":
                        shadow_en_val = self.read_node_text(en_val)
                else:
                    shadow_en_val = ""
                enum_constants.append({"enum_constant": {"name": shadow_en_name, "value": shadow_en_val}})
            self.append_stmts(statements, node, {"enum_decl": {"name": name, "attrs": attrs, "enum_constants": enum_constants}})
        return name

    def module_declaration(self, node, statements):
        name_node = self.find_child_by_field(node, "name")
        mod_name = self.read_node_text(name_node).strip() if name_node is not None else ""
        if mod_name:
            self.append_stmts(statements, node, {"package_stmt": {"name": mod_name}})
        return mod_name

    def import_declaration(self, node, statements):
        name_node = self.find_child_by_field(node, "name")
        mod_name = self.read_node_text(name_node).strip() if name_node is not None else ""
        if mod_name:
            self.append_stmts(statements, node, {"import_stmt": {"name": mod_name}})
        return mod_name

    def export_declaration(self, node, statements):
        last_res = ""
        for child in node.named_children:
            if self.is_comment(child):
                continue
            sub = []
            last_res = yield _ParseCall(child, sub)
            for stmt in sub:
                if isinstance(stmt, dict) and stmt:
                    op = next(iter(stmt))
                    if isinstance(stmt[op], dict):
                        attrs = stmt[op].setdefault("attrs", [])
                        if isinstance(attrs, list) and "export" not in attrs:
                            attrs.append("export")
            statements.extend(sub)
        return last_res

    # ---------- Statements ----------

    def for_range_loop(self, node, statements):
        init = self.find_child_by_field(node, "initializer")
        if init is not None:
            yield _ParseCall(init, statements)

        right = self.find_child_by_field(node, "right")
        shadow_receiver = (yield _ParseCall(right, statements)) if right is not None else ""

        type_node = self.find_child_by_field(node, "type")
        shadow_type = self._format_qualified_name(type_node) if type_node is not None else ""
        declarator = self.find_child_by_field(node, "declarator")

        for_body = []
        binding = self._unwrap_structured_binding(declarator)
        if binding is not None:
            shadow_name = self.tmp_variable()
            self._emit_structured_binding(node, binding, shadow_name, for_body)
        else:
            shadow_name = self.extract_declarator_name(declarator) if declarator is not None else ""

        body = self.find_child_by_field(node, "body")
        if body is not None:
            yield _ParseCall(body, for_body)

        self.append_stmts(
            statements,
            node,
            {"forin_stmt": {
                "data_type": shadow_type,
                "name": shadow_name,
                "receiver": shadow_receiver,
                "body": for_body,
            }},
        )

    def try_statement(self, node, statements):
        try_body = []
        body = self.find_child_by_field(node, "body")
        if body is not None:
            yield _ParseCall(body, try_body)

        catch_body = []
        for clause in self.find_children_by_type(node, "catch_clause"):
            clause_body = []
            exception = ""
            params = self.find_child_by_field(clause, "parameters")
            if params is not None:
                param_decl = self.find_child_by_type(params, "parameter_declaration")
                if param_decl is not None:
                    p_attrs = []
                    self.search_for_modifiers(param_decl, p_attrs)
                    p_type_node = self.find_child_by_field(param_decl, "type")
                    p_type = self._format_qualified_name(p_type_node) if p_type_node is not None else ""
                    p_decl = self.find_child_by_field(param_decl, "declarator")
                    p_name = self.extract_declarator_name(p_decl) if p_decl is not None else ""
                    if p_decl is not None and p_decl.type in ("reference_declarator", "abstract_reference_declarator"):
                        p_type += self._extract_reference_suffix(p_decl)
                        p_attrs.append("reference")
                    elif p_decl is not None and p_decl.type in ("pointer_declarator", "abstract_pointer_declarator"):
                        p_type += "*"
                        p_attrs.append("pointer")
                    exception = p_name or p_type
                    if p_name:
                        self.append_stmts(
                            clause_body,
                            param_decl,
                            {"variable_decl": {"attrs": p_attrs, "data_type": p_type, "name": p_name}},
                        )
                elif any(not c.is_named and self.read_node_text(c).strip() == "..." for c in params.children):
                    exception = "..."

            c_body = self.find_child_by_field(clause, "body")
            if c_body is not None:
                yield _ParseCall(c_body, clause_body)
            catch_body.append({"catch_clause": {"exception": exception, "body": clause_body}})

        self.append_stmts(statements, node, {"try_stmt": {"body": try_body, "catch_body": catch_body}})

    def throw_statement(self, node, statements):
        expr = self.first_named_child(node)
        shadow_expr = (yield _ParseCall(expr, statements)) if expr is not None else ""
        self.append_stmts(statements, node, {"throw_stmt": {"name": shadow_expr}})
        return shadow_expr

    def co_yield_statement(self, node, statements):
        expr = self.first_named_child(node)
        shadow_expr = (yield _ParseCall(expr, statements)) if expr is not None else ""
        self.append_stmts(statements, node, {"yield_stmt": {"name": shadow_expr}})
        return shadow_expr
