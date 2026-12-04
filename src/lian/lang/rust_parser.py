#!/usr/bin/env python3

import re
from tree_sitter import Node

from lian.config.constants import LIAN_INTERNAL
from lian.lang import common_parser


_INT_SUFFIX_RE = re.compile(
    r"(?:u8|i8|u16|i16|u32|i32|u64|i64|u128|i128|isize|usize)$"
)
_FLOAT_SUFFIX_RE = re.compile(r"(?:f32|f64)$")

_IDENTIFIER_TYPES = frozenset({
    "identifier",
    "type_identifier",
    "field_identifier",
    "shorthand_field_identifier",
    "super",
    "crate",
    "metavariable",
    "primitive_type",
})

_NON_VALUE_BLOCK_CHILDREN = frozenset({
    "line_comment",
    "block_comment",
    "label",
    "empty_statement",
    "return_expression",
    "break_expression",
    "continue_expression",
    "let_declaration",
    "const_item",
    "static_item",
    "type_item",
    "struct_item",
    "union_item",
    "enum_item",
    "trait_item",
    "impl_item",
    "function_item",
    "function_signature_item",
    "mod_item",
    "foreign_mod_item",
    "use_declaration",
    "extern_crate_declaration",
    "attribute_item",
    "inner_attribute_item",
    "macro_definition",
})

_PAT_UNWRAP_TYPES = frozenset({
    "mut_pattern",
    "ref_pattern",
    "reference_pattern",
})


class Parser(common_parser.Parser):
    def init(self):
        self._loop_break_targets = []
        self._literal_map = {
            "integer_literal": self.number_literal,
            "float_literal": self.number_literal,
            "negative_literal": self.number_literal,
            "boolean_literal": self.regular_literal,
            "char_literal": self.string_literal,
            "string_literal": self.string_literal,
            "raw_string_literal": self.string_literal,
            "unit_expression": self.unit_literal,
            "unit_type": self.unit_literal,
        }

        self._declaration_map = {
            "function_item": self.function_declaration,
            "function_signature_item": self.function_declaration,
            "struct_item": self.struct_declaration,
            "union_item": self.union_declaration,
            "enum_item": self.enum_declaration,
            "trait_item": self.trait_declaration,
            "impl_item": self.impl_declaration,
            "mod_item": self.mod_declaration,
            "foreign_mod_item": self.foreign_mod_declaration,
            "type_item": self.type_alias_declaration,
            "associated_type": self.type_alias_declaration,
            "const_item": self.const_or_static_declaration,
            "static_item": self.const_or_static_declaration,
            "let_declaration": self.let_declaration,
            "use_declaration": self.use_declaration,
            "extern_crate_declaration": self.extern_crate_declaration,
            "attribute_item": self.noop_node,
            "inner_attribute_item": self.noop_node,
            "macro_definition": self.noop_node,
            "empty_statement": self.noop_node,
        }

        self._statement_map = {
            "expression_statement": self.expression_statement,
            "block": self.block_statement,
            "unsafe_block": self.wrapped_block_statement,
            "async_block": self.wrapped_block_statement,
            "try_block": self.wrapped_block_statement,
            "const_block": self.wrapped_block_statement,
            "gen_block": self.wrapped_block_statement,
            "if_expression": self.if_expression,
            "match_expression": self.match_expression,
            "while_expression": self.while_expression,
            "loop_expression": self.loop_expression,
            "for_expression": self.for_expression,
            "return_expression": self.return_expression,
            "yield_expression": self.yield_expression,
            "break_expression": self.break_expression,
            "continue_expression": self.continue_expression,
        }

        self._expression_map = {
            "binary_expression": self.binary_expression,
            "unary_expression": self.unary_expression,
            "reference_expression": self.reference_expression,
            "assignment_expression": self.assignment_expression,
            "compound_assignment_expr": self.compound_assignment_expression,
            "type_cast_expression": self.type_cast_expression,
            "field_expression": self.field_expression,
            "index_expression": self.index_expression,
            "call_expression": self.call_expression,
            "scoped_identifier": self.scoped_identifier,
            "scoped_type_identifier": self.scoped_identifier,
            "macro_invocation": self.macro_invocation,
            "struct_expression": self.struct_expression,
            "array_expression": self.array_expression,
            "tuple_expression": self.array_expression,
            "closure_expression": self.closure_expression,
            "try_expression": self.try_expression,
            "await_expression": self.await_expression,
            "range_expression": self.range_expression,
            "parenthesized_expression": self.parenthesized_expression,
            "generic_function": self.generic_function,
            "generic_type": self.generic_type,
            "generic_type_with_turbofish": self.generic_type,
            "self": self.self_expression,
        }

    # --- Predicate overrides ---

    def is_comment(self, node):
        return node is not None and node.type in ("line_comment", "block_comment")

    def is_identifier(self, node):
        return node is not None and node.type in _IDENTIFIER_TYPES

    def is_literal(self, node):
        return node is not None and node.type in self._literal_map

    def is_declaration(self, node):
        return node is not None and node.type in self._declaration_map

    def is_statement(self, node):
        return node is not None and node.type in self._statement_map

    def is_expression(self, node):
        return node is not None and node.type in self._expression_map

    def literal(self, node: Node, statements: list, replacement):
        return self._literal_map[node.type](node, statements, replacement)

    def declaration(self, node: Node, statements: list):
        return self._declaration_map[node.type](node, statements)

    def statement(self, node: Node, statements: list):
        return self._statement_map[node.type](node, statements)

    def expression(self, node: Node, statements: list):
        return self._expression_map[node.type](node, statements)

    # --- Helpers ---

    def noop_node(self, node: Node, statements: list):
        return None

    def _collect_attrs(self, node: Node) -> list:
        attrs = []
        for child in node.children:
            ctype = child.type
            if ctype in ("visibility_modifier", "mutable_specifier", "extern_modifier"):
                text = self.read_node_text(child).strip()
                if text:
                    attrs.append(text)
            elif ctype == "function_modifiers":
                for mod in child.children:
                    text = self.read_node_text(mod).strip()
                    if text:
                        attrs.append(text)
            elif ctype in ("unsafe", "async", "const", "default", "ref"):
                attrs.append(ctype)
        return attrs

    def _read_type_text(self, node) -> str:
        return self.read_node_text(node).strip() if node else ""

    def _extract_short_type_name(self, node) -> str:
        cur = node
        while cur is not None:
            ctype = cur.type
            if ctype in ("generic_type", "generic_type_with_turbofish", "reference_type", "pointer_type", "bounded_type", "dynamic_type", "abstract_type"):
                inner = self.find_child_by_field(cur, "type") or self.find_child_by_field(cur, "trait")
                if inner is not None:
                    cur = inner
                    continue
            if ctype == "scoped_type_identifier":
                name_node = self.find_child_by_field(cur, "name")
                if name_node is not None:
                    return self.read_node_text(name_node)
            break
        return self._read_type_text(cur)

    def _resolve_scoped_path(self, node, statements: list):
        """Return (dotted_path, parts_list, receiver_node_or_None, leaf_name)."""
        if node is None:
            return "", [], None, ""
        name_node = self.find_child_by_field(node, "name")
        leaf = self.read_node_text(name_node) if name_node else self.read_node_text(node)
        path_node = self.find_child_by_field(node, "path")
        if path_node is None:
            return leaf, [leaf] if leaf else [], None, leaf
        if path_node.type in ("scoped_identifier", "scoped_type_identifier"):
            prefix_str, parts, _, _ = self._resolve_scoped_path(path_node, statements)
            if leaf:
                parts = parts + [leaf]
                prefix_str = f"{prefix_str}.{leaf}" if prefix_str else leaf
            return prefix_str, parts, path_node, leaf
        if self.is_identifier(path_node) or path_node.type == "self":
            head = self.read_node_text(path_node)
            parts = [head, leaf] if leaf else [head]
            return ".".join(parts), parts, path_node, leaf
        return self.read_node_text(node).replace("::", "."), [], path_node, leaf

    def _is_non_value_block_child(self, child) -> bool:
        if child is None:
            return True
        if child.type in _NON_VALUE_BLOCK_CHILDREN:
            return True
        if child.type == "expression_statement":
            return any(not c.is_named and self.read_node_text(c) == ";" for c in child.children)
        return False

    def _emit_block_with_tail(self, block_node, statements: list, tail_target=None, return_tail=False):
        if block_node is None:
            return ""
        children = [c for c in block_node.named_children if not self.is_comment(c)]
        last_expr_idx = -1
        if children and not self._is_non_value_block_child(children[-1]):
            last_expr_idx = len(children) - 1

        last_val = ""
        for idx, child in enumerate(children):
            if child.type == "label":
                continue
            val = self.parse(child, statements)
            if idx == last_expr_idx:
                last_val = val if val is not None else ""
                if return_tail:
                    self.append_stmts(statements, child, {"return_stmt": {"name": last_val}})
                elif tail_target:
                    self.append_stmts(statements, child, {"assign_stmt": {"target": tail_target, "operand": last_val}})
        return last_val

    def _bind_pattern(self, pattern_node, rhs_val, data_type: str, attrs: list, statements: list) -> str:
        if pattern_node is None:
            return ""
        while pattern_node is not None and pattern_node.type in _PAT_UNWRAP_TYPES:
            if pattern_node.type == "reference_pattern":
                inner = [c for c in pattern_node.named_children if c.type != "mutable_specifier" and not self.is_comment(c)]
            else:
                inner = [c for c in pattern_node.named_children if not self.is_comment(c)]
            if not inner:
                return ""
            pattern_node = inner[-1]

        ptype = pattern_node.type
        if ptype == "_":
            return ""

        if self.is_identifier(pattern_node):
            var_name = self.read_node_text(pattern_node)
            decl = {"name": var_name, "attrs": attrs}
            if data_type:
                decl["data_type"] = data_type
            self.append_stmts(statements, pattern_node, {"variable_decl": decl})
            if rhs_val not in (None, ""):
                self.append_stmts(statements, pattern_node, {"assign_stmt": {"target": var_name, "operand": rhs_val}})
            return var_name

        if ptype == "captured_pattern":
            children = [c for c in pattern_node.named_children if not self.is_comment(c)]
            if children:
                bound = self._bind_pattern(children[0], rhs_val, data_type, attrs, statements)
                for sub in children[1:]:
                    self._bind_pattern(sub, rhs_val, "", attrs, statements)
                return bound
            return ""

        if ptype in ("tuple_pattern", "slice_pattern", "tuple_struct_pattern"):
            type_child = self.find_child_by_field(pattern_node, "type") if ptype == "tuple_struct_pattern" else None
            elems = [
                c for c in pattern_node.named_children
                if c != type_child and not self.is_comment(c) and c.type != "remaining_field_pattern"
            ]
            src_name = rhs_val if rhs_val not in (None, "") else self.tmp_variable()
            for idx, elem in enumerate(elems):
                elem_tmp = self.tmp_variable()
                self.append_stmts(statements, elem, {"array_read": {"target": elem_tmp, "array": src_name, "index": str(idx)}})
                self._bind_pattern(elem, elem_tmp, "", attrs, statements)
            return src_name

        if ptype == "struct_pattern":
            src_name = rhs_val if rhs_val not in (None, "") else self.tmp_variable()
            for child in pattern_node.named_children:
                if child.type != "field_pattern":
                    continue
                fname_node = self.find_child_by_field(child, "name")
                fpat_node = self.find_child_by_field(child, "pattern")
                field_name = self.read_node_text(fname_node)
                if not field_name:
                    continue
                if fpat_node is None:
                    self._bind_pattern(fname_node, src_name and self._emit_field_read(child, src_name, field_name, statements), "", attrs, statements)
                else:
                    field_val = self._emit_field_read(child, src_name, field_name, statements)
                    self._bind_pattern(fpat_node, field_val, "", attrs, statements)
            return src_name

        if ptype == "generic_pattern":
            return self.read_node_text(pattern_node)

        if ptype in ("boolean_literal", "integer_literal", "float_literal", "string_literal", "raw_string_literal", "char_literal", "negative_literal", "range_pattern", "scoped_identifier"):
            return ""

        if ptype == "or_pattern":
            bound = ""
            for sub in pattern_node.named_children:
                if not self.is_comment(sub):
                    res = self._bind_pattern(sub, rhs_val, data_type, attrs, statements)
                    if res:
                        bound = res
            return bound

        var_name = self.read_node_text(pattern_node)
        if var_name:
            self.append_stmts(statements, pattern_node, {"variable_decl": {"name": var_name, "attrs": attrs}})
            if rhs_val not in (None, ""):
                self.append_stmts(statements, pattern_node, {"assign_stmt": {"target": var_name, "operand": rhs_val}})
        return var_name

    def _emit_field_read(self, node, receiver, field: str, statements: list) -> str:
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": receiver, "field": field}})
        return tmp_var

    def _collect_decl_list(self, decl_list_node):
        fields, member_methods, nested = [], [], []
        if decl_list_node is None:
            return fields, member_methods, nested
        for child in decl_list_node.named_children:
            if self.is_comment(child):
                continue
            if child.type in ("function_item", "function_signature_item"):
                self.parse(child, member_methods)
            elif child.type in ("const_item", "static_item"):
                self.parse(child, fields)
            else:
                self.parse(child, nested)
        return fields, member_methods, nested

    # --- Literals ---

    def number_literal(self, node: Node, statements: list, replacement):
        raw = self.read_node_text(node).replace("_", "")
        if raw.lower().startswith(("0x", "0b", "0o")):
            cleaned = _INT_SUFFIX_RE.sub("", raw)
        else:
            cleaned = _INT_SUFFIX_RE.sub("", _FLOAT_SUFFIX_RE.sub("", raw))
        return self.common_eval(cleaned)

    def regular_literal(self, node: Node, statements: list, replacement):
        return self.read_node_text(node)

    def string_literal(self, node: Node, statements: list, replacement):
        text = self.read_node_text(node)
        if node.type == "raw_string_literal" or text.startswith(("r#", "br#", "cr#", 'r"', 'br"', 'cr"')):
            qidx = text.find('"')
            if qidx != -1:
                prefix_hashes = text[:qidx].count("#")
                if prefix_hashes > 0 and text.endswith("#" * prefix_hashes):
                    text = text[qidx:-prefix_hashes]
                else:
                    text = text[qidx:]
        elif text.startswith(('b"', 'c"', "b'")):
            text = text[1:]
        return self.escape_string(text)

    def unit_literal(self, node: Node, statements: list, replacement):
        return LIAN_INTERNAL.NULL

    # --- Declarations ---

    def _parse_parameters(self, params_node, param_stmts: list, init_stmts: list = None):
        if params_node is None:
            return
        for child in params_node.named_children:
            if self.is_comment(child):
                continue
            ctype = child.type
            if ctype == "self_parameter":
                attrs = self._collect_attrs(child)
                self.append_stmts(param_stmts, child, {"parameter_decl": {"attrs": attrs, "name": LIAN_INTERNAL.SELF, "data_type": ""}})
            elif ctype == "parameter":
                attrs = self._collect_attrs(child)
                pat = self.find_child_by_field(child, "pattern")
                ptype = self.find_child_by_field(child, "type")
                dtype = self._read_type_text(ptype)
                if self.is_identifier(pat):
                    pname = self.read_node_text(pat)
                else:
                    pname = self.tmp_variable()
                    if pat is not None and init_stmts is not None:
                        self._bind_pattern(pat, pname, "", attrs, init_stmts)
                self.append_stmts(param_stmts, child, {"parameter_decl": {"attrs": attrs, "name": pname, "data_type": dtype}})
            elif ctype == "variadic_parameter":
                pat = self.find_child_by_field(child, "pattern")
                pname = self.read_node_text(pat) if pat else "args"
                self.append_stmts(param_stmts, child, {"parameter_decl": {"attrs": ["variadic"], "name": pname, "data_type": ""}})
            else:
                self.append_stmts(param_stmts, child, {"parameter_decl": {"name": self.tmp_variable(), "data_type": self._read_type_text(child)}})

    def function_declaration(self, node: Node, statements: list):
        attrs = self._collect_attrs(node)
        name_node = self.find_child_by_field(node, "name")
        name = self.read_node_text(name_node) or self.tmp_method()
        type_params = self._read_type_text(self.find_child_by_field(node, "type_parameters"))
        ret_type = self._read_type_text(self.find_child_by_field(node, "return_type"))

        param_stmts = []
        body_stmts = []
        self._parse_parameters(self.find_child_by_field(node, "parameters"), param_stmts, body_stmts)

        body_node = self.find_child_by_field(node, "body")
        if body_node is not None:
            self._emit_block_with_tail(body_node, body_stmts, return_tail=True)

        gir = {
            "attrs": attrs,
            "data_type": ret_type,
            "name": name,
            "parameters": param_stmts,
            "body": body_stmts,
        }
        if type_params:
            gir["type_parameters"] = type_params
        self.append_stmts(statements, node, {"method_decl": gir})
        return name

    def _parse_struct_fields(self, body_node, field_stmts: list):
        if body_node is None:
            return
        if body_node.type == "field_declaration_list":
            for child in body_node.named_children:
                if child.type != "field_declaration":
                    continue
                fname = self.read_node_text(self.find_child_by_field(child, "name"))
                ftype = self._read_type_text(self.find_child_by_field(child, "type"))
                self.append_stmts(field_stmts, child, {"variable_decl": {"attrs": self._collect_attrs(child), "data_type": ftype, "name": fname}})
        elif body_node.type == "ordered_field_declaration_list":
            idx = 0
            for child in body_node.children:
                field_name_for_child = body_node.field_name_for_child(idx) if hasattr(body_node, "field_name_for_child") else None
                idx += 1
                if not child.is_named or child.type in ("attribute_item", "visibility_modifier", "line_comment", "block_comment"):
                    continue
                if field_name_for_child is not None and field_name_for_child != "type":
                    continue
                self.append_stmts(field_stmts, child, {"variable_decl": {"data_type": self._read_type_text(child), "name": str(len(field_stmts))}})

    def _struct_or_union_declaration(self, node: Node, statements: list, op_name: str):
        name = self.read_node_text(self.find_child_by_field(node, "name"))
        type_params = self._read_type_text(self.find_child_by_field(node, "type_parameters"))
        field_stmts = []
        self._parse_struct_fields(self.find_child_by_field(node, "body"), field_stmts)
        gir = {"attrs": self._collect_attrs(node), "name": name, "fields": field_stmts}
        if type_params:
            gir["type_parameters"] = type_params
        self.append_stmts(statements, node, {op_name: gir})
        return name

    def struct_declaration(self, node: Node, statements: list):
        return self._struct_or_union_declaration(node, statements, "struct_decl")

    def union_declaration(self, node: Node, statements: list):
        return self._struct_or_union_declaration(node, statements, "union_decl")

    def enum_declaration(self, node: Node, statements: list):
        name = self.read_node_text(self.find_child_by_field(node, "name"))
        type_params = self._read_type_text(self.find_child_by_field(node, "type_parameters"))
        body_node = self.find_child_by_field(node, "body")
        enum_constants = []
        if body_node is not None:
            for child in body_node.named_children:
                if child.type != "enum_variant":
                    continue
                vname = self.read_node_text(self.find_child_by_field(child, "name"))
                val_node = self.find_child_by_field(child, "value")
                vval = self.parse(val_node, statements) if val_node is not None else ""
                enum_constants.append({"enum_constant": {"name": vname, "value": vval}})
        gir = {"attrs": self._collect_attrs(node), "name": name, "enum_constants": enum_constants}
        if type_params:
            gir["type_parameters"] = type_params
        self.append_stmts(statements, node, {"enum_decl": gir})
        return name

    def trait_declaration(self, node: Node, statements: list):
        name = self.read_node_text(self.find_child_by_field(node, "name"))
        type_params = self._read_type_text(self.find_child_by_field(node, "type_parameters"))
        bounds_node = self.find_child_by_field(node, "bounds")
        supers = []
        if bounds_node is not None:
            for child in bounds_node.named_children:
                if child.type != "lifetime":
                    s_name = self._extract_short_type_name(child)
                    if s_name:
                        supers.append(s_name)
        fields, methods, nested = self._collect_decl_list(self.find_child_by_field(node, "body"))
        gir = {
            "attrs": self._collect_attrs(node),
            "name": name,
            "supers": supers,
            "fields": fields,
            "methods": methods,
            "nested": nested,
        }
        if type_params:
            gir["type_parameters"] = type_params
        self.append_stmts(statements, node, {"trait_decl": gir})
        return name

    def impl_declaration(self, node: Node, statements: list):
        attrs = self._collect_attrs(node)
        type_params = self._read_type_text(self.find_child_by_field(node, "type_parameters"))
        struct_node = self.find_child_by_field(node, "type")
        trait_node = self.find_child_by_field(node, "trait")
        struct_name = self._extract_short_type_name(struct_node) or self._read_type_text(struct_node)
        trait_name = self._extract_short_type_name(trait_node) if trait_node is not None else ""
        fields, methods, nested = self._collect_decl_list(self.find_child_by_field(node, "body"))
        gir = {
            "attrs": attrs,
            "name": struct_name,
            "struct_name": struct_name,
            "trait_name": trait_name,
            "supers": [trait_name] if trait_name else [],
            "fields": fields,
            "methods": methods,
            "nested": nested,
        }
        if type_params:
            gir["type_parameters"] = type_params
        self.append_stmts(statements, node, {"implement_decl": gir})
        return struct_name

    def _module_declaration(self, node: Node, statements: list, default_name: str):
        name = self.read_node_text(self.find_child_by_field(node, "name")) or default_name
        body_node = self.find_child_by_field(node, "body")
        body_stmts = []
        if body_node is not None:
            for child in body_node.named_children:
                if not self.is_comment(child):
                    self.parse(child, body_stmts)
        self.append_stmts(statements, node, {"namespace_decl": {"attrs": self._collect_attrs(node), "name": name, "body": body_stmts}})
        return name

    def mod_declaration(self, node: Node, statements: list):
        return self._module_declaration(node, statements, self.tmp_variable())

    def foreign_mod_declaration(self, node: Node, statements: list):
        return self._module_declaration(node, statements, "extern")

    def type_alias_declaration(self, node: Node, statements: list):
        name = self.read_node_text(self.find_child_by_field(node, "name"))
        type_params = self._read_type_text(self.find_child_by_field(node, "type_parameters"))
        dtype = self._read_type_text(self.find_child_by_field(node, "type"))
        gir = {"attrs": self._collect_attrs(node), "name": name, "data_type": dtype}
        if type_params:
            gir["type_parameters"] = type_params
        self.append_stmts(statements, node, {"type_alias_decl": gir})
        return name

    def const_or_static_declaration(self, node: Node, statements: list):
        attrs = self._collect_attrs(node)
        if node.type == "const_item" and "const" not in attrs:
            attrs.append("const")
        elif node.type == "static_item" and "static" not in attrs:
            attrs.append("static")
        name = self.read_node_text(self.find_child_by_field(node, "name"))
        dtype = self._read_type_text(self.find_child_by_field(node, "type"))
        self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "data_type": dtype, "name": name}})
        val_node = self.find_child_by_field(node, "value")
        if val_node is not None:
            val = self.parse(val_node, statements)
            self.append_stmts(statements, node, {"assign_stmt": {"target": name, "operand": val}})
        return name

    def let_declaration(self, node: Node, statements: list):
        attrs = self._collect_attrs(node)
        pattern = self.find_child_by_field(node, "pattern")
        dtype = self._read_type_text(self.find_child_by_field(node, "type"))
        val_node = self.find_child_by_field(node, "value")
        rhs_val = self.parse(val_node, statements) if val_node is not None else ""
        bound = self._bind_pattern(pattern, rhs_val, dtype, attrs, statements)
        alt_node = self.find_child_by_field(node, "alternative")
        if alt_node is not None:
            else_body = []
            self._emit_block_with_tail(alt_node, else_body)
            cond = rhs_val if rhs_val not in (None, "") else bound
            self.append_stmts(statements, node, {"if_stmt": {"condition": cond, "then_body": [], "else_body": else_body}})
        return bound

    def _emit_use_clause(self, clause_node, prefix_parts: list, attrs: list, statements: list):
        if clause_node is None:
            return
        ctype = clause_node.type
        if self.is_identifier(clause_node) or ctype == "self":
            name = self.read_node_text(clause_node)
            if name == "self":
                if len(prefix_parts) > 1:
                    self.append_stmts(statements, clause_node, {"from_import_stmt": {"attrs": attrs, "source": ".".join(prefix_parts[:-1]), "name": prefix_parts[-1]}})
                elif prefix_parts:
                    self.append_stmts(statements, clause_node, {"import_stmt": {"attrs": attrs, "name": prefix_parts[0]}})
            elif prefix_parts:
                self.append_stmts(statements, clause_node, {"from_import_stmt": {"attrs": attrs, "source": ".".join(prefix_parts), "name": name}})
            else:
                self.append_stmts(statements, clause_node, {"import_stmt": {"attrs": attrs, "name": name}})
            return
        if ctype == "scoped_identifier":
            _, parts, _, _ = self._resolve_scoped_path(clause_node, statements)
            full_parts = prefix_parts + parts
            if full_parts and full_parts[-1] == "self":
                full_parts.pop()
            if len(full_parts) > 1:
                self.append_stmts(statements, clause_node, {"from_import_stmt": {"attrs": attrs, "source": ".".join(full_parts[:-1]), "name": full_parts[-1]}})
            elif full_parts:
                self.append_stmts(statements, clause_node, {"import_stmt": {"attrs": attrs, "name": full_parts[0]}})
            return
        if ctype == "use_as_clause":
            path_node = self.find_child_by_field(clause_node, "path")
            alias_node = self.find_child_by_field(clause_node, "alias")
            alias = self.read_node_text(alias_node)
            _, parts, _, _ = self._resolve_scoped_path(path_node, statements)
            full_parts = prefix_parts + parts
            if full_parts and full_parts[-1] == "self":
                full_parts.pop()
            if len(full_parts) > 1:
                self.append_stmts(statements, clause_node, {"from_import_stmt": {"attrs": attrs, "source": ".".join(full_parts[:-1]), "name": full_parts[-1], "alias": alias}})
            elif full_parts:
                self.append_stmts(statements, clause_node, {"import_stmt": {"attrs": attrs, "name": full_parts[0], "alias": alias}})
            return
        if ctype == "scoped_use_list":
            path_node = self.find_child_by_field(clause_node, "path")
            _, parts, _, _ = self._resolve_scoped_path(path_node, statements)
            list_node = self.find_child_by_field(clause_node, "list")
            if list_node is not None:
                for sub in list_node.named_children:
                    self._emit_use_clause(sub, prefix_parts + parts, attrs, statements)
            return
        if ctype == "use_list":
            for sub in clause_node.named_children:
                self._emit_use_clause(sub, prefix_parts, attrs, statements)
            return
        if ctype == "use_wildcard":
            parts = []
            if clause_node.named_children:
                _, parts, _, _ = self._resolve_scoped_path(clause_node.named_children[0], statements)
            src_parts = prefix_parts + [p for p in parts if p and p != "*"]
            if src_parts:
                self.append_stmts(statements, clause_node, {"from_import_stmt": {"attrs": attrs, "source": ".".join(src_parts), "name": "*"}})
            return

    def use_declaration(self, node: Node, statements: list):
        attrs = self._collect_attrs(node)
        arg = self.find_child_by_field(node, "argument")
        self._emit_use_clause(arg, [], attrs, statements)

    def extern_crate_declaration(self, node: Node, statements: list):
        name = self.read_node_text(self.find_child_by_field(node, "name"))
        alias = self.read_node_text(self.find_child_by_field(node, "alias"))
        gir = {"attrs": self._collect_attrs(node), "name": name}
        if alias:
            gir["alias"] = alias
        self.append_stmts(statements, node, {"import_stmt": gir})

    # --- Statements & Control Flow ---

    def expression_statement(self, node: Node, statements: list):
        children = [c for c in node.named_children if not self.is_comment(c)]
        if children:
            return self.parse(children[0], statements)
        return None

    def block_statement(self, node: Node, statements: list):
        return self._emit_block_with_tail(node, statements)

    def wrapped_block_statement(self, node: Node, statements: list):
        block_node = self.find_child_by_field(node, "body") or self.find_child_by_type(node, "block")
        inner = []
        val = self._emit_block_with_tail(block_node, inner)
        if node.type == "unsafe_block":
            self.append_stmts(statements, node, {"unsafe_block": {"body": inner}})
        else:
            statements.extend(inner)
        return val

    def _parse_condition_node(self, cond_node, statements: list, target_body: list):
        """Parse condition node; return (cond_expr, effective_then_body)."""
        if cond_node is None:
            return "", target_body
        if cond_node.type == "let_condition":
            val_node = self.find_child_by_field(cond_node, "value")
            rhs = self.parse(val_node, statements)
            self._bind_pattern(self.find_child_by_field(cond_node, "pattern"), rhs, "", [], target_body)
            return rhs, target_body
        if cond_node.type == "let_chain":
            subs = [c for c in cond_node.named_children if not self.is_comment(c)]
            if not subs:
                return "", target_body
            outer_cond, cur_body = self._parse_condition_node(subs[0], statements, target_body)
            for sub in subs[1:]:
                if sub.type == "let_condition":
                    sub_then = []
                    sub_cond, inner_body = self._parse_condition_node(sub, cur_body, sub_then)
                    cur_body.append({"if_stmt": {"condition": sub_cond, "then_body": sub_then, "else_body": []}})
                    cur_body = inner_body
                else:
                    sub_cond = str(self.parse(sub, cur_body))
                    sub_then = []
                    cur_body.append({"if_stmt": {"condition": sub_cond, "then_body": sub_then, "else_body": []}})
                    cur_body = sub_then
            return outer_cond, cur_body
        return self.parse(cond_node, statements), target_body

    def if_expression(self, node: Node, statements: list):
        then_body, else_body = [], []
        cond, active_then = self._parse_condition_node(self.find_child_by_field(node, "condition"), statements, then_body)
        is_stmt_ctx = node.parent is not None and self._is_non_value_block_child(node.parent)
        tmp_var = None if is_stmt_ctx else self.tmp_variable()

        self._emit_block_with_tail(self.find_child_by_field(node, "consequence"), active_then, tail_target=tmp_var)
        alt = self.find_child_by_field(node, "alternative")
        if alt is not None:
            alt_children = [c for c in alt.named_children if not self.is_comment(c)]
            if alt_children:
                alt_inner = alt_children[0]
                if alt_inner.type == "block":
                    self._emit_block_with_tail(alt_inner, else_body, tail_target=tmp_var)
                else:
                    alt_val = self.parse(alt_inner, else_body)
                    if tmp_var and alt_val not in (None, ""):
                        self.append_stmts(else_body, alt_inner, {"assign_stmt": {"target": tmp_var, "operand": alt_val}})

        self.append_stmts(statements, node, {"if_stmt": {"condition": cond, "then_body": then_body, "else_body": else_body}})
        return tmp_var or ""

    def match_expression(self, node: Node, statements: list):
        cond_val = self.parse(self.find_child_by_field(node, "value"), statements)
        is_stmt_ctx = node.parent is not None and self._is_non_value_block_child(node.parent)
        tmp_var = None if is_stmt_ctx else self.tmp_variable()

        switch_body = []
        body_node = self.find_child_by_field(node, "body")
        if body_node is not None:
            for arm in body_node.named_children:
                if arm.type != "match_arm":
                    continue
                arm_body = []
                pat_wrapper = self.find_child_by_field(arm, "pattern")
                arm_pat = None
                guard_cond = None
                if pat_wrapper is not None:
                    pat_children = [c for c in pat_wrapper.named_children if not self.is_comment(c)]
                    guard_cond = self.find_child_by_field(pat_wrapper, "condition")
                    for c in pat_children:
                        if c != guard_cond:
                            arm_pat = c
                            break

                is_wildcard = arm_pat is None and pat_wrapper is not None and self.read_node_text(pat_wrapper).strip() == "_"
                if is_wildcard and guard_cond is None:
                    val_node = self.find_child_by_field(arm, "value")
                    self._parse_match_arm_value(val_node, arm_body, tmp_var)
                    arm_body.append({"break_stmt": {}})
                    self.append_stmts(switch_body, arm, {"default_stmt": {"body": arm_body}})
                else:
                    case_cond = self._read_type_text(arm_pat) or (self.read_node_text(pat_wrapper).strip() if pat_wrapper else "")
                    if arm_pat is not None and arm_pat.type not in ("boolean_literal", "integer_literal", "float_literal", "string_literal", "raw_string_literal", "char_literal", "negative_literal"):
                        self._bind_pattern(arm_pat, cond_val, "", [], arm_body)
                    active_arm_body = arm_body
                    if guard_cond is not None:
                        _, active_arm_body = self._parse_condition_node(guard_cond, arm_body, arm_body)
                    self._parse_match_arm_value(self.find_child_by_field(arm, "value"), active_arm_body, tmp_var)
                    arm_body.append({"break_stmt": {}})
                    self.append_stmts(switch_body, arm, {"case_stmt": {"condition": case_cond, "body": arm_body}})

        self.append_stmts(statements, node, {"switch_stmt": {"condition": cond_val, "body": switch_body}})
        return tmp_var or ""

    def _parse_match_arm_value(self, val_node, arm_body: list, tmp_var):
        if val_node is None:
            return
        if val_node.type == "block":
            self._emit_block_with_tail(val_node, arm_body, tail_target=tmp_var)
        else:
            val = self.parse(val_node, arm_body)
            if tmp_var and val not in (None, ""):
                self.append_stmts(arm_body, val_node, {"assign_stmt": {"target": tmp_var, "operand": val}})

    def _extract_loop_label(self, node: Node) -> str:
        lbl = self.find_child_by_type(node, "label")
        return self.read_node_text(lbl).lstrip("'") if lbl else ""

    def while_expression(self, node: Node, statements: list):
        cond_prebody = []
        loop_body = []
        cond, active_body = self._parse_condition_node(self.find_child_by_field(node, "condition"), cond_prebody, loop_body)
        label = self._extract_loop_label(node)
        self._loop_break_targets.append((label, None))
        try:
            self._emit_block_with_tail(self.find_child_by_field(node, "body"), active_body)
        finally:
            self._loop_break_targets.pop()
        self.append_stmts(statements, node, {"while_stmt": {"condition_prebody": cond_prebody, "condition": cond, "body": loop_body}})

    def loop_expression(self, node: Node, statements: list):
        is_stmt_ctx = node.parent is not None and self._is_non_value_block_child(node.parent)
        tmp_var = None if is_stmt_ctx else self.tmp_variable()
        label = self._extract_loop_label(node)
        loop_body = []
        self._loop_break_targets.append((label, tmp_var))
        try:
            self._emit_block_with_tail(self.find_child_by_field(node, "body"), loop_body)
        finally:
            self._loop_break_targets.pop()
        self.append_stmts(statements, node, {"while_stmt": {"condition": "true", "body": loop_body}})
        return tmp_var or ""

    def for_expression(self, node: Node, statements: list):
        receiver = self.parse(self.find_child_by_field(node, "value"), statements)
        pattern = self.find_child_by_field(node, "pattern")
        loop_body = []
        if self.is_identifier(pattern):
            iter_name = self.read_node_text(pattern)
        else:
            iter_name = self.tmp_variable()
            self._bind_pattern(pattern, iter_name, "", [], loop_body)
        label = self._extract_loop_label(node)
        self._loop_break_targets.append((label, None))
        try:
            self._emit_block_with_tail(self.find_child_by_field(node, "body"), loop_body)
        finally:
            self._loop_break_targets.pop()
        self.append_stmts(statements, node, {"forin_stmt": {"name": iter_name, "receiver": receiver, "body": loop_body}})

    def return_expression(self, node: Node, statements: list):
        children = [c for c in node.named_children if not self.is_comment(c)]
        val = self.parse(children[0], statements) if children else ""
        self.append_stmts(statements, node, {"return_stmt": {"name": val}})
        return val

    def yield_expression(self, node: Node, statements: list):
        children = [c for c in node.named_children if not self.is_comment(c)]
        val = self.parse(children[0], statements) if children else ""
        self.append_stmts(statements, node, {"yield_stmt": {"name": val}})
        return val

    def break_expression(self, node: Node, statements: list):
        label = self._extract_loop_label(node)
        children = [c for c in node.named_children if not self.is_comment(c) and c.type != "label"]
        if children:
            bval = self.parse(children[0], statements)
            target_var = None
            for lbl, tvar in reversed(self._loop_break_targets):
                if not label or lbl == label:
                    target_var = tvar
                    break
            if target_var and bval not in (None, ""):
                self.append_stmts(statements, node, {"assign_stmt": {"target": target_var, "operand": bval}})
        stmt = {"name": label} if label else {}
        self.append_stmts(statements, node, {"break_stmt": stmt})

    def continue_expression(self, node: Node, statements: list):
        label = self._extract_loop_label(node)
        stmt = {"name": label} if label else {}
        self.append_stmts(statements, node, {"continue_stmt": stmt})

    # --- Expressions ---

    def binary_expression(self, node: Node, statements: list):
        op_node = self.find_child_by_field(node, "operator")
        left_node = self.find_child_by_field(node, "left")
        right_node = self.find_child_by_field(node, "right")
        op = self.read_node_text(op_node)
        left = self.parse(left_node, statements)
        right = self.parse(right_node, statements)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": op, "operand": left, "operand2": right}})
        return tmp_var

    def unary_expression(self, node: Node, statements: list):
        op_text = ""
        for child in node.children:
            if not child.is_named and self.read_node_text(child) in ("-", "*", "!"):
                op_text = self.read_node_text(child)
                break
        children = [c for c in node.named_children if not self.is_comment(c)]
        operand = self.parse(children[0], statements) if children else ""
        tmp_var = self.tmp_variable()
        if op_text == "*":
            self.append_stmts(statements, node, {"mem_read": {"target": tmp_var, "address": operand}})
        else:
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": op_text, "operand": operand}})
        return tmp_var

    def reference_expression(self, node: Node, statements: list):
        val = self.parse(self.find_child_by_field(node, "value"), statements)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"addr_of": {"target": tmp_var, "source": val}})
        return tmp_var

    def _emit_assign_to_lvalue(self, left_node, rhs_val, node, statements: list):
        if left_node is None:
            return ""
        ltype = left_node.type
        if ltype == "field_expression":
            obj = self.parse(self.find_child_by_field(left_node, "value"), statements)
            field = self.read_node_text(self.find_child_by_field(left_node, "field"))
            self.append_stmts(statements, node, {"field_write": {"receiver_object": obj, "field": field, "source": rhs_val}})
            return obj
        if ltype == "index_expression":
            elems = [c for c in left_node.named_children if not self.is_comment(c)]
            if len(elems) >= 2:
                arr = self.parse(elems[0], statements)
                idx = self.parse(elems[1], statements)
                self.append_stmts(statements, node, {"array_write": {"array": arr, "index": idx, "source": rhs_val}})
                return arr
        if ltype == "unary_expression":
            inner_children = [c for c in left_node.named_children if not self.is_comment(c)]
            addr = self.parse(inner_children[0], statements) if inner_children else ""
            self.append_stmts(statements, node, {"mem_write": {"address": addr, "source": rhs_val}})
            return addr
        if self.is_identifier(left_node):
            target = self.read_node_text(left_node)
            self.append_stmts(statements, node, {"assign_stmt": {"target": target, "operand": rhs_val}})
            return target
        if ltype == "parenthesized_expression":
            inner = [c for c in left_node.named_children if not self.is_comment(c)]
            return self._emit_assign_to_lvalue(inner[0], rhs_val, node, statements) if inner else ""
        if ltype == "_":
            return ""
        if ltype in ("tuple_expression", "array_expression"):
            elems = [c for c in left_node.named_children if not self.is_comment(c)]
            for idx, elem in enumerate(elems):
                elem_tmp = self.tmp_variable()
                self.append_stmts(statements, elem, {"array_read": {"target": elem_tmp, "array": rhs_val, "index": str(idx)}})
                self._emit_assign_to_lvalue(elem, elem_tmp, node, statements)
            return rhs_val
        if ltype == "struct_expression":
            body_node = self.find_child_by_field(left_node, "body")
            if body_node is not None:
                for child in body_node.named_children:
                    if child.type == "shorthand_field_initializer":
                        fname = self.read_node_text(self.find_child_by_type(child, "identifier") or child)
                        ftmp = self._emit_field_read(child, rhs_val, fname, statements)
                        self.append_stmts(statements, child, {"assign_stmt": {"target": fname, "operand": ftmp}})
                    elif child.type == "field_initializer":
                        fname = self.read_node_text(self.find_child_by_field(child, "field"))
                        fval = self.find_child_by_field(child, "value")
                        ftmp = self._emit_field_read(child, rhs_val, fname, statements)
                        self._emit_assign_to_lvalue(fval, ftmp, node, statements)
            return rhs_val
        return self._bind_pattern(left_node, rhs_val, "", [], statements)

    def assignment_expression(self, node: Node, statements: list):
        left_node = self.find_child_by_field(node, "left")
        right_node = self.find_child_by_field(node, "right")
        rhs_val = self.parse(right_node, statements)
        return self._emit_assign_to_lvalue(left_node, rhs_val, node, statements)

    def compound_assignment_expression(self, node: Node, statements: list):
        left_node = self.find_child_by_field(node, "left")
        right_node = self.find_child_by_field(node, "right")
        op_text = self.read_node_text(self.find_child_by_field(node, "operator")).rstrip("=")
        rhs_val = self.parse(right_node, statements)
        cur_val = self.parse(left_node, statements)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": op_text, "operand": cur_val, "operand2": rhs_val}})
        self._emit_assign_to_lvalue(left_node, tmp_var, node, statements)
        return tmp_var

    def type_cast_expression(self, node: Node, statements: list):
        val = self.parse(self.find_child_by_field(node, "value"), statements)
        dtype = self._read_type_text(self.find_child_by_field(node, "type"))
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"type_cast_stmt": {"target": tmp_var, "data_type": dtype, "source": val}})
        return tmp_var

    def field_expression(self, node: Node, statements: list):
        obj = self.parse(self.find_child_by_field(node, "value"), statements)
        field = self.read_node_text(self.find_child_by_field(node, "field"))
        return self._emit_field_read(node, obj, field, statements)

    def index_expression(self, node: Node, statements: list):
        elems = [c for c in node.named_children if not self.is_comment(c)]
        if len(elems) < 2:
            return self.parse(elems[0], statements) if elems else ""
        arr = self.parse(elems[0], statements)
        idx = self.parse(elems[1], statements)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": arr, "index": idx}})
        return tmp_var

    def _parse_arguments(self, args_node, statements: list) -> list:
        args_list = []
        if args_node is None:
            return args_list
        for child in args_node.named_children:
            if self.is_comment(child) or child.type == "attribute_item":
                continue
            val = self.parse(child, statements)
            if val is not None:
                args_list.append(val)
        return args_list

    def call_expression(self, node: Node, statements: list):
        func_node = self.find_child_by_field(node, "function")
        args_list = self._parse_arguments(self.find_child_by_field(node, "arguments"), statements)
        type_args = ""
        while func_node is not None and func_node.type == "generic_function":
            type_args = self._read_type_text(self.find_child_by_field(func_node, "type_arguments"))
            func_node = self.find_child_by_field(func_node, "function")

        tmp_return = self.tmp_variable()
        if func_node is not None and func_node.type == "field_expression":
            obj = self.parse(self.find_child_by_field(func_node, "value"), statements)
            field = self.read_node_text(self.find_child_by_field(func_node, "field"))
            self.append_stmts(statements, node, {"object_call_stmt": {"target": tmp_return, "receiver_object": obj, "field": field, "positional_args": args_list}})
            return tmp_return

        if func_node is not None and func_node.type in ("scoped_identifier", "scoped_type_identifier"):
            path_node = self.find_child_by_field(func_node, "path")
            leaf = self.read_node_text(self.find_child_by_field(func_node, "name"))
            if path_node is not None:
                recv = self.read_node_text(path_node) if path_node.type in ("self", "super", "crate") else self.parse(path_node, statements)
                self.append_stmts(statements, node, {"object_call_stmt": {"target": tmp_return, "receiver_object": recv, "field": leaf, "positional_args": args_list}})
                return tmp_return
            func_name = leaf
        else:
            func_name = self.parse(func_node, statements) if func_node is not None else ""

        gir = {"target": tmp_return, "name": func_name, "positional_args": args_list}
        if type_args:
            gir["type_parameters"] = type_args
        self.append_stmts(statements, node, {"call_stmt": gir})
        return tmp_return

    def self_expression(self, node: Node, statements: list):
        return LIAN_INTERNAL.SELF

    def generic_type(self, node: Node, statements: list):
        inner = self.find_child_by_field(node, "type")
        return self.parse(inner, statements) if inner is not None else self.read_node_text(node)

    def generic_function(self, node: Node, statements: list):
        func_node = self.find_child_by_field(node, "function")
        return self.parse(func_node, statements) if func_node is not None else ""

    def scoped_identifier(self, node: Node, statements: list):
        path_node = self.find_child_by_field(node, "path")
        leaf = self.read_node_text(self.find_child_by_field(node, "name"))
        if path_node is not None:
            recv = self.read_node_text(path_node) if path_node.type in ("self", "super", "crate") else self.parse(path_node, statements)
            if recv:
                return self._emit_field_read(node, recv, leaf, statements)
        return leaf

    def _collect_token_tree_args(self, token_tree_node, statements: list) -> list:
        args = []
        if token_tree_node is None:
            return args
        for child in token_tree_node.named_children:
            ctype = child.type
            if ctype in ("string_literal", "raw_string_literal", "char_literal"):
                args.append(self.string_literal(child, statements, None))
            elif ctype in ("integer_literal", "float_literal", "negative_literal"):
                args.append(self.number_literal(child, statements, None))
            elif ctype in ("boolean_literal", "identifier", "self", "super", "crate"):
                args.append(self.read_node_text(child))
            elif ctype == "scoped_identifier":
                args.append(self.scoped_identifier(child, statements))
            elif ctype == "token_tree":
                args.extend(self._collect_token_tree_args(child, statements))
        return args

    def macro_invocation(self, node: Node, statements: list):
        macro_node = self.find_child_by_field(node, "macro")
        macro_name = self.read_node_text(macro_node)
        token_tree = self.find_child_by_type(node, "token_tree")
        args_list = self._collect_token_tree_args(token_tree, statements)
        tmp_var = self.tmp_variable()
        if macro_name == "vec" or macro_name.endswith("::vec"):
            self.append_stmts(statements, node, {"new_array": {"target": tmp_var}})
            has_repeat_sep = token_tree is not None and any(
                not c.is_named and self.read_node_text(c) == ";" for c in token_tree.children
            )
            if has_repeat_sep and args_list:
                self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": "0", "source": args_list[0]}})
            else:
                for idx, arg in enumerate(args_list):
                    self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(idx), "source": arg}})
            return tmp_var
        self.append_stmts(statements, node, {"call_stmt": {"target": tmp_var, "name": f"{macro_name}!", "positional_args": args_list}})
        return tmp_var

    def struct_expression(self, node: Node, statements: list):
        name_node = self.find_child_by_field(node, "name")
        dtype = self._extract_short_type_name(name_node) or self._read_type_text(name_node)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_object": {"target": tmp_var, "data_type": dtype}})
        body_node = self.find_child_by_field(node, "body")
        if body_node is not None:
            for child in body_node.named_children:
                if child.type == "shorthand_field_initializer":
                    fname = self.read_node_text(self.find_child_by_type(child, "identifier") or child)
                    self.append_stmts(statements, child, {"field_write": {"receiver_object": tmp_var, "field": fname, "source": fname}})
                elif child.type == "field_initializer":
                    fname = self.read_node_text(self.find_child_by_field(child, "field"))
                    fval = self.parse(self.find_child_by_field(child, "value"), statements)
                    self.append_stmts(statements, child, {"field_write": {"receiver_object": tmp_var, "field": fname, "source": fval}})
                elif child.type == "base_field_initializer":
                    base_children = [c for c in child.named_children if not self.is_comment(c)]
                    if base_children:
                        base_val = self.parse(base_children[0], statements)
                        self.append_stmts(statements, child, {"field_write": {"receiver_object": tmp_var, "field": "__rest__", "source": base_val}})
        return tmp_var

    def array_expression(self, node: Node, statements: list):
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_array": {"target": tmp_var}})
        length_node = self.find_child_by_field(node, "length")
        if length_node is not None:
            elems = [c for c in node.named_children if c != length_node and not self.is_comment(c) and c.type != "attribute_item"]
            self.parse(length_node, statements)
            if elems:
                val = self.parse(elems[0], statements)
                if val is not None:
                    self.append_stmts(statements, elems[0], {"array_write": {"array": tmp_var, "index": "0", "source": val}})
            return tmp_var
        idx = 0
        for child in node.named_children:
            if self.is_comment(child) or child.type == "attribute_item":
                continue
            val = self.parse(child, statements)
            if val is not None:
                self.append_stmts(statements, child, {"array_write": {"array": tmp_var, "index": str(idx), "source": val}})
                idx += 1
        return tmp_var

    def closure_expression(self, node: Node, statements: list):
        attrs = self._collect_attrs(node)
        method_name = self.tmp_method()
        param_stmts = []
        body_stmts = []
        params_node = self.find_child_by_field(node, "parameters")
        if params_node is not None:
            for child in params_node.named_children:
                if self.is_comment(child):
                    continue
                if child.type == "parameter":
                    pat = self.find_child_by_field(child, "pattern")
                    dtype = self._read_type_text(self.find_child_by_field(child, "type"))
                    if self.is_identifier(pat):
                        pname = self.read_node_text(pat)
                    else:
                        pname = self.tmp_variable()
                        if pat is not None:
                            self._bind_pattern(pat, pname, "", [], body_stmts)
                    self.append_stmts(param_stmts, child, {"parameter_decl": {"name": pname, "data_type": dtype}})
                else:
                    if self.is_identifier(child):
                        pname = self.read_node_text(child)
                    else:
                        pname = self.tmp_variable()
                        self._bind_pattern(child, pname, "", [], body_stmts)
                    self.append_stmts(param_stmts, child, {"parameter_decl": {"name": pname, "data_type": ""}})

        ret_type = self._read_type_text(self.find_child_by_field(node, "return_type"))
        body_node = self.find_child_by_field(node, "body")
        if body_node is not None:
            if body_node.type == "block":
                self._emit_block_with_tail(body_node, body_stmts, return_tail=True)
            else:
                val = self.parse(body_node, body_stmts)
                if val is not None:
                    self.append_stmts(body_stmts, body_node, {"return_stmt": {"name": val}})

        self.append_stmts(statements, node, {
            "method_decl": {
                "attrs": attrs,
                "data_type": ret_type,
                "name": method_name,
                "parameters": param_stmts,
                "body": body_stmts,
            }
        })
        return method_name

    def try_expression(self, node: Node, statements: list):
        children = [c for c in node.named_children if not self.is_comment(c)]
        return self.parse(children[0], statements) if children else ""

    def await_expression(self, node: Node, statements: list):
        children = [c for c in node.named_children if not self.is_comment(c)]
        val = self.parse(children[0], statements) if children else ""
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"await_stmt": {"target": tmp_var, "operand": val}})
        return tmp_var

    def range_expression(self, node: Node, statements: list):
        children = [c for c in node.named_children if not self.is_comment(c)]
        last_val = ""
        for child in children:
            last_val = self.parse(child, statements)
        return last_val or self.read_node_text(node)

    def parenthesized_expression(self, node: Node, statements: list):
        children = [c for c in node.named_children if not self.is_comment(c)]
        return self.parse(children[0], statements) if children else ""
