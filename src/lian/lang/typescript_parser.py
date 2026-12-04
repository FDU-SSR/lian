#!/usr/bin/env python3

from tree_sitter import Node
from lian.lang import common_parser
from lian.config import config
class Parser(common_parser.Parser):
    def init(self):
        self._literal_map = {
            "null": self.regular_literal,
            "true": self.regular_literal,
            "false": self.regular_literal,
            "identifier": self.regular_literal,
            "number": self.regular_number_literal,
            "string": self.string_literal,
            "template_string": self.string_literal,
            "template_substitution": self.string_substitution,
            "this": self.this_literal,
            "super": self.super_literal,
            "private_property_identifier": self.regular_literal,
            "property_identifier": self.regular_literal,
            "shorthand_property_identifier": self.regular_literal,
        }
        self._declaration_map = {
            "function_declaration": self.method_declaration,
            "class_declaration": self.class_declaration,
            "interface_declaration": self.interface_declaration,
            "enum_declaration": self.enum_declaration,
            "type_alias_declaration": self.type_alias_declaration,
            "method_declaration": self.method_declaration,
            "abstract_class_declaration": self.class_declaration,
            "generator_function_declaration": self.method_declaration,
            "module": self.module_declaration,
            "import_alias": self.import_declaration,
            "method_definition": self.method_declaration,
            "abstract_method_signature": self.method_declaration,
            "method_signature": self.method_declaration,
            "public_field_definition": self.public_field_definition,
            "function_signature": self.method_declaration,
            "variable_declaration":self.variable_declaration,
            "lexical_declaration":self.variable_declaration,
        }
        self._expression_map = {
            "assignment_expression": self.assignment_expression,
            "assignment_pattern": self.assignment_expression,
            "pattern": self.pattern,
            "rest_pattern": self.pattern,
            "binary_expression": self.binary_expression,
            "subscript_expression": self.parse_subscript,
            "call_expression": self.call_expression,
            "unary_expression": self.unary_expression,
            "member_expression": self.member_expression,
            "ternary_expression": self.ternary_expression,
            "new_expression": self.new_expression,
            "yield_expression": self.yield_expression,
            "augmented_assignment_expression": self.augmented_assignment_expression,
            "non_null_expression": self.non_null_expression,
            "array": self.array,
            "parenthesized_expression": self.parenthesized_expression,
            "await_expression": self.await_expression,
            "as_expression": self.as_expression,
            "satisfies_expression": self.satisfies_expression,
            "type_assertion": self.type_assertion,
            "update_expression": self.update_expression,
            "object_assignment_pattern": self.assignment_expression,
            "pair_pattern": self.parse_pair_pattern,
            "object_pattern": self.parse_object,
            "object": self.parse_object,
            "pair": self.parse_pair_pattern,
            "spread_element": self.pattern,
            "arrow_function": self.arrow_function,
            "function_expression": self.method_declaration,
        }
        self._statement_map = {
            "statement_block": self.statement_block,
            "for_statement": self.for_statement,
            "for_in_statement": self.for_in_statement,
            "if_statement": self.if_statement,
            "while_statement": self.while_statement,
            "do_statement": self.do_statement,
            "switch_statement": self.switch_statement,
            "break_statement": self.break_statement,
            "continue_statement": self.continue_statement,
            "return_statement": self.return_statement,
            "throw_statement": self.throw_statement,
            "try_statement": self.try_statement,
            "export_statement": self.export_statement,
            "import_statement": self.import_statement,
            "labeled_statement": self.labeled_statement,
            "expression_statement": self.expression_statement,
            "with_statement": self.with_statement,
            "empty_statement": self.empty_statement,
        }

    def is_comment(self, node):
        return node.type in ["line_comment", "block_comment", "comment"]

    def is_identifier(self, node):
        return node.type in ("identifier", "statement_identifier")

    def obtain_literal_handler(self, node):
        return self._literal_map.get(node.type, None)

    def is_literal(self, node):
        return self.obtain_literal_handler(node) is not None

    def literal(self, node: Node, statements: list, replacement: list):
        handler = self.obtain_literal_handler(node)
        return handler(node, statements, replacement)

    def check_declaration_handler(self, node):
        return self._declaration_map.get(node.type, None)

    def is_declaration(self, node):
        return self.check_declaration_handler(node) is not None

    def declaration(self, node: Node, statements: list):
        handler = self.check_declaration_handler(node)
        return handler(node, statements)

    def check_expression_handler(self, node):
        return self._expression_map.get(node.type, None)

    def is_expression(self, node):
        return self.check_expression_handler(node) is not None

    def expression(self, node: Node, statements: list):
        handler = self.check_expression_handler(node)
        return handler(node, statements)

    def check_statement_handler(self, node):
        return self._statement_map.get(node.type, None)

    def is_statement(self, node):
        return self.check_statement_handler(node) is not None

    def statement(self, node: Node, statements: list):
        handler = self.check_statement_handler(node)
        return handler(node, statements)

    def string_literal(self, node: Node, statements: list, replacement: list):
        replacement = []
        for child in node.named_children:
            self.parse(child,statements,replacement)

        ret = self.read_node_text(node)
        if replacement:
            for expr, value in replacement:
                if expr is None or value is None:
                    continue
                ret = ret.replace(self.read_node_text(expr), str(value))

        ret = self.handle_hex_string(ret)
        if getattr(node, "type", None) == "template_string" and len(ret) >= 2 and ret[0] == "`" and ret[-1] == "`":
            ret = f'"{ret[1:-1]}"'
        return self.escape_string(ret)

    def string_substitution(self, node: Node, statements: list, replacement: list):
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expr is None:
            return ""
        shadow_expr = self.parse(expr, statements)
        replacement.append((node, shadow_expr))
        return shadow_expr

    def this_literal(self, node: Node, statements: list, replacement: list):
        return self.global_this()

    def super_literal(self, node: Node, statements: list, replacement: list):
        return self.global_super()

    def parse_subscript(self,node,statements,flag = 0):
        if flag == 1: # for write
            obj = self.parse(self.find_child_by_field(node, "object"), statements)
            optional_chain = self.find_child_by_field(node, "optional_chain")
            index = self.parse(self.find_child_by_field(node, "index"), statements)
            return obj,index
        else:
            obj = self.parse(self.find_child_by_field(node, "object"), statements)
            optional_chain = self.find_child_by_field(node, "optional_chain")
            index = self.parse(self.find_child_by_field(node, "index"), statements)
            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": obj, "index": index}})
            return tmp_var

    def non_null_expression(self, node: Node, statements: list):
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expr is None:
            return ""
        return self.parse(expr, statements)

    def parse_field(self, node: Node, statements: list):
        myobject = self.find_child_by_field(node, "object")
        field = self.find_child_by_field(node, "property")
        shadow_object = self.parse(myobject, statements)
        shadow_field = self.parse(field, statements)

        return (shadow_object, shadow_field)

    def assignment_expression(self, node: Node, statements: list):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")
        operator = self.find_child_by_field(node, "operator")
        shadow_operator = self.read_node_text(operator).replace("=", "")

        shadow_right = self.parse(right, statements)

        if left.type == "member_expression":
            shadow_object, field = self.parse_field(left, statements)
            if not shadow_operator:
                self.append_stmts(statements, node, {"field_write": {"receiver_object": shadow_object, "field": field, "source": shadow_right}})
                return shadow_right

            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": shadow_object, "field": field}})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt":
                                   {"target": tmp_var2, "operator": shadow_operator,
                                    "operand": tmp_var, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"field_write": {"receiver_object": shadow_object, "field": field, "source": tmp_var2}})

            return tmp_var2

        if left.type == "subscript_expression":
            shadow_array, shadow_index = self.parse_array(left, statements)

            if not shadow_operator:
                self.append_stmts(statements, node, {"array_write": {"array": shadow_array, "index": shadow_index, "source": shadow_right}})
                return shadow_right

            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_array, "index": shadow_index}})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt":
                                   {"target": tmp_var2, "operator": shadow_operator,
                                    "operand": tmp_var, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"array_write": {"array": shadow_array, "index": shadow_index, "source": tmp_var2}})

            return tmp_var2

        # 数组解构
        if left.type == "array_pattern":
            index = 0
            for p in left.named_children:
                if self.is_comment(p):
                    continue

                pattern = self.parse(p, statements)

                self.append_stmts(statements, node, {"array_read": {"target": pattern, "array": shadow_right, "index": str(index)}})
                index += 1

            return shadow_right

        # 对象解构
        if left.type == "object_pattern":
            for p in left.named_children:
                if self.is_comment(p):
                    continue

                if p.type == "shorthand_property_identifier_pattern":
                    pattern = self.read_node_text(p)

                    self.append_stmts(statements, node, {"field_read": {"target": pattern, "receiver_object": shadow_right, "field": pattern}})
                elif p.type == "pair_pattern":
                    left_child = self.find_child_by_field(p, "key")
                    right_child = self.find_child_by_field(p, "value")

                    shadow_left_child = self.property_name(left_child, statements)
                    shadow_right_child = self.parse(right_child, statements)

                    self.append_stmts(statements, node, {"field_read": {"target": shadow_right_child, "receiver_object": shadow_right, "field": shadow_left_child}})
            return shadow_right

        shadow_left = self.read_node_text(left)
        if not shadow_operator:
            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operand": shadow_right}})
        else:
            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operator": shadow_operator,
                                               "operand": shadow_left, "operand2": shadow_right}})
        return shadow_left

    def property_name(self, node: Node, statements: list):
        if (node.type == "property_identifier" or
                node.type == "private_property_identifier" or
                node.type == "computed_property_name"):
            shadow_name = self.read_node_text(node)
        else:
            shadow_name = self.parse(node, statements)

        return shadow_name

    def parse_array_pattern(self, node: Node, statements: list):
        elements = node.named_children
        shadow_left_list = []
        for element in elements:
            if self.is_comment(element):
                continue
            shadow_element = self.parse(element, statements)
            shadow_left_list.append(shadow_element)
        return shadow_left_list

    def pattern(self, node: Node, statements: list):
        return self.parse(node.named_children[0], statements)

    def binary_expression(self, node: Node, statements: list):
        operator = self.find_child_by_field(node, "operator")
        shadow_operator = self.read_node_text(operator)
        right = self.find_child_by_field(node, "right")
        shadow_right = self.parse(right, statements)
        left = self.find_child_by_field(node, "left")

        if shadow_operator == "in" and left.type == "private_property_identifier":
            shadow_left = self.parse_private_property_identifier(left, statements)
        else:
            shadow_left = self.parse(left, statements)

        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": shadow_operator, "operand": shadow_left,
                                        "operand2": shadow_right}})
        return tmp_var

    def parse_private_property_identifier(self, node: Node, statements: list):
            return self.read_node_text(node)

    def call_expression(self, node: Node, statements: list):
        name = self.find_child_by_field(node, "function")
        shadow_name = self.parse(name, statements)

        type_arguments = self.find_child_by_field(node, "type_arguments")
        type_text = self.read_node_text(type_arguments)[1:-1] if type_arguments else ""

        args = self.find_child_by_field(node, "arguments")
        args_list = []

        if args.named_child_count > 0:
            for child in args.named_children:
                if self.is_comment(child):
                    continue

                shadow_variable = self.parse(child, statements)
                if shadow_variable:
                    args_list.append(shadow_variable)

        tmp_return = self.tmp_variable()
        self.append_stmts(statements, node, {"call_stmt": {"target": tmp_return, "name": shadow_name, "positional_args": args_list,"data_type": type_text}})

        return tmp_return

    def unary_expression(self, node: Node, statements: list):
        operator = self.find_child_by_field(node, "operator")
        shadow_operator = self.read_node_text(operator)
        argument = self.find_child_by_field(node, "argument")
        shadow_argument = self.parse(argument, statements)

        tmp_var = self.tmp_variable()

        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": shadow_operator, "operand": shadow_argument}})
        return tmp_var

    def member_expression(self, node: Node, statements: list,flag = 0):
        if flag == 1: # for write
            obj = self.parse(self.find_child_by_field(node, "object"), statements)
            optional_chain = self.find_child_by_field(node, "optional_chain")
            property_ = self.parse(self.find_child_by_field(node, "property"), statements)
            return obj,property_
        else:
            obj = self.parse(self.find_child_by_field(node, "object"), statements)
            optional_chain = self.find_child_by_field(node, "optional_chain")
            property_ = self.parse(self.find_child_by_field(node, "property"), statements)
            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": obj, "field": property_}})
            return tmp_var

    def ternary_expression(self, node: Node, statements: list):
        condition = self.find_child_by_field(node, "condition")
        consequence = self.find_child_by_field(node, "consequence")
        alternative = self.find_child_by_field(node, "alternative")

        condition = self.parse(condition, statements)

        body = []
        elsebody = []
        tmp_var = self.tmp_variable()

        expr1 = self.parse(consequence, body)
        body.append({"assign_stmt": {"target": tmp_var, "operand": expr1}})

        expr2 = self.parse(alternative, elsebody)
        elsebody.append({"assign_stmt": {"target": tmp_var, "operand": expr2}})

        self.append_stmts(statements, node, {"if_stmt": {"condition": condition, "then_body": body, "else_body": elsebody}})
        return tmp_var

    def new_expression(self, node: Node, statements: list):
        gir_node = {}
        constructor = self.find_child_by_field(node, "constructor")
        if constructor is None:
            tmp_var = self.tmp_variable()
            gir_node["data_type"] = ""
            gir_node["positional_args"] = []
            gir_node["target"] = tmp_var
            self.append_stmts(statements, node, {"new_object": gir_node})
            return tmp_var
        if constructor.type == "array":
            return self.array(constructor, statements)

        else:
            gir_node["data_type"] = self.read_node_text(constructor)

            type_parameters = self.find_child_by_field(node, "type_arguments")
            if type_parameters:
                gir_node["type_parameters"] = self.read_node_text(type_parameters)[1:-1]

            arguments = self.find_child_by_field(node, "arguments")
            argument_list = []
            if arguments and arguments.named_child_count > 0:
                for arg in arguments.named_children:
                    if self.is_comment(arg):
                        continue
                    shadow_arg = self.parse(arg, statements)
                    if shadow_arg:
                        argument_list.append(shadow_arg)

            gir_node["positional_args"] = argument_list
            tmp_var = self.tmp_variable()
            gir_node["target"] = tmp_var
            self.append_stmts(statements, node, {"new_object": gir_node})
            return tmp_var

    def yield_expression(self, node: Node, statements: list):
        shadow_expr = ""
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expr is not None:
            shadow_expr = self.parse(expr, statements)

        self.append_stmts(statements, node, {"yield_stmt": {"name": shadow_expr}})
        return shadow_expr

    def augmented_assignment_expression(self, node: Node, statements: list):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")
        shadow_right = self.parse(right, statements)
        operator = self.find_child_by_field(node, "operator")
        shadow_operator = self.read_node_text(operator).replace("=", "")

        if left.type == "subscript_expression":
            shadow_array,shadow_index = self.parse_subscript(left, statements,1)

            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_array, "index": shadow_index, }})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt":
                                   {"target": tmp_var2, "operator": shadow_operator,
                                    "operand": tmp_var, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"array_write": {"array": shadow_array, "index": shadow_index, "source": tmp_var2}})
            return tmp_var2

        if left.type == "parenthesized_expression":
            shadow_left = self.parse(left, statements)
            if type(shadow_left) == list:
                for i in range(len(shadow_left)):
                    tmp_var = self.tmp_variable()
                    self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_right,"index": str(i)}})
                    self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left[i], "operator": shadow_operator,
                                                         "operand": shadow_left[i], "operand2": tmp_var}})
                return shadow_left

            else:
                self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operator": shadow_operator,
                                               "operand": shadow_left, "operand2": shadow_right}})
                return shadow_left

        if left.type == "member_expression":
            shadow_receiver_obj, shadow_field = self.member_expression(left, statements,1)
            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": shadow_receiver_obj, "field": shadow_field}})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var2, "operator": shadow_operator,
                                               "operand": tmp_var, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"field_write": {"receiver_object": shadow_receiver_obj, "field": shadow_field, "source": tmp_var2}})
            return tmp_var2

        shadow_left = self.read_node_text(left)
        self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operator": shadow_operator,
                                               "operand": shadow_left, "operand2": shadow_right}})
        return shadow_left

    def array(self, node: Node, statements: list):
        tmp_var = self.tmp_variable()
        data_type = set()
        elements = node.named_children
        for element in elements:
            data_type.add(element.type)
        data_type = list(data_type)
        self.append_stmts(statements, node, {"new_array": {"target": tmp_var, "data_type": data_type}})
        for i, element in enumerate(elements):
            if self.is_comment(element):
                continue
            shadow_element = self.parse(element, statements)
            self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(i), "source": shadow_element}})
        return tmp_var

    def parenthesized_expression(self, node: Node, statements: list):
        sub = next((c for c in node.named_children if not self.is_comment(c)), None)
        if sub is None:
            return ""
        if sub.type == "sequence_expression":
            return self.parse_sequence_expression(sub, statements)
        return self.parse(sub, statements)

    def regular_literal(self, node: Node, statements: list, replacement: list):
        return self.read_node_text(node)

    def regular_number_literal(self, node: Node, statements: list, replacement: list):
        value = self.read_node_text(node)
        value = self.common_eval(value)
        return str(value)

    def parse_sequence_expression(self, node: Node, statements: list):
        sub_expressions = node.named_children
        last = ""
        for sub_expression in sub_expressions:
            if self.is_comment(sub_expression):
                continue
            last = self.parse(sub_expression, statements)
        return last

    def await_expression(self, node: Node, statements: list):
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expr is None:
            return ""
        shadow_expr = self.parse(expr, statements)
        self.append_stmts(statements, node, {"await_stmt": {"target": shadow_expr}})
        return shadow_expr

    def satisfies_expression(self, node: Node, statements: list):
        named = [c for c in node.named_children if not self.is_comment(c)]
        if len(named) < 2:
            return self.parse(named[0], statements) if named else ""
        shadow_expr = self.parse(named[0], statements)
        shadow_type = self.read_node_text(named[1])
        self.append_stmts(statements, node, {"type_assertion": {"data_type": [shadow_type], "target": shadow_expr}})
        return shadow_expr

    def as_expression(self, node: Node, statements: list):
        named = [c for c in node.named_children if not self.is_comment(c)]
        if not named:
            return ""
        shadow_expr = self.parse(named[0], statements)
        if len(named) < 2:
            shadow_type = self.read_node_text(node.children[2]) if len(node.children) > 2 else "const"
        else:
            shadow_type = self.read_node_text(named[1])
        self.append_stmts(statements, node, {"type_assertion": {"data_type": [shadow_type], "target": shadow_expr}})
        return shadow_expr

    def parse_type_arg(self, node):
        # ???????
        ret = []
        for child in node.named_children:
            ret.append(self.read_node_text(child))
        return ret

    def type_assertion(self, node: Node, statements: list):
        named = [c for c in node.named_children if not self.is_comment(c)]
        if len(named) < 2:
            return self.parse(named[0], statements) if named else ""
        shadow_typ_arg = self.parse_type_arg(named[0])
        shadow_expr = self.parse(named[1], statements)
        self.append_stmts(statements, node, {"type_assertion": {"data_type": shadow_typ_arg, "target": shadow_expr}})
        return shadow_expr

    def update_expression(self, node: Node, statements: list):
        shadow_node = self.read_node_text(node)

        operator = "-"
        if "+" == shadow_node[0] or "+" == shadow_node[-1]:
            operator = "+"

        is_after = False
        if shadow_node[-1] == operator:
            is_after = True

        tmp_var = self.tmp_variable()

        expression = self.find_child_by_field(node, "argument") or next((c for c in node.named_children if not self.is_comment(c)), None)
        if expression is None:
            return ""
        if expression.type == "member_expression":
            shadow_object, field = self.member_expression(expression, statements, 1)

            self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": shadow_object, "field": field}})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var2, "operator": operator, "operand": tmp_var, "operand2": "1"}})
            self.append_stmts(statements, node, {"field_write": {"receiver_object": shadow_object, "field": field, "source": tmp_var2}})

            if is_after:
                return tmp_var
            return tmp_var2

        if expression.type == "subscript_expression":
            shadow_array, shadow_index = self.parse_subscript(expression, statements, 1)

            self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_array, "index": shadow_index}})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node,
                {"assign_stmt": {"target": tmp_var2, "operator": operator, "operand": tmp_var, "operand2": "1"}})
            self.append_stmts(statements, node, {"array_write": {"array": shadow_array, "index": shadow_index, "source": tmp_var2}})

            if is_after:
                return tmp_var
            return tmp_var2

        shadow_expression = self.parse(expression, statements)

        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operand": shadow_expression}})
        self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_expression, "operator": operator,
                                           "operand": shadow_expression, "operand2": "1"}})

        if is_after:
            return tmp_var
        return shadow_expression

    def parse_pair_pattern(self, node: Node, statements: list):
        key_node = self.find_child_by_field(node, "key") or (node.named_children[0] if node.named_child_count > 0 else None)
        val_node = self.find_child_by_field(node, "value") or (node.named_children[1] if node.named_child_count > 1 else None)
        key = self.read_node_text(key_node) if key_node else ""
        value = self.parse(val_node, statements) if val_node else ""
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_record": {"target": tmp_var}})
        self.append_stmts(statements, node, {"record_write": {"receiver_record": tmp_var, "key": key, "value": value}})
        return tmp_var

    def parse_object(self, node: Node, statements: list):
        obj_children = node.named_children
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_array": {"target": tmp_var, "data_type": "object"}})
        emitted_count = 0
        for i, child in enumerate(obj_children):
            if self.is_comment(child):
                continue
            if (
                emitted_count >= config.MAX_STATE_FIELDS
                and self.is_pure_literal_initializer_node(child)
            ):
                continue
            emitted_count += 1
            res = self.parse(child, statements)
            self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(i), "source": res}})
        return tmp_var

    def parse_array(self, node: Node, statements: list):
        array = self.find_child_by_field(node, "object")
        shadow_object = self.parse(array, statements)

        index = self.find_child_by_field(node, "index")
        shadow_index = self.parse(index, statements)
        return (shadow_object, shadow_index)

    def method_declaration(self, node: Node, statements: list):
        child = self.find_child_by_field(node, "name")
        name = self.read_node_text(child) if child else self.tmp_method()

        modifiers = []
        child = self.find_child_by_type(node, "accessibility_modifier")
        if child:
            modifiers.append(self.read_node_text(child))

        child = self.find_child_by_type(node, "override_modifier")
        if child:
            modifiers.append(self.read_node_text(child))

        child = self.find_child_by_field(node, "type_parameters")
        type_parameters = self.read_node_text(child)[1:-1]

        child = self.find_child_by_field(node, "return_type")
        return_type = ""
        if child:
            named_cld = child.named_children
            if named_cld:
                return_type = self.read_node_text(named_cld[0])

        new_parameters = []
        init = []
        child = self.find_child_by_field(node, "parameters")
        if child and child.named_child_count > 0:
            # need to deal with parameters
            for p in child.named_children:
                if self.is_comment(p):
                    continue

                self.formal_parameter(p, new_parameters,init)

        new_body = []
        child = self.find_child_by_field(node, "body")
        if child:
            for stmt in child.named_children:
                if self.is_comment(stmt):
                    continue

                self.parse(stmt, new_body)

        self.append_stmts(statements, node, {"method_decl": {"attrs": modifiers, "data_type": return_type, "name": name, "type_parameters": type_parameters,
                             "parameters": new_parameters, "init": init, "body": new_body}})

        return name

    def module_declaration(self,node,statements):
        name = self.find_child_by_field(node, "name")
        name = self.read_node_text(name)

        new_body = []
        child = self.find_child_by_field(node, "body")
        if child:
            for stmt in child.named_children:
                if self.is_comment(stmt):
                    continue

                self.parse(stmt, new_body)

        self.append_stmts(statements, node, {"namespace_decl": {"name": name, "body": new_body}})

    def import_declaration(self,node,statements):
        pass

    def variable_declaration(self, node: Node, statements: list):
        attrs = []
        kind = self.find_child_by_field(node, "kind")
        if kind:
            shadow_kind = self.read_node_text(kind)
            attrs.append(shadow_kind)
        else:
            attrs.append("var")

        return_vals = []

        declarators = node.named_children
        for child in declarators:
            if self.is_comment(child) or child.type == "ERROR":
                continue

            has_init = False
            name = self.find_child_by_field(child, "name")
            value = self.find_child_by_field(child, "value")
            shadow_value = ""
            if value:
                has_init = True
                shadow_value = self.parse(value, statements)

            if name.type == "identifier":
                shadow_name = self.read_node_text(name)

                return_vals.append(shadow_name)

                self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "name": shadow_name}})

                if has_init:
                    self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_name, "operand": shadow_value}})
            elif name.type == "array_pattern":  # 数组解构
                index = 0
                for p in name.named_children:
                    if self.is_comment(p):
                        continue

                    pattern = self.parse(p, statements)

                    return_vals.append(pattern)

                    self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "name": pattern}})

                    if has_init:
                        self.append_stmts(statements, node, {"array_read": {"target": pattern, "array": shadow_value, "index": str(index)}})
                    index += 1
            elif name.type == "object_pattern": # 对象解构
                for p in name.named_children:
                    if self.is_comment(p):
                        continue

                    if p.type == "shorthand_property_identifier_pattern":
                        # 例如： const {name, age} = {name: "tom", age: 18}
                        pattern = self.read_node_text(p)

                        return_vals.append(pattern)

                        self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "name": pattern}})

                        if has_init:
                            self.append_stmts(statements, node, {"field_read": {"target": pattern, "receiver_object": shadow_value, "field": pattern}})
                    elif p.type == "pair_pattern":
                        # 例如： const {name: n, age: a} = {name: "tom", age: 18}
                        left_child = self.find_child_by_field(p, "key")
                        right_child = self.find_child_by_field(p, "value")

                        shadow_left_child = self.property_name(left_child, statements)
                        shadow_right_child = self.parse(right_child, statements)

                        return_vals.append(shadow_right_child)

                        self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "name": shadow_right_child}})

                        if has_init:
                            self.append_stmts(statements, node, {"field_read": {"target": shadow_right_child, "receiver_object": shadow_value, "field": shadow_left_child}})
                    elif p.type == "object_assignment_pattern":
                        left_child = self.find_child_by_field(p, "left")
                        right_child = self.find_child_by_field(p, "right")
                        shadow_left_child = self.read_node_text(left_child)
                        shadow_right_child = self.parse(right_child, statements)
                        return_vals.append(shadow_left_child)
                        self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "name": shadow_left_child}})
                        self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left_child, "operand": shadow_right_child}})
                        if has_init:
                            self.append_stmts(statements, node, {"field_read": {"target": shadow_left_child, "receiver_object": shadow_value, "field": shadow_left_child}})
                    elif p.type == "rest_pattern":
                        rest_target = p.named_children[-1]
                        shadow_rest = self.parse(rest_target, statements)
                        return_vals.append(shadow_rest)
                        self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "name": shadow_rest}})
                        if has_init:
                            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_rest, "operand": shadow_value}})
        return return_vals

    CLASS_TYPE_MAP = {
        "class_declaration": "class",
        "abstract_class_declaration": "class",
        "interface_declaration": "interface",
    }

    def class_declaration(self, node: Node, statements: list):
        gir_node = {}

        gir_node["attrs"] = []
        gir_node["init"] = []
        gir_node["static_init"] = []
        gir_node["fields"] = []
        gir_node["methods"] = []
        gir_node["nested"] = []

        if node.type in self.CLASS_TYPE_MAP:
            gir_node["attrs"].append(self.CLASS_TYPE_MAP[node.type])

        for child in self.find_children_by_type(node, "decorator"):
            m = self.parse(child, statements)
            if m:
                gir_node["attrs"].append(m)

        if "abstract" in self.read_node_text(node).split():
            gir_node["attrs"].append("abstract")

        name = self.find_child_by_field(node, "name")
        if name:
            gir_node["name"] = self.read_node_text(name)

        child = self.find_child_by_field(node, "type_parameters")
        if child:
            type_parameters = self.read_node_text(child)
            gir_node["type_parameters"] = type_parameters[1:-1]

        gir_node["supers"] = []
        child = self.find_child_by_type(node, "class_heritage")
        if child:
            for clause in child.named_children:
                if self.is_comment(clause):
                    continue
                if clause.type in ("extends_clause", "implements_clause"):
                    for sup in clause.named_children:
                        if not self.is_comment(sup):
                            gir_node["supers"].append(self.read_node_text(sup))
                else:
                    gir_node["supers"].append(self.read_node_text(clause))

        child = self.find_child_by_field(node, "body")
        self.class_body(child, gir_node)

        self.append_stmts(statements, node, {f"{self.CLASS_TYPE_MAP[node.type]}_decl": gir_node})
        return gir_node.get("name", "")

    def class_body(self, node, gir_node):
        if not node:
            return

        subtypes = ["method_signature", "method_definition","abstract_method_signature"]

        for st in subtypes:
            children = self.find_children_by_type(node, st)
            if not children:
                continue

            for child in children:
                self.parse(child, gir_node["methods"])

        children = self.find_children_by_type(node, "public_field_definition")
        if children:
            for child in children:
                statements = []
                extra = gir_node["init"]
                if 'static' in self.read_node_text(child).split():
                    extra = gir_node["static_init"]
                self.parse(child, statements)
                for stmt in statements:
                    if "variable_decl" in stmt:
                        gir_node["fields"].append(stmt)
                    elif "assign_stmt" in stmt and "operator" not in stmt["assign_stmt"]:
                        field = stmt["assign_stmt"]
                        extra.append({"field_write": {"receiver_object": self.global_this(),
                                                            "field": field["target"], "source": field["operand"]}})
                    else:
                        extra.append(stmt)

        children = self.find_children_by_type(node, "class_static_block")
        if children:
            for child in children:
                extra = gir_node["static_init"]
                statements = []
                body_node = self.find_child_by_field(child, "body") or next((c for c in child.named_children if not self.is_comment(c)), None)
                if body_node:
                    self.statement_block(body_node, statements)
                for stmt in statements:
                    if 'variable_decl' in stmt:
                        gir_node["fields"].append(stmt)
                    elif 'assign_stmt' in stmt and "operator" not in stmt["assign_stmt"]:
                        field = stmt["assign_stmt"]
                        extra.append({"field_write": {"receiver_object": self.global_this(),
                                                            "field": field["target"], "source": field["operand"]}})
                    elif 'method_decl' in stmt:
                        gir_node["methods"].append(stmt)
                    else:
                        gir_node["nested"].append(stmt)

    def public_field_definition(self, node: Node, statements: list):

        child = self.find_child_by_type(node,"accessibility_modifier")
        attrs=[]
        if child:
            attrs.append(self.read_node_text(child))
        child = self.find_child_by_type(node,"override_modifier")
        if child:
            attrs.append(self.read_node_text(child))

        if 'static' in self.read_node_text(node).split():
            attrs.append("static")

        has_init = False

        data_type = self.find_child_by_field(node, "type")
        shadow_type=""
        if data_type:
            named_cld = data_type.named_children
            if named_cld:
                shadow_type = self.read_node_text(named_cld[0])

        name = self.find_child_by_field(node, "name")
        name = self.read_node_text(name)
        value = self.find_child_by_field(node, "value")
        if value:
            has_init = True

        if value and value.type == "subscript_expression":
            tmp_var = self.parse_subscript(value,statements)

            shadow_value = tmp_var
        else:
            shadow_value = self.parse(value, statements)

        self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "data_type": shadow_type, "name": name}})
        if has_init:
            self.append_stmts(statements, node, {"assign_stmt": {"target": name, "operand": shadow_value}})


    def interface_declaration(self, node: Node, statements: list):
        gir_node = {}

        gir_node["attrs"] = []
        gir_node["init"] = []
        gir_node["static_init"] = []
        gir_node["fields"] = []
        gir_node["methods"] = []
        gir_node["nested"] = []

        if node.type in self.CLASS_TYPE_MAP:
            gir_node["attrs"].append(self.CLASS_TYPE_MAP[node.type])

        name = self.find_child_by_field(node, "name")
        if name:
            gir_node["name"] = self.read_node_text(name)

        child = self.find_child_by_field(node, "type_parameters")
        if child:
            type_parameters = self.read_node_text(child)
            gir_node["type_parameters"] = type_parameters[1:-1]

        gir_node["supers"] = []
        child = self.find_child_by_type(node, "extends_type_clause")
        if child:
            for sup in child.named_children:
                if not self.is_comment(sup):
                    gir_node["supers"].append(self.read_node_text(sup))

        child = self.find_child_by_field(node, "body")
        self.object_type(child, gir_node)

        self.append_stmts(statements, node, {f"{self.CLASS_TYPE_MAP[node.type]}_decl": gir_node})
        return gir_node.get("name", "")

    def object_type(self, node, gir_node):
        subtypes = ["method_signature", "construct_signature"]
        for st in subtypes:
            children = self.find_children_by_type(node, st)
            if not children:
                continue

            for child in children:
                self.method_declaration(child, gir_node["methods"])

        children = self.find_children_by_type(node, "call_signature")
        if children:
            for child in children:
                self.arrow_function(child, gir_node["methods"])

        children = self.find_children_by_type(node, "property_signature")
        if children:
            for child in children:
                self.public_field_definition(child, gir_node["fields"])

        # children = self.find_children_by_type(node, "index_signature")

        children = self.find_children_by_type(node, "export_statement")
        if children:
            for child in children:
                self.export_statement(child, gir_node["nested"])

    def enum_declaration(self, node: Node, statements: list):
        gir_node = {}
        gir_node["attrs"] = []
        gir_node["init"] = []
        gir_node["static_init"] = []
        gir_node["fields"] = []
        gir_node["methods"] = []
        gir_node["enum_constants"] = []
        gir_node["nested"] = []

        child = self.find_child_by_field(node, "name")
        gir_node["name"] = self.read_node_text(child)

        gir_node["supers"] = []

        child = self.find_child_by_field(node, "body")
        self.enum_body(child, gir_node)

        self.append_stmts(statements, node, {"enum_decl": gir_node})

    def enum_body(self, node, gir_node):
        if not node:
            return
        children = node.named_children
        if children:
            for child in children:
                if self.is_comment(child):
                    continue
                if child.type == "property_identifier":
                    name = self.read_node_text(child)
                    gir_node["fields"].append(
                        {"variable_decl": {"data_type":"", "name":name}}
                    )
                else:
                    name = self.find_child_by_field(child, "name")
                    name = self.read_node_text(name)
                    gir_node["fields"].append(
                        {"variable_decl": {"data_type":"", "name":name}}
                    )
                    value = self.find_child_by_field(child, "value")
                    if value:
                        statements = []
                        shadow_value = self.parse(value, statements)
                        gir_node["init"].extend(statements)
                        gir_node["init"].append({"assign_stmt": {"target": name, "operand": shadow_value}})

    def type_alias_declaration(self, node: Node, statements: list):
        child = self.find_child_by_field(node, "name")
        name = self.read_node_text(child)

        type_parameters = self.find_child_by_field(node, "type_parameters")
        if type_parameters:
            type_parameters = self.read_node_text(type_parameters)
            type_parameters = type_parameters[1:-1]

        typ = self.find_child_by_field(node, "value")
        shadow_type = self.read_node_text(typ)

        self.append_stmts(statements, node, {"type_alias_decl": {"name": name, "type_parameters": type_parameters, "data_type": shadow_type}})

    def function_expression(self, node: Node, statements: list):
        return self.method_declaration(node, statements)

    def arrow_function(self, node: Node, statements: list):
        tmp_func = self.tmp_method()
        child = self.find_child_by_field(node, "type_parameters")
        type_parameters = self.read_node_text(child)[1:-1]

        child = self.find_child_by_field(node, "return_type")
        return_type = ""
        if child:
            named_cld = child.named_children
            if named_cld:
                return_type = self.read_node_text(named_cld[0])


        new_parameters = []
        init = []
        simple_param = self.find_child_by_field(node, "parameter")
        if simple_param:
            new_parameters.append({"parameter_decl": {"name": self.read_node_text(simple_param)}})
        else:
            child = self.find_child_by_field(node, "parameters")
            if child and child.named_child_count > 0:
                for p in child.named_children:
                    if self.is_comment(p):
                        continue

                    self.formal_parameter(p, new_parameters, init)

        new_body = []
        body = self.find_child_by_field(node, "body")
        if body:
            if body.type == "statement_block":
                for stmt in body.named_children:
                    if self.is_comment(stmt):
                        continue
                    self.parse(stmt, new_body)
            else:
                shadow_expr = self.parse(body, new_body)
                new_body.append({"return_stmt": {"name": shadow_expr}})

        self.append_stmts(statements, node, {
            "method_decl": {
                "name": tmp_func,
                "type_parameters": type_parameters,
                "parameters": new_parameters,
                "init": init,
                "body": new_body,
                "data_type": return_type,
            }
        })

        return tmp_func

    def statement_block(self, node: Node, statements: list):
        children = node.named_children
        for child in children:
            if self.is_comment(child):
                continue
            self.parse(child, statements)

    def formal_parameter(self, node: Node, statements: list, init=None):
        if init is None:
            init = []
        modifiers = []
        child = self.find_child_by_type(node, "accessibility_modifier")
        if child:
            modifiers.append(self.read_node_text(child))

        child = self.find_child_by_type(node, "override_modifier")
        if child:
            modifiers.append(self.read_node_text(child))

        # child = self. find readonly

        child = self.find_child_by_field(node, "pattern")
        name = self.parse(child, statements)

        child = self.find_child_by_field(node, "value")
        if child:
            value = self.parse(child, statements)
            init.append({"assign_stmt": {"target": name, "operand": value}})

        child = self.find_child_by_field(node, "type")
        data_type = ""
        if child:
            named_cld = child.named_children
            if named_cld:
                data_type = self.read_node_text(named_cld[0])

        self.append_stmts(statements, node, {"parameter_decl": {"attrs": modifiers, "data_type": data_type, "name": name}})

     # /* TODO prerequisites: lexical_declaration, variable_declaration not implemented
    def for_statement(self, node: Node, statements: list):
        init_children = self.find_children_by_field(node, "initializer")
        step_children = self.find_children_by_field(node, "increment")

        condition = self.find_child_by_field(node, "condition")

        init_body = []
        condition_init = []
        step_body = []

        shadow_condition = self.parse(condition, condition_init)
        for child in init_children:
            self.parse(child, init_body)

        # Change from Java: may contain no step expressions. Leave step_body blank.
        # if step_children and step_children.named_child_count > 0:
        if step_children:
            for child in step_children:
                self.parse(child, step_body)

        for_body = []

        block = self.find_child_by_field(node, "body")
        self.parse(block, for_body)

        self.append_stmts(statements, node, {"for_stmt":
                               {"init_body": init_body,
                                "condition": shadow_condition,
                                "condition_prebody": condition_init,
                                "update_body": step_body,
                                "body": for_body}})

    def for_in_statement(self, node: Node, statements: list):
        child = self.find_child_by_field(node, "kind")
        modifiers = self.read_node_text(child).split()

        target = self.tmp_variable()

        for_body = []

        left = self.find_child_by_field(node, "left")
        if left.type == "array_pattern":
            '''
                for (const [key, value] of iterable) {
                    console.log(value);
                }
                对于这种形式的语句, forin_stmt指令中的name为一个临时变量,
                    在body中将该临时变量解构赋值给key与value
            '''
            shadow_name = self.tmp_variable()
            index = 0
            for p in left.named_children:
                if self.is_comment(p):
                    continue

                name = self.parse(p, statements)
                for_body.append({"array_read": {"target": name, "array": shadow_name, "index": str(index)}})
                index += 1
        else:
            shadow_name = self.parse(left, statements)

        right = self.find_child_by_field(node, "right")
        shadow_value = self.parse(right, statements)

        self.append_stmts(statements, node, {"assign_stmt": {"target": target, "operand": '0'}})
        length = self.tmp_variable()
        self.append_stmts(statements, node, {"call_stmt": {"target": length, "name": "len", "positional_args": [shadow_value]}})
        condition = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": condition, "operand": target, "operand2": length, "operator": '<'}})

        elem_body = []
        if left.type == "array_pattern":
            for idx, read_stmt in enumerate(for_body):
                elem_body.append(read_stmt)
            for_body = []

        tmp_var = self.tmp_variable()
        for_body.append({"array_read": {"target": tmp_var, "array": shadow_value, "index": target}})
        for_body.append({"assign_stmt": {"target": shadow_name, "operand": tmp_var}})
        for_body.extend(elem_body)
        for_body.append({"assign_stmt": {"target": target, "operand": target, "operand2": '1', "operator": '+'}})
        body = self.find_child_by_field(node, "body")
        self.parse(body, for_body)
        for_body.append({"assign_stmt": {"target": condition, "operand": target, "operand2": length, "operator": '<'}})

        self.append_stmts(statements, node, {"while_stmt": {"attrs": modifiers, "condition": condition, "body": for_body}})

    def if_statement(self, node: Node, statements: list):
        condition_part = self.find_child_by_field(node, "condition")
        true_part = self.find_child_by_field(node, "consequence")
        false_part = self.find_child_by_field(node, "alternative")

        true_body = []

        shadow_condition = self.parse(condition_part, statements)
        self.parse(true_part, true_body)
        if false_part:
            false_body = []
            self.parse(false_part, false_body)
            # Change from Java: else_clause wraps another rule around the false body.
            self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": true_body, "else_body": false_body}})
        else:
            self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": true_body}})

    def while_statement(self, node: Node, statements: list):
        # No change from Java.
        condition = self.find_child_by_field(node, "condition")
        body = self.find_child_by_field(node, "body")

        new_condition_init = []

        shadow_condition = self.parse(condition, new_condition_init)

        new_while_body = []
        self.parse(body, new_while_body)

        statements.extend(new_condition_init)
        new_while_body.extend(new_condition_init)

        self.append_stmts(statements, node, {"while_stmt": {"condition": shadow_condition, "body": new_while_body}})

    def do_statement(self, node: Node, statements: list):
        condition = self.find_child_by_field(node, "condition")
        body = self.find_child_by_field(node, "body")

        new_condition_init = []

        shadow_condition = self.parse(condition, new_condition_init)

        new_while_body = []
        self.parse(body, new_while_body)
        # Difference: condition not judged at the beginning
        # statements.extend(new_condition_init)
        new_while_body.extend(new_condition_init)

        self.append_stmts(statements, node, {"dowhile_stmt": {"condition": shadow_condition, "body": new_while_body}})

    def switch_statement(self, node: Node, statements: list):
        switch_block = self.find_child_by_field(node, "body")
        switch_stmt_list = []

        for child in switch_block.named_children:
            if self.is_comment(child):
                continue

            elif child.type == "switch_default":
                shadow_default_body = []
                for default_statement in self.find_children_by_field(child, "body"):
                    if not self.is_comment(default_statement):
                        self.parse(default_statement, shadow_default_body)
                switch_stmt_list.append({"default_stmt": {"body": shadow_default_body}})

            elif child.type == "switch_case":
                shadow_value = self.parse(self.find_child_by_field(child, "value"), statements)
                case_bodies = [c for c in self.find_children_by_field(child, "body") if not self.is_comment(c)]
                if case_bodies:
                    shadow_case_body = []
                    for case_statement in case_bodies:
                        self.parse(case_statement, shadow_case_body)
                    switch_stmt_list.append({"case_stmt": {"condition": shadow_value, "body": shadow_case_body}})
                else:
                    switch_stmt_list.append({"case_stmt": {"condition": shadow_value}})

        condition = self.find_child_by_field(node, "value")
        shadow_condition = self.parse(condition, statements)
        self.append_stmts(statements, node, {"switch_stmt": {"condition": shadow_condition, "body": switch_stmt_list}})

    def empty_statement(self, node: Node, statements: list):
        pass # FINAL, NOT A STUB

    def expression_statement(self, node, statement):
        expression = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expression is None:
            return ""
        shadow_expression = self.parse(expression, statement)
        statement.append({"expression_stmt": {"target": shadow_expression}})
        return shadow_expression

    def break_statement(self, node: Node, statements: list):
        shadow_name = ""
        name = next((c for c in node.named_children if not self.is_comment(c)), None)
        if name is not None:
            shadow_name = self.parse(name, statements)

        self.append_stmts(statements, node, {"break_stmt": {"name": shadow_name}})

    def continue_statement(self, node: Node, statements: list):
        shadow_name = ""
        name = next((c for c in node.named_children if not self.is_comment(c)), None)
        if name is not None:
            shadow_name = self.parse(name, statements)

        self.append_stmts(statements, node, {"continue_stmt": {"name": shadow_name}})

    def return_statement(self, node: Node, statements: list):
        shadow_name = ""
        name = next((c for c in node.named_children if not self.is_comment(c)), None)
        if name is not None:
            shadow_name = self.parse(name, statements)

        self.append_stmts(statements, node, {"return_stmt": {"name": shadow_name}})
        return shadow_name

    def throw_statement(self, node: Node, statements: list):
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        target = self.parse(expr, statements) if expr is not None else ""
        self.append_stmts(statements, node, {"throw_stmt": {"name": target}})

    def try_statement(self, node: Node, statements: list):
        body = self.find_child_by_field(node, "body")
        try_body = []

        self.parse(body, try_body)

        catch_body = []
        catch_block = self.find_child_by_field(node, "handler")
        if catch_block:
            self.parse_catch_clause(catch_block, catch_body)

        finally_body = []
        finally_block = self.find_child_by_field(node, "finalizer")
        if finally_block:
            self.parse_finally_clause(finally_block, finally_body)

        self.append_stmts(statements, node, {"try_stmt": {
            "body": try_body,
            "catch_body": catch_body,
            "final_body": finally_body,
        }})

    def parse_catch_clause(self, node: Node, statements: list):
        body = self.find_child_by_field(node, "body")
        catch_body = []
        self.parse(body, catch_body)

        param = self.find_child_by_field(node, "parameter")
        shadow_param = self.parse(param, statements)

        type_list = []
        if param:
            type_annotation = self.find_child_by_field(param, "type")
            if type_annotation:
                type_list.append(self.read_node_text(type_annotation)[1:-1])

        self.append_stmts(statements, node, {"catch_clause": {"exception": shadow_param, "body": catch_body}})

    def parse_finally_clause(self, node: Node, statements: list):
        body = self.find_child_by_field(node, "body")
        if body:
            self.parse(body, statements)

    def export_statement(self, node: Node, statements: list):
        export_stmt = {}

        source = self.find_child_by_field(node, "source")
        if source:
            export_stmt["source"] = self.read_node_text(source)

        children = self.find_children_by_field(node, "declaration")
        if children:
            shadow_declare = self.parse(children[0], statements)
            export_stmt["name"] = shadow_declare
        else:
            value = self.find_child_by_field(node, "value")
            if value:
                export_stmt["name"] = self.parse(value, statements)
                export_stmt["attrs"] = ["default"]

        child = self.find_child_by_type(node, "export_clause")
        if child:
            self.export_clause(child, statements, export_stmt)

        child = self.find_child_by_type(node,"namespace_export")
        if child and len(child.children) > 2:
            export_stmt["name"] = "*"
            als = self.read_node_text(child.children[2])
            export_stmt["alias"] = als

        if len(node.children) > 1:
            if self.read_node_text(node.children[1]) == "*":
                export_stmt["name"] = "*"

            elif self.read_node_text(node.children[1]) == "=" and len(node.children) > 2:
                name = self.read_node_text(node.children[2])
                export_stmt["name"] = name

        if len(node.children) > 2:
            als = self.read_node_text(node.children[2])
            if als == "namespace" and len(node.children) > 3:
                name = self.read_node_text(node.children[3])
                export_stmt["name"] = name
                export_stmt["alias"] = als



        self.append_stmts(statements, node, {"export_stmt": export_stmt})

    def export_clause(self, node: Node, statements: list, export_stmt):
        export_stmt["name"] = []
        export_stmt["alias"] = []

        children = self.find_children_by_type(node, "export_specifier")
        for child in children:
            name = self.read_node_text(self.find_child_by_field(child, "name"))
            export_stmt["name"].append(name)

            als = self.find_child_by_field(child, "alias")
            if als:
                alias = self.read_node_text(als)
                export_stmt["alias"].append(alias)

    def import_statement(self, node: Node, statements: list):
        child = self.find_child_by_type(node,"import_clause")
        if child:
            source = self.read_node_text(self.find_child_by_field(node, "source"))
            self.import_clause(child, statements, source)
            return

        child = self.find_child_by_type(node,"import_require_clause")
        if child:
            require_clause = self.require_clause(child, statements)
            self.append_stmts(statements, node, {"import_stmt": {"name": require_clause}})
            return require_clause

        child = self.find_child_by_field(node,"source")
        if child:
            source = self.read_node_text(child)
            self.append_stmts(statements, node, {"import_stmt": {"name": source}})
            return source

    def import_clause(self, node: Node, statements: list, source):
        for child in node.named_children:
            if self.is_comment(child):
                continue
            if child.type == "identifier":
                name = self.read_node_text(child)
                self.append_stmts(statements, node, {"from_import_stmt": {"name": name, "source": source}})
            elif child.type == "namespace_import":
                als = self.read_node_text(self.find_child_by_type(child, "identifier"))
                self.append_stmts(statements, node, {"from_import_stmt": {"name": "*", "alias": als, "source": source}})
            elif child.type == "named_imports":
                self.named_imports(child, statements, source)

    def named_imports(self, node: Node, statements: list, source=None):
        import_specifiers = []
        for child in node.named_children:
            if self.is_comment(child):
                continue
            name = self.read_node_text(self.find_child_by_field(child, "name"))
            als = self.find_child_by_field(child, "alias")
            op = {"name": name}
            if source is not None:
                op["source"] = source
            if als:
                op["alias"] = self.read_node_text(als)
            self.append_stmts(statements, node, {"from_import_stmt": op})
            import_specifiers.append(name)

        return import_specifiers

    def require_clause(self, node: Node, statements: list):
        child = self.find_child_by_type(node, "identifier")
        name = self.read_node_text(child)

        child = self.find_child_by_field(node, "source")
        source = self.read_node_text(child)

        self.append_stmts(statements, node, {"require_stmt": {"name": name, "source": source}})

        return name

    def with_statement(self, node: Node, statements: list):
        gir_node = {}
        gir_node["attrs"] = []
        gir_node["with_init"] = []
        gir_node["body"] = []

        child = self.find_child_by_field(node, "object")
        shadow_object = self.parse(child, gir_node["with_init"])

        child = self.find_child_by_field(node, "body")
        self.parse(child, gir_node["body"])

        self.append_stmts(statements, node, {"with_stmt": gir_node})



    def labeled_statement(self, node: Node, statements: list):
        label = self.find_child_by_field(node, "label")
        shadow_name = self.read_node_text(label) if label else ""
        self.append_stmts(statements, node, {"label_stmt": {"name": shadow_name}})

        stmt = self.find_child_by_field(node, "body")
        if stmt:
            self.parse(stmt, statements)
