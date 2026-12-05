#!/usr/bin/env python3

from lian.config.constants import LIAN_INTERNAL
from lian.lang import common_parser

from collections import defaultdict

class Parser(common_parser.Parser):
    def init(self):
        self._literal_map = {
            "integer": self.regular_number,
            "float": self.regular_number,
            "constant": self.constant,
            "string": self.string_literal,
            "true": self.regular_literal,
            "false": self.regular_literal,
            "array": self.array,
            "hash": self.hash,
            "hash_key_symbol": self.regular_literal,
        }
        self._declaration_map = {
            "method": self.method_declaration,
            "singleton_method": self.method_declaration,
            "lambda": self.lambda_declaration,
            "class": self.class_declaration,
            "singleton_class": self.singleton_class_declaration,
            "module": self.module_declaration,
        }
        self._expression_map = {
            "binary": self.binary_expression,
            "unary": self.unary_expression,
            "conditional": self.conditional_expression,
            "assignment": self.assignment_expression,
            "operator_assignment": self.operator_assignment_expression,
            "call": self.call_expression,
            "element_reference": self.element_reference_expression,
            "argument_list": self.argument_list_expression,
            "instance_variable": self.instance_variable_expression,
        }
        self._statement_map = {
            "if": self.if_statement,
            "elsif": self.if_statement,
            "if_modifier": self.if_modifier_statement,
            "unless": self.unless_statement,
            "unless_modifier": self.unless_modifier_statement,
            "for": self.for_statement,
            "while": self.while_statement,
            "while_modifier": self.while_statement,
            "until": self.until_statement,
            "until_modifier": self.until_statement,
            "break": self.break_statement,
            "next": self.next_statement,
            "begin": self.begin_statement,
            "do": self.do_statement,
            "rescue_modifier": self.rescue_modifier_statement,
            "case": self.case_statement,
            "when": self.when_statement,
            "then": self.then_statement,
            "else": self.else_statement,
            "return": self.return_statement,
            "yield": self.yield_statement,
            "undef": self.undef_statement,
        }

    def is_comment(self, node):
        return node.type == "comment"

    def is_identifier(self, node):
        return node.type == "identifier"

    def obtain_literal_handler(self, node):
        return self._literal_map.get(node.type, None)

    def is_literal(self, node):
        return self.obtain_literal_handler(node) is not None

    def literal(self, node, statements, replacement):
        handler = self.obtain_literal_handler(node)
        return handler(node, statements, replacement)

    def regular_number(self, node, statements, replacement):
        value = self.read_node_text(node)
        value = self.common_eval(value)
        return str(value)

    def constant(self, node, statements, replacement):
        value = self.read_node_text(node)
        return value

    def string_literal(self, node, statements, replacement):
        replacement = []
        for child in node.named_children:
            self.parse(child, statements, replacement)

        ret = self.read_node_text(node)
        return self.escape_string(ret)

    def regular_literal(self, node, statements, replacement):
        return self.read_node_text(node)

    def array(self, node, statements, replacement):
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_array": {"type": "", "target": tmp_var}})

        index = 0
        for child in node.named_children:
            if self.is_comment(child):
                continue

            shadow_child = self.parse(child, statements)
            self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(index), "source": shadow_child}})
            index += 1

        return tmp_var

    def hash(self, node, statements, replacement):
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_record": {"type": "", "target": tmp_var}})

        for child in node.named_children:
            if self.is_comment(child):
                continue
            if child.type == "hash_splat_argument":
                inner = next((c for c in child.named_children if not self.is_comment(c)), None)
                if inner:
                    shadow_src = self.parse(inner, statements)
                    self.append_stmts(statements, node, {"record_extend": {"record": tmp_var, "source": shadow_src}})
                continue
            key = self.find_child_by_field(child, "key")
            shadow_key = (
                self.read_node_text(key)
                if key and key.type == "hash_key_symbol"
                else self.parse(key, statements)
            )

            value = self.find_child_by_field(child, "value")
            shadow_value = self.parse(value, statements)

            self.append_stmts(statements, node, {"record_write": {"receiver_record": tmp_var, "key": shadow_key, "value": shadow_value}})

        return tmp_var

    def check_declaration_handler(self, node):
        return self._declaration_map.get(node.type, None)

    def is_declaration(self, node):
        return self.check_declaration_handler(node) is not None

    def declaration(self, node, statements):
        handler = self.check_declaration_handler(node)
        return handler(node, statements)

    def _parse_method_parameters(self, parameters):
        new_parameters = []
        init = []
        if not parameters:
            return new_parameters, init

        for parameter in parameters.named_children:
            ptype = parameter.type
            if ptype == 'identifier':
                new_parameters.append({'parameter_decl': {'name': self.read_node_text(parameter)}})
            elif ptype in ('optional_parameter', 'keyword_parameter'):
                parameter_name = self.find_child_by_field(parameter, 'name')
                if not parameter_name:
                    continue
                shadow_parameter = self.read_node_text(parameter_name)
                new_parameters.append({'parameter_decl': {'name': shadow_parameter}})
                value = self.find_child_by_field(parameter, 'value')
                if value:
                    shadow_value = self.parse(value, init)
                    init.append({'assign_stmt': {'target': shadow_parameter, 'operand': shadow_value}})
            elif ptype in ('splat_parameter', 'hash_splat_parameter', 'block_parameter'):
                name_node = self.find_child_by_field(parameter, 'name')
                raw_name = self.read_node_text(name_node or parameter).lstrip('*&')
                if not raw_name:
                    continue
                attrs = []
                if ptype == 'splat_parameter':
                    attrs = [LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER]
                elif ptype == 'hash_splat_parameter':
                    attrs = [LIAN_INTERNAL.PACKED_NAMED_PARAMETER]
                new_parameters.append({'parameter_decl': {'attrs': attrs, 'name': raw_name}})
        return new_parameters, init

    def method_declaration(self, node, statements):
        name = self.find_child_by_field(node, "name")
        shadow_name = self.read_node_text(name)

        parameters = self.find_child_by_field(node, "parameters")
        new_parameters, init = self._parse_method_parameters(parameters)

        new_body = []
        child = self.find_child_by_field(node, "body")
        if child:
            if child.type == "body_statement":
                for stmt in child.named_children:
                    if not self.is_comment(stmt):
                        self.parse(stmt, new_body)
            else:
                shadow_expr = self.parse(child, new_body)
                new_body.append({"return_stmt": {"name": shadow_expr}})

        self.append_stmts(statements, node, {"method_decl": {"attrs": [], "data_type": "", "name": shadow_name,
                             "parameters": new_parameters, "init": init, "body": new_body}})

    def lambda_declaration(self, node, statements):
        tmp_method = self.tmp_method()

        parameters = self.find_child_by_field(node, "parameters")
        new_parameters, init = self._parse_method_parameters(parameters)

        new_body = []
        child = self.find_child_by_field(node, "body")
        if child:
            if child.type in ("block", "do_block"):
                blk_body = self.find_child_by_field(child, "body")
                if blk_body:
                    self.parse(blk_body, new_body)
            elif child.type == "body_statement":
                for stmt in child.named_children:
                    if not self.is_comment(stmt):
                        self.parse(stmt, new_body)
            else:
                self.parse(child, new_body)

        self.append_stmts(statements, node, {"method_decl": {"attrs": [], "data_type": "", "name": tmp_method,
                             "parameters": new_parameters, "init": init, "body": new_body}})
        return tmp_method

    def class_declaration(self, node, statements):
        gir_node = defaultdict(list)

        name = self.find_child_by_field(node, 'name')
        shadow_name = self.parse(name, statements) if name else ""
        gir_node['name'] = shadow_name

        superclass = self.find_child_by_field(node, 'superclass')
        if superclass:
            sup_node = next((c for c in superclass.named_children if not self.is_comment(c)), None)
            if sup_node is None and len(superclass.children) > 1:
                sup_node = superclass.children[1]
            if sup_node:
                gir_node['supers'].append(self.read_node_text(sup_node))

        body = self.find_child_by_field(node, 'body')

        if body:
            for child in body.named_children:
                if self.is_comment(child):
                    continue
                if child.type in ('method', 'singleton_method'):
                    method = []
                    self.method_declaration(child, method)
                    if method:
                        gir_node['methods'].append(method.pop())
                elif child.type in ('class', 'module', 'singleton_class'):
                    self.parse(child, gir_node['nested'])
                elif child.type == 'assignment':
                    left = self.find_child_by_field(child, 'left')
                    right = self.find_child_by_field(child, 'right')
                    shadow_right = self.parse(right, gir_node['static_init'])

                    if left and left.type == 'instance_variable':
                        shadow_left = self.read_node_text(left)[1:]
                        gir_node['fields'].append({'variable_decl': {'name': shadow_left}})
                        gir_node['init'].append({'field_write': {'receiver_object': self.global_self(), 'field': shadow_left, 'source': shadow_right}})
                    elif left and left.type == 'class_variable':
                        shadow_left = self.read_node_text(left)[2:]
                        gir_node['static_init'].append({'assign_stmt': {'target': shadow_left, 'operand': shadow_right}})

        self.append_stmts(statements, node, {'class_decl': dict(gir_node)})

    def singleton_class_declaration(self, node, statements):
        self.class_declaration(node, statements)
        if statements and 'class_decl' in statements[-1]:
            cls_decl = statements[-1]['class_decl']
            cls_decl['attrs'] = ['singleton']
            if not cls_decl.get('name'):
                val = self.find_child_by_field(node, 'value')
                if val:
                    cls_decl['name'] = self.read_node_text(val)

    def module_declaration(self, node, statements):
        name = self.find_child_by_field(node, 'name')
        shadow_name = self.parse(name, statements) if name else ""
        body = self.find_child_by_field(node, 'body')
        new_body = []
        if body:
            self.parse(body, new_body)
        self.append_stmts(statements, node, { 'namespace_decl': { 'name': shadow_name, 'body': new_body }})

    def check_expression_handler(self, node):
        return self._expression_map.get(node.type, None)

    def is_expression(self, node):
        return self.check_expression_handler(node) is not None

    def expression(self, node, statements):
        handler = self.check_expression_handler(node)
        return handler(node, statements)

    def binary_expression(self, node, statements):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")
        operator = self.find_child_by_field(node, "operator")

        shadow_operator = self.read_node_text(operator)

        shadow_left = self.parse(left, statements)
        shadow_right = self.parse(right, statements)

        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": shadow_operator, "operand": shadow_left,
                                           "operand2": shadow_right}})

        return tmp_var

    def unary_expression(self, node, statements):
        operand = self.find_child_by_field(node, "operand")
        shadow_operand = self.parse(operand, statements)
        operator = self.find_child_by_field(node, "operator")
        shadow_operator = self.read_node_text(operator)

        tmp_var = self.tmp_variable()

        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": shadow_operator, "operand": shadow_operand}})

        return tmp_var

    def conditional_expression(self, node, statements):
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

    def assignment_expression(self, node, statements):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")

        if right.type == 'right_assignment_list':
            shadow_right = self.argument_list_expression(right, statements)
        else:
            shadow_right = self.parse(right, statements)

        if left.type == "element_reference":
            shadow_arr, shadow_idx = self.parse_element_reference(left, statements)
            self.append_stmts(statements, node, {"array_write": {"array": shadow_arr, "index": shadow_idx, "source": shadow_right}})
            return shadow_right

        if left.type == "call":
            name = self.find_child_by_field(left, "method")
            shadow_name = self.parse(name, statements)

            myobject = self.find_child_by_field(left, "receiver")
            shadow_object = self.parse(myobject, statements)

            self.append_stmts(statements, node, {"field_write": {"receiver_object": shadow_object, "field": shadow_name, "source": shadow_right}})

            return shadow_right

        if left.type == 'instance_variable':
            shadow_name = self.read_node_text(left)[1:]
            self.append_stmts(statements, node, {"field_write": {"receiver_object": self.global_self(), "field": shadow_name, "source": shadow_right}})
            return shadow_right

        if left.type == 'left_assignment_list':
            last_target = shadow_right
            for index, lchild in enumerate(left.named_children):
                if self.is_comment(lchild):
                    continue
                shadow_left = self.read_node_text(lchild)
                tmp_var = self.tmp_variable()
                self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_right, "index": str(index)}})
                self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operand": tmp_var}})
                last_target = shadow_left
            return last_target
        else:
            shadow_left = self.read_node_text(left)
            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operand": shadow_right}})
            return shadow_left

    def operator_assignment_expression(self, node, statements):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")
        operator = self.find_child_by_field(node, 'operator')
        shadow_operator = self.read_node_text(operator).replace("=", "")
        shadow_right = self.parse(right, statements)

        if left.type == "element_reference":
            shadow_arr, shadow_idx = self.parse_element_reference(left, statements)
            tmp_cur = self.tmp_variable()
            tmp_new = self.tmp_variable()
            self.append_stmts(statements, node, {"array_read": {"target": tmp_cur, "array": shadow_arr, "index": shadow_idx}})
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_new, "operator": shadow_operator, "operand": tmp_cur, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"array_write": {"array": shadow_arr, "index": shadow_idx, "source": tmp_new}})
            return tmp_new

        if left.type == "call":
            name = self.find_child_by_field(left, "method")
            shadow_name = self.parse(name, statements)
            myobject = self.find_child_by_field(left, "receiver")
            shadow_object = self.parse(myobject, statements)
            tmp_cur = self.tmp_variable()
            tmp_new = self.tmp_variable()
            self.append_stmts(statements, node, {"field_read": {"target": tmp_cur, "receiver_object": shadow_object, "field": shadow_name}})
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_new, "operator": shadow_operator, "operand": tmp_cur, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"field_write": {"receiver_object": shadow_object, "field": shadow_name, "source": tmp_new}})
            return tmp_new

        if left.type == 'instance_variable':
            field_name = self.read_node_text(left)[1:]
            tmp_cur = self.tmp_variable()
            tmp_new = self.tmp_variable()
            self.append_stmts(statements, node, {"field_read": {"target": tmp_cur, "receiver_object": self.global_self(), "field": field_name}})
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_new, "operator": shadow_operator, "operand": tmp_cur, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"field_write": {"receiver_object": self.global_self(), "field": field_name, "source": tmp_new}})
            return tmp_new

        shadow_left = self.read_node_text(left)
        self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operator": shadow_operator, "operand": shadow_left, "operand2": shadow_right}})
        return shadow_left

    def call_expression(self, node, statements):
        name = self.find_child_by_field(node, "method")
        shadow_name = self.parse(name, statements)

        myobject = self.find_child_by_field(node, "receiver")
        shadow_object = self.parse(myobject, statements) if myobject else None

        args = self.find_child_by_field(node, "arguments")
        args_list = []

        if args:
            for child in args.named_children:
                if self.is_comment(child):
                    continue

                shadow_variable = self.parse(child, statements)
                if shadow_variable:
                    args_list.append(shadow_variable)

        block_node = self.find_child_by_field(node, "block")
        if block_node:
            block_method = self.tmp_method()
            blk_params = self.find_child_by_field(block_node, "parameters")
            new_params, blk_init = self._parse_method_parameters(blk_params)
            blk_body = []
            blk_body_node = self.find_child_by_field(block_node, "body")
            if blk_body_node:
                self.parse(blk_body_node, blk_body)
            self.append_stmts(statements, block_node, {
                "method_decl": {"attrs": [], "data_type": "", "name": block_method,
                                "parameters": new_params, "init": blk_init, "body": blk_body}
            })
            args_list.append(block_method)

        tmp_return = self.tmp_variable()
        if myobject:
            self.append_stmts(statements, node, {"object_call_stmt": {
                "target": tmp_return, "receiver_object": shadow_object, "field": shadow_name, "positional_args": args_list
            }})
        else:
            self.append_stmts(statements, node, {"call_stmt": {
                "target": tmp_return, "name": shadow_name, "type_parameters": '', "positional_args": args_list
            }})

        return tmp_return

    def element_reference_expression(self, node, statements):
        tmp_var = self.tmp_variable()
        shadow_arr, shadow_idx = self.parse_element_reference(node, statements)
        self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_arr, "index": shadow_idx}})
        return tmp_var

    def argument_list_expression(self, node, statements):
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_array": {"type": "", "target": tmp_var}})

        index = 0
        for child in node.named_children:
            if self.is_comment(child):
                continue

            shadow_child = self.parse(child, statements)
            self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(index), "source": shadow_child}})
            index += 1

        return tmp_var

    def instance_variable_expression(self, node, statements):
        shadow_name = self.read_node_text(node)[1:]
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, { "field_read": { "target": tmp_var, "receiver_object": self.global_this(), "field": shadow_name }})
        return tmp_var

    def check_statement_handler(self, node):
        return self._statement_map.get(node.type, None)

    def is_statement(self, node):
        return self.check_statement_handler(node) is not None

    def statement(self, node, statements):
        handler = self.check_statement_handler(node)
        return handler(node, statements)

    def if_statement(self, node, statements):
        condition_part = self.find_child_by_field(node, "condition")
        true_part = self.find_child_by_field(node, "consequence")
        false_part = self.find_child_by_field(node, "alternative")

        true_body = []

        shadow_condition = self.parse(condition_part, statements)
        self.parse(true_part, true_body)
        if false_part:
            false_body = []
            if false_part.type == "else":
                for child in false_part.named_children:
                    if not self.is_comment(child):
                        self.parse(child, false_body)
            else:
                self.parse(false_part, false_body)
            self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": true_body, "else_body": false_body}})
        else:
            self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": true_body}})

    def if_modifier_statement(self, node, statements):
        condition = self.find_child_by_field(node, "condition")
        shadow_condition = self.parse(condition, statements)

        body = self.find_child_by_field(node, "body")
        new_body = []

        self.parse(body, new_body)

        self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": new_body }})

    def unless_statement(self, node, statements):
        condition_part = self.find_child_by_field(node, "condition")
        true_part = self.find_child_by_field(node, "consequence")
        false_part = self.find_child_by_field(node, "alternative")

        true_body = []

        shadow_condition = self.parse(condition_part, statements)
        self.parse(true_part, true_body)

        if false_part:
            false_body = []
            if false_part.type == "else":
                for child in false_part.named_children:
                    if not self.is_comment(child):
                        self.parse(child, false_body)
            else:
                self.parse(false_part, false_body)
            self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": false_body, "else_body": true_body}})
        else:
            self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": [], "else_body": true_body}})

    def unless_modifier_statement(self, node, statements):
        condition = self.find_child_by_field(node, "condition")
        shadow_condition = self.parse(condition, statements)

        body = self.find_child_by_field(node, "body")
        new_body = []

        self.parse(body, new_body)

        self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": [], "else_body": new_body }})

    def for_statement(self, node, statements):
        pattern = self.find_child_by_field(node, "pattern")

        shadow_names = []
        if pattern.named_child_count == 0:
            shadow_names.append(self.read_node_text(pattern))
        else:
            for child in pattern.named_children:
                if not self.is_comment(child):
                    shadow_names.append(self.read_node_text(child))

        value = self.find_child_by_field(node, "value")
        shadow_value = self.parse(value, statements)

        for_body = []
        if len(shadow_names) == 1:
            loop_var = shadow_names[0]
        else:
            loop_var = self.tmp_variable()
            for index, shadow_name in enumerate(shadow_names):
                tmp_var2 = self.tmp_variable()
                for_body.append({"array_read": {"target": tmp_var2, "array": loop_var, "index": str(index)}})
                for_body.append({"assign_stmt": {"target": shadow_name, "operand": tmp_var2}})

        body = self.find_child_by_field(node, "body")
        self.parse(body, for_body)

        self.append_stmts(statements, node, {"forin_stmt":
                               {"attrs": [],
                                "data_type": "",
                                "name": loop_var,
                                "receiver": shadow_value,
                                "body": for_body}})

    def break_statement(self, node, statements):
        self.append_stmts(statements, node, { 'break_stmt': {}} )

    def next_statement(self, node, statements):
        self.append_stmts(statements, node, { 'continue_stmt': {}} )

    def while_statement(self, node, statements):
        condition = self.find_child_by_field(node, "condition")
        body = self.find_child_by_field(node, "body")

        new_condition_init = []

        shadow_condition = self.parse(condition, new_condition_init)

        new_while_body = []
        self.parse(body, new_while_body)

        statements.extend(new_condition_init)
        new_while_body.extend(new_condition_init)

        self.append_stmts(statements, node, {"while_stmt": {"condition": shadow_condition, "body": new_while_body}})

    def until_statement(self, node, statements):
        self.while_statement(node, statements)

        tmp_var = self.tmp_variable()
        statement = statements.pop()

        self.append_stmts(statements, node, { 'assign_stmt':
            { 'target': tmp_var, 'operator': '!', 'operand': statement['while_stmt']['condition']} })

        statement['while_stmt']['body'].append({ 'assign_stmt':
            { 'target': tmp_var, 'operator': '!', 'operand': statement['while_stmt']['condition']} })

        statement['while_stmt']['condition'] = tmp_var

        self.append_stmts(statements, node, statement)

    def do_statement(self, node, statements):
        body = []
        for child in node.named_children:
            self.parse(child, body)
        self.append_stmts(statements, node, { 'block': { 'body': body }})

    def begin_statement(self, node, statements):
        body = []

        rescue_nodes = []
        else_node = None
        ensure_node = None

        for child in node.named_children:
            if child.type == 'rescue':
                rescue_nodes.append(child)
                continue

            if child.type == 'else':
                else_node = child
                continue

            if child.type == 'ensure':
                ensure_node = child
                continue

            self.parse(child, body)

        if rescue_nodes or else_node or ensure_node:
            try_stmt_opt = { "body": body }

            catch_body = []

            for rescue_node in rescue_nodes:
                new_clause_body = []
                exc_var = self.find_child_by_field(rescue_node, 'variable')
                if exc_var:
                    var_name = self.read_node_text(exc_var).lstrip('=> ').strip()
                    if var_name:
                        new_clause_body.append({'variable_decl': {'name': var_name}})
                clause_body = self.find_child_by_field(rescue_node, 'body')
                if clause_body:
                    self.parse(clause_body, new_clause_body)

                exceptions = self.find_child_by_field(rescue_node, 'exceptions')
                if exceptions:
                    for exception in self.read_node_text(exceptions).split(','):
                        catch_body.append({'catch_clause': {'exception': exception.strip(), 'body': new_clause_body}})
                else:
                    catch_body.append({'catch_clause': {'body': new_clause_body}})

            try_stmt_opt['catch_body'] = catch_body

            if else_node is not None:
                new_clause_body = []

                for child in else_node.named_children:
                    self.parse(child, new_clause_body)

                try_stmt_opt['else_body'] = new_clause_body

            if ensure_node is not None:
                new_clause_body = []

                for child in ensure_node.named_children:
                    self.parse(child, new_clause_body)

                try_stmt_opt['final_body'] = new_clause_body

            return self.append_stmts(statements, node, {"block": {"body": [{'try_stmt': try_stmt_opt}]}})

        self.append_stmts(statements, node, {"block": {"body": body}})

    def rescue_modifier_statement(self, node, statements):
        body = self.find_child_by_field(node, 'body')
        try_body = []

        self.parse(body, try_body)

        catch = self.find_child_by_field(node, 'handler')
        catch_body = []

        self.parse(catch, catch_body)

        self.append_stmts(statements, node, {'try_stmt': {'body': try_body, 'catch_body': [{'catch_clause': {'body': catch_body}}]}})

    def case_statement(self, node, statements):
        condition = self.find_child_by_field(node, 'value')
        shadow_condition = self.parse(condition, statements) if condition else ""

        new_body = []

        for child in node.named_children:
            if child == condition or self.is_comment(child):
                continue
            self.parse(child, new_body)

        self.append_stmts(statements, node, {'switch_stmt': {'condition': shadow_condition, 'body': new_body}})

    def when_statement(self, node, statements):
        conditions = self.find_children_by_field(node, 'pattern')
        body = self.find_child_by_field(node, 'body')
        new_body = []
        if body:
            self.parse(body, new_body)

        if not conditions:
            self.append_stmts(statements, node, {'case_stmt': {'condition': "", 'body': new_body}})
            return

        shadow_conditions = [self.parse(c, statements) for c in conditions if not self.is_comment(c)]
        for sc in shadow_conditions[:-1]:
            self.append_stmts(statements, node, {'case_stmt': {'condition': sc}})
        if shadow_conditions:
            self.append_stmts(statements, node, {'case_stmt': {'condition': shadow_conditions[-1], 'body': new_body}})

    def then_statement(self, node, statements):
        for child in node.named_children:
            self.parse(child, statements)

    def else_statement(self, node, statements):
        new_body = []
        for child in node.named_children:
            self.parse(child, new_body)
        self.append_stmts(statements, node, { 'default_stmt': { 'body': new_body }})

    def return_statement(self, node, statements):
        shadow_name = ""
        name = next((c for c in node.named_children if not self.is_comment(c)), None)
        if name is not None:
            if name.type == "argument_list" and name.named_child_count == 1:
                name = name.named_children[0]
            shadow_name = self.parse(name, statements)

        self.append_stmts(statements, node, {"return_stmt": {"name": shadow_name}})
        return shadow_name

    def yield_statement(self, node, statements):
        shadow_name = ""
        name = next((c for c in node.named_children if not self.is_comment(c)), None)
        if name is not None:
            shadow_name = self.parse(name, statements)

        self.append_stmts(statements, node, {"yield_stmt": {"name": shadow_name}})
        return shadow_name

    def undef_statement(self, node, statements):
        for child in node.named_children:
            if not self.is_comment(child):
                self.append_stmts(statements, node, {'del_stmt': {'name': self.read_node_text(child)}})

    def parse_call_receiver(self, node, statements):
        receiver = self.find_child_by_field(node, 'receiver')
        remaining_content = self.read_node_text(node).split('.')

        receiver_object = remaining_content[0]
        remaining_content = remaining_content[1:]

        for shadow_name in remaining_content:
            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": receiver_object , "field": shadow_name}})
            receiver_object = tmp_var

        return receiver_object

    def parse_element_reference(self, node, statements):
        myobject = self.find_child_by_field(node, "object")
        shadow_object = self.parse(myobject, statements)

        # Ruby grammar.js doesn't put a named field for index
        # TODO: make this work for multikeys reference
        key_nodes = [c for c in node.children[2:-1] if c.is_named and not self.is_comment(c)]
        shadow_key = self.parse(key_nodes[0], statements) if key_nodes else ""

        return shadow_object, shadow_key
