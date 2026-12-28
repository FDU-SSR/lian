#!/usr/bin/env python3

from tree_sitter import Node
from lian.lang import common_parser, typescript_parser

class Parser(typescript_parser.Parser):
    IDENTIFIER_NODE_TYPES = common_parser.Parser.IDENTIFIER_NODE_TYPES

    def init(self):
        super().init()
        self._literal_map.pop("shorthand_property_identifier", None)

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

        return self.handle_hex_string(ret)

    def string_substitution(self, node: Node, statements: list, replacement: list):
        expr = node.named_children[0] if node.named_children else None
        if expr is None:
            return ""
        shadow_expr = self.parse(expr, statements)
        replacement.append((node, shadow_expr))
        return shadow_expr

    def non_null_expression(self, node: Node, statements: list):
        return self.parse(node.named_children[0], statements) if node.named_children else ""

    def assignment_expression(self, node: Node, statements: list):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")
        operator = self.find_child_by_field(node, "operator")
        shadow_operator = self.read_node_text(operator).replace("=", "")

        shadow_right = self.parse(right, statements)

        if left.type == "member_expression":
            shadow_object, field = self.member_expression(left, statements, 1)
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
            shadow_array, shadow_index = self.parse_subscript(left, statements, 1)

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

                    shadow_left_child = self.parse(left_child, statements)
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

    def parse_array_pattern(self, node: Node, statements: list):
        elements = node.named_children
        num_elements = len(elements)
        shadow_left_list = []
        for i in range(num_elements):
            element = elements[i]
            if self.is_comment(element):
                continue
            shadow_element = self.parse(element, statements)
            shadow_left_list.append(shadow_element)
        return shadow_left_list

    def pattern(self, node: Node, statements: list):
        return self.parse(node.named_children[0], statements) if node.named_children else ""

    def new_expression(self, node: Node, statements: list):
        gir_node = {}
        constructor = self.find_child_by_field(node, "constructor")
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
                child_count = len(shadow_left)
                for i in range(child_count):
                    tmp_var = self.tmp_variable()
                    self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_right, "index": str(i)}})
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
        num_elements = len(elements)
        for i in range(num_elements):
            element = elements[i]
            if self.is_comment(element):
                continue
            shadow_element = self.parse(element, statements)
            self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(i), "source": shadow_element}})
        return tmp_var

    def parenthesized_expression(self, node: Node, statements: list):
        sub_expressions = node.named_children
        if sub_expressions[0].type == "sequence_expression":
            return self.parse_sequence_expression(sub_expressions[0], statements)
        else:
            return self.parse(sub_expressions[0], statements)

    def parse_sequence_expression(self, node: Node, statements: list):
        sub_expressions = node.named_children
        sequence_list = []
        for sub_expression in sub_expressions:
            if self.is_comment(sub_expression):
                continue
            sequence_list.append(self.parse(sub_expression, statements))
        return sequence_list

    def satisfies_expression(self, node: Node, statements: list):
        expr = node.named_children[0]
        shadow_expr = self.parse(expr,statements)
        typ = node.named_children[1]
        shadow_type = self.read_node_text(typ)
        self.append_stmts(statements, node, {"type_assertion": {"data_type": [shadow_type], "target": shadow_expr}})
        return shadow_expr

    def as_expression(self, node: Node, statements: list):
        expr = node.named_children[0]
        shadow_expr = self.parse(expr, statements)
        if len(node.named_children) > 1:
            shadow_type = self.read_node_text(node.named_children[1])
        else:
            shadow_type = "const"
        self.append_stmts(statements, node, {"type_assertion": {"data_type": [shadow_type], "target": shadow_expr}})
        return shadow_expr

    def type_assertion(self, node: Node, statements: list):
        typ_arg = node.named_children[0]
        shadow_typ_arg = self.parse_type_arg(typ_arg)
        expr = node.named_children[1]
        shadow_expr = self.parse(expr, statements)
        self.append_stmts(statements, node, {"type_assertion": {"data_type": shadow_typ_arg, "target": shadow_expr}})
        return shadow_expr

    def parse_pair_pattern(self, node: Node, statements: list):
        key = self.parse(node.named_children[0], statements)
        value = self.parse(node.named_children[1], statements)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_record": {"target": tmp_var, "data_type": ""}})
        self.append_stmts(statements, node, {"record_write": {"receiver_record": tmp_var, "key": key, "value": value}})
        return tmp_var

    def parse_object(self, node: Node, statements: list):
        obj_children = node.named_children
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_array": {"target": tmp_var, "data_type": "object"}})
        for i in range(len(obj_children)):
            if self.is_comment(obj_children[i]):
                continue
            res = self.parse(obj_children[i], statements)
            self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(i), "source": res}})
        return tmp_var

    def method_declaration(self,node,statements):
        child = self.find_child_by_field(node, "name")
        name = self.read_node_text(child)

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

        self.append_stmts(statements, node, {"module_decl": {"name": name, "body": new_body}})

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
            if self.is_comment(child):
                continue

            has_init = False
            name = self.find_child_by_field(child, "name")
            type = self.find_child_by_field(child, "type")
            value = self.find_child_by_field(child, "value")
            shadow_type = None
            if type:
                type_node = type.named_children[0]
                shadow_type = self.read_node_text(type_node)
            if value:
                has_init = True
                shadow_value = self.parse(value, statements)

            if not name:
                continue
            if name.type == "identifier":
                shadow_name = self.read_node_text(name)

                return_vals.append(shadow_name)

                self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "name": shadow_name, "data_type": shadow_type}})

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

                        shadow_left_child = self.parse(left_child, statements)
                        shadow_right_child = self.parse(right_child, statements)

                        return_vals.append(shadow_right_child)

                        self.append_stmts(statements, node, {"variable_decl": {"attrs": attrs, "name": shadow_right_child}})

                        if has_init:
                            self.append_stmts(statements, node, {"field_read": {"target": shadow_right_child, "receiver_object": shadow_value, "field": shadow_left_child}})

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
        gir_node["nested"] = []
        gir_node["methods"] = []
        body = self.find_child_by_field(node, "body")
        init_class_method_body = []

        name = self.find_child_by_field(node, "name")
        if name:
            gir_node["name"] = self.read_node_text(name)

        if body:
            for child in body.named_children:
                if child.type == "method_definition":
                    methods = []
                    self.parse(child, methods)
                    i = 0
                    while i < len(methods):
                        stmt = methods[i]
                        if "method_decl" not in stmt:
                            init_class_method_body.append(stmt)
                        else:
                            gir_node["methods"].append(stmt)
                        i += 1
        if node.type in self.CLASS_TYPE_MAP:
            gir_node["attrs"].append(self.CLASS_TYPE_MAP[node.type])

        decorators = self.find_children_by_type(node, "decorator")
        for dec in decorators:
            gir_node["attrs"].append(self.read_node_text(dec))

        if "abstract" in self.read_node_text(node).split():
            gir_node["attrs"].append("abstract")
        child = self.find_child_by_field(node, "type_parameters")
        if child:
            type_parameters = self.read_node_text(child)
            gir_node["type_parameters"] = type_parameters[1:-1]

        gir_node["supers"] = []
        child = self.find_child_by_type(node,"class_heritage")
        if child:
            superclass = self.read_node_text(child)
            parent_class = superclass.replace("extends", "").replace("implements","").split()
            gir_node["supers"].extend(parent_class)

        child = self.find_child_by_field(node, "body")
        self.class_body(child, gir_node)
        self.append_stmts(statements, node, {f"{self.CLASS_TYPE_MAP[node.type]}_decl": gir_node})
        return gir_node.get("name", "")

    def class_body(self, node, gir_node):
        if not node:
            return

        subtypes = ["method_signature", "abstract_method_signature"]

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
                    elif "assign_stmt" in stmt:
                        field = stmt["assign_stmt"]
                        extra.append({"field_write": {"receiver_object": self.global_this(),
                                                            "field": field["target"], "source": field["operand"]}})

        children = self.find_children_by_type(node, "class_static_block")
        if children:
            for child in children:
                extra = gir_node["static_init"]
                statements = []
                if child.named_children:
                    self.statement_block(child.named_children[0], statements)
                for stmt in statements:
                    if 'variable_decl' in stmt:
                        gir_node["fields"].append(stmt)
                    elif 'assign_stmt' in stmt:
                        field = stmt["assign_stmt"]
                        extra.append({"field_write": {"receiver_object": self.global_this(),
                                                            "field": field["target"], "source": field["operand"]}})
                    elif 'method_decl' in stmt:
                        gir_node["methods"].append(stmt)
                    else:
                        gir_node["nested"].append(stmt)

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
        child = self.find_child_by_type(node,"extends_type_clause")
        if child:
            superclass = self.read_node_text(child)
            parent_class = superclass.replace("extends", "").replace("implements","").split()
            gir_node["supers"].extend(parent_class)

        child = self.find_child_by_field(node, "body")
        self.object_type(child, gir_node)

        self.append_stmts(statements, node, {f"{self.CLASS_TYPE_MAP[node.type]}_decl": gir_node})
        return gir_node.get("name", "")

    def enum_body(self, node, gir_node):
        children = node.named_children if node else []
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
            type_parameters = self.read_node_text(type_parameters)[1:-1]

        typ = self.find_child_by_field(node, "value")
        shadow_type = self.read_node_text(typ)

        self.append_stmts(statements, node, {"type_alias_decl": {"name": name, "type_parameters": type_parameters, "data_type": shadow_type}})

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
        single_param = self.find_child_by_field(node, "parameter")
        if single_param:
            pname = self.read_node_text(single_param)
            if pname:
                new_parameters.append({"parameter_decl": {"attrs": [], "data_type": "", "name": pname}})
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

        self.append_stmts(statements, node, {"method_decl": {"name": tmp_func, "parameters": new_parameters, "init": init, "body": new_body, "data_type": return_type}})

        return tmp_func

     # /* TODO prerequisites: lexical_declaration, variable_declaration not implemented
    def for_in_statement(self, node: Node, statements: list):
        child = self.find_child_by_field(node, "kind")
        modifiers = self.read_node_text(child).split()

        target = self.tmp_variable()

        left = self.find_child_by_field(node, "left")
        destruct_reads = []
        if left.type == "array_pattern":
            shadow_name = self.tmp_variable()
            index = 0
            for p in left.named_children:
                if self.is_comment(p):
                    continue

                name = self.parse(p, statements)
                destruct_reads.append({"array_read": {"target": name, "array": shadow_name, "index": str(index)}})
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

        for_body = []
        tmp_var = self.tmp_variable()
        for_body.append({"array_read": {"target": tmp_var, "array": shadow_value, "index": target}})
        for_body.append({"assign_stmt": {"target": shadow_name, "operand": tmp_var}})
        for_body.extend(destruct_reads)
        for_body.append({"assign_stmt": {"target": target, "operand": target, "operand2": '1', "operator": '+'}})
        body = self.find_child_by_field(node, "body")
        self.parse(body, for_body)
        for_body.append({"assign_stmt": {"target": condition, "operand": target, "operand2": length, "operator": '<'}})

        self.append_stmts(statements, node, {"while_stmt": {"attrs": modifiers, "condition": condition, "body": for_body}})

    def switch_statement(self, node: Node, statements: list):
        switch_block = self.find_child_by_field(node, "body")
        switch_stmt_list = []

        for child in switch_block.named_children:
            if self.is_comment(child):
                continue

            elif child.type == "switch_default":
                shadow_default_body = []
                for default_stmt in self.find_children_by_field(child, "body"):
                    if not self.is_comment(default_stmt):
                        self.parse(default_stmt, shadow_default_body)
                switch_stmt_list.append({"default_stmt": {"body": shadow_default_body}})

            elif child.type == "switch_case":
                shadow_value = self.parse(self.find_child_by_field(child, "value"), statements)
                if child.named_child_count > 1:
                    shadow_case_body = []
                    for case_stmt in self.find_children_by_field(child, "body"):
                        if not self.is_comment(case_stmt):
                            self.parse(case_stmt, shadow_case_body)
                    switch_stmt_list.append({"case_stmt": {"condition": shadow_value, "body": shadow_case_body}})
                else:
                    switch_stmt_list.append({"case_stmt": {"condition": shadow_value}})

        condition = self.find_child_by_field(node, "value")
        shadow_condition = self.parse(condition, statements)
        self.append_stmts(statements, node, {"switch_stmt": {"condition": shadow_condition, "body": switch_stmt_list}})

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

        else_body = []

        self.append_stmts(statements, node, {"try_stmt": {"body": try_body, "catch_body": catch_body, "final_body": finally_body}})

    def parse_catch_clause(self, node: Node, statements: list):
        body = self.find_child_by_field(node, "body")
        catch_body = []
        self.parse(body, catch_body)

        param = self.find_child_by_field(node, "parameter")
        shadow_param = self.parse(param, statements) if param else ""

        type_list = []
        type_annotation = self.find_child_by_field(node, "type")
        if type_annotation:
            if type_annotation.named_children:
                type_list.append(self.read_node_text(type_annotation.named_children[0]))
            else:
                type_list.append(self.read_node_text(type_annotation).lstrip(":").strip())

        self.append_stmts(statements, node, {"catch_clause": {"param": shadow_param, "type": type_list, "body": catch_body}})

    def parse_finally_clause(self, node: Node, statements: list):
        body = self.find_child_by_field(node, "body")
        finally_body = []
        self.parse(body, finally_body)
        self.append_stmts(statements, node, {"finally_stmt": {"body": finally_body}})

    def export_statement(self, node: Node, statements: list):
        export_stmt = {}

        source = self.find_child_by_field(node, "source")
        if source:
            export_stmt["source"] = self.read_node_text(source)

        children = self.find_children_by_field(node, "declaration")
        if children:
            shadow_declare = self.parse(children[0], statements)
            export_stmt["name"] = shadow_declare

        val = self.find_child_by_field(node, "value")
        if val:
            export_stmt["name"] = self.parse(val, statements)

        child = self.find_child_by_type(node, "export_clause")
        if child:
            self.export_clause(child, statements, export_stmt)

        child = self.find_child_by_type(node,"namespace_export")
        if child:
            export_stmt["name"] = "*"
            als = self.read_node_text(child.children[2])
            export_stmt["alias"] = als

        if len(node.children) > 1:
            if self.read_node_text(node.children[1]) == "*":
                export_stmt["name"] = "*"

            elif self.read_node_text(node.children[1]) == "=":
                name = self.read_node_text(node.children[2])
                export_stmt["name"] = name

        if len(node.children) > 2:
            als = self.read_node_text(node.children[2])
            if als == "namespace":
                name = self.read_node_text(node.children[3])
                export_stmt["name"] = name
                export_stmt["alias"] = als

        self.append_stmts(statements, node, {"export_stmt": export_stmt})

    def import_clause(self, node: Node, statements: list, source):
        for child in node.named_children:
            if self.is_comment(child):
                continue
            if child.type == "namespace_import":
                als = self.read_node_text(self.find_child_by_type(child, "identifier"))
                self.append_stmts(statements, node, {"from_import_stmt": {"name": "*", "alias": als, "source": source}})
            elif child.type == "named_imports":
                import_specifiers = self.named_imports(child, statements)
                self.append_stmts(statements, node, {"from_import_stmt": {"name": import_specifiers, "source": source}})
            elif child.type == "identifier":
                name = self.read_node_text(child)
                self.append_stmts(statements, node, {"from_import_stmt": {"name": name, "source": source}})

    def named_imports(self, node: Node, statements: list):
        import_specifiers = []
        for child in node.named_children:
            if self.is_comment(child):
                continue
            name = self.read_node_text(self.find_child_by_field(child, "name"))
            als = self.find_child_by_field(child, "alias")
            if als:
                alias = self.read_node_text(als)
                self.append_stmts(statements, node, {"import_stmt": {"name": name, "alias": alias}})
                import_specifiers.append(name)
            else:
                import_specifiers.append(name)

        return import_specifiers

    def labeled_statement(self, node: Node, statements: list):
        name = node.named_children[0]

        shadow_name = self.parse(name, statements)
        self.append_stmts(statements, node, {"label_stmt": {"name": shadow_name}})

        if node.named_child_count > 1:
            stmt = node.named_children[1]
            self.parse(stmt, statements)

    def expression_statement(self, node: Node, statements: list):
        return self.parse(node.named_children[0], statements)
