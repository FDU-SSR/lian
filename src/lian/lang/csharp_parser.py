#!/usr/bin/env python3

from lian.lang import common_parser
import copy

class Parser(common_parser.Parser):
    def init(self):
        self._literal_map = {
            "null_literal"                      : self.regular_literal,
            "boolean_literal"                   : self.regular_literal,
            "character_literal"                 : self.character_literal,
            "integral_literal"                  : self.regular_number_literal,
            "integer_literal"                   : self.regular_number_literal,
            "real_literal"                      : self.regular_number_literal,
            "string_literal"                    : self.string_literal,
            "raw_string_literal"                : self.string_literal,
            "verbatim_string_literal"           : self.string_literal,
            "this"                              : self.this_literal,
            "base"                              : self.base_literal,
            "global"                            : self.regular_literal,
            "interpolated_string_expression"    : self.string_literal,
            "interpolation"                     : self.interpolation,
        }
        self._declaration_map = {
            "field_declaration":                self.variable_declaration,
            "variable_declaration":             self.variable_declaration,
            "class_declaration":                self.class_declaration,
            "record_declaration":               self.class_declaration,
            "interface_declaration":            self.class_declaration,
            "enum_declaration":                 self.enum_declaration,
            "constructor_declaration":          self.method_declaration,
            "method_declaration":               self.method_declaration,
            "destructor_declaration":           self.destructor_declaration,
            "property_declaration":             self.property_declaration,
            "namespace_declaration":            self.namespace_declaration,
            "struct_declaration":               self.struct_declaration,
        }
        self._statement_map = {
            "labeled_statement":            self.label_statement,
            "if_statement":                 self.if_statement,
            "while_statement":              self.while_statement,
            "for_statement":                self.for_statement,
            "foreach_statement":            self.each_statement,
            "for_each_statement":           self.each_statement,
            "goto_statement":               self.goto_statement,
            "do_statement":                 self.dowhile_statement,
            "break_statement":              self.break_statement,
            "continue_statement":           self.continue_statement,
            "return_statement":             self.return_statement,
            "yield_statement":              self.yield_statement,
            "throw_statement":              self.throw_statement,
            "try_statement":                self.try_statement,
            "using_statement":              self.using_statement,
            "switch_statement":             self.switch_statement,
            "empty_statement":              self.empty_statement,
            "checked_statement":            self.checked_statement,
        }
        self._expression_map = {
            "assignment_expression"     : self.assignment_expression,
            "binary_expression"         : self.binary_expression,
            "lambda_expression"         : self.lambda_expression,
            "as_expression"             : self.as_expression,
            "throw_expression"          : self.throw_expression,
            "default_expression"        : self.default_expression,
            "switch_expression"         : self.switch_expression,
            "switch_expression_arm"     : self.switch_expression_arm,
            "parenthesized_expression"  : self.parenthesized_expression,
            "postfix_unary_expression"  : self.postfix_unary_expression,
            "prefix_unary_expression"   : self.prefix_unary_expression,
            "sizeof_expression"         : self.size_of_expression,
            "typeof_expression"         : self.type_of_expression,
            "qualified_name"            : self.member_expression,
            "member_access_expression"  : self.member_expression,
            "with_expression"           : self.with_expression,
            "invocation_expression"     : self.invocation_expression,
            "cast_expression"           : self.cast_expression,
            "ref_expression"            : self.ref_expression,
            "conditional_expression"    : self.conditional_expression,
            "range_expression"          : self.range_expression,
            "element_access_expression" : self.element_access_expression,
            "is_pattern_expression"     : self.is_pattern_expression,
            "array_creation_expression" : self.new_array,
            "initializer_expression"    : self.initializer_expression,
            "object_creation_expression": self.object_creation_expression,
            "tuple_expression"          : self.tuple_expression,
        }

    def is_comment(self, node):
        return node.type in ["comment"]

    def is_identifier(self, node):
        return node.type == "identifier"

    def is_literal(self, node):
        return self.obtain_literal_handler(node) is not None

    def literal(self, node, statements, replacement):
        handler = self.obtain_literal_handler(node)
        return handler(node, statements, replacement)

    def is_declaration(self, node):
        return self.check_declaration_handler(node) is not None

    def declaration(self, node, statements):
        handler = self.check_declaration_handler(node)
        return handler(node, statements)

    def is_expression(self, node):
        return self.check_expression_handler(node) is not None

    def expression(self, node, statements):
        handler = self.check_expression_handler(node)
        return handler(node, statements)

    def check_declaration_handler(self, node):
        return self._declaration_map.get(node.type, None)

    def _find_initializer_after_equals(self, node, name_node=None):
        if node is None:
            return None
        seen_eq = False
        for ch in node.children:
            if not ch.is_named and self.read_node_text(ch) == "=":
                seen_eq = True
            elif seen_eq and ch.is_named and not self.is_comment(ch):
                return ch
        return None

    def variable_declaration(self, node, statements):
        modifier = self.find_children_by_type(node, "modifier")
        modifiers = [self.read_node_text(m) for m in modifier if self.read_node_text(m)]
        if node.type == "field_declaration":
            var_decl = self.find_child_by_type(node, "variable_declaration")
            if var_decl is None:
                return
            node = var_decl
        declarators = self.find_children_by_type(node, "variable_declarator")

        for declarator in declarators:
            has_init = False
            decl_modifiers = list(modifiers)
            type_node = self.find_child_by_field(node, "type")
            shadow_type = self.read_node_text(type_node)
            name = self.find_child_by_field(declarator, "name")
            name_text = self.read_node_text(name)
            value = self._find_initializer_after_equals(declarator, name)
            if value is None:
                equals = self.find_child_by_type(declarator, "equals_value_clause")
                if equals and equals.named_child_count > 0:
                    value = next((c for c in equals.named_children if not self.is_comment(c)), None)
            if value is not None:
                has_init = True
            if value is not None and value.type == "initializer_expression":
                tmp_var = self.tmp_variable()
                self.append_stmts(statements, node, {"new_array": {"data_type": shadow_type, "target": tmp_var}})

                if value.named_child_count > 0:
                    index = 0
                    for item in value.named_children:
                        if self.is_comment(item):
                            continue
                        source = self.parse(item, statements)
                        self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(index), "source": source}})
                        index += 1
                shadow_value = tmp_var
            elif value is not None:
                shadow_value = self.parse(value, statements)
            else:
                shadow_value = ""

            if shadow_type.startswith('u'):
                decl_modifiers.append('unsigned')
            else:
                decl_modifiers.append('signed')
            self.append_stmts(statements, node, {"variable_decl": {"attrs": decl_modifiers, "data_type": shadow_type, "name": name_text}})

            if has_init:
                self.append_stmts(statements, node, {"assign_stmt": {"target": name_text, "operand": shadow_value}})
        return

    def enum_declaration(self,node,statements):
        gir_node ={}
        gir_node["attrs"] = []
        gir_node["init"] = []
        gir_node["static_init"] = []
        gir_node["fields"] = []
        gir_node["methods"] = []
        gir_node["enum_constants"] = []
        gir_node["nested"] = []
        for i in node.named_children:
            if i.type == "attribute_list":
                self.attribute_list(i,gir_node["attrs"])
            if i.type == "modifier":
                self.attribute_list(i,gir_node["attrs"])

        gir_node["supers"] = []
        base_list = self.find_child_by_type(node, "base_list")
        if base_list:
            for c in base_list.named_children:
                if not self.is_comment(c):
                    gir_node["supers"].append(self.read_node_text(c))
        child= self.find_child_by_field(node, "name")
        gir_node["name"] = self.read_node_text(child)

        child = self.find_child_by_field(node, "body")
        self.enum_member_declaration_list(child, gir_node["static_init"])
        self.append_stmts(statements, node, {"enum_decl": gir_node})

    def enum_member_declaration_list(self,node,statements):
        if not node:
            return
        for i in node.named_children:
            if i.type=="enum_member_declaration":
                self.enum_member_declaration(i,statements)

    def enum_member_declaration(self,node,statements):
        buffer ={}
        buffer["attrs"]=[]
        for j in node.named_children:
            if j.type == "attribute_list":
                self.attribute_list(j,buffer["attrs"])
        child = self.find_child_by_field(node,'name')
        child_name= self.read_node_text(child)
        buffer["name"] = self.read_node_text(child)
        child_value = ""
        self.append_stmts(statements, node, {"variable_decl":buffer})
        if self.find_child_by_field(node,'value'):
            child = self.find_child_by_field(node,'value')
            child_value = self.read_node_text(child)
            self.append_stmts(statements, node, {"assign_stmt":{"target":child_name,"operand":child_value}})


    CLASS_TYPE_MAP = {
        "class_declaration": "class",
        "interface_declaration": "interface",
        "record_declaration": "record",
    }

    def class_declaration(self, node, statements):
        gir_node = {}
        gir_node["attrs"] = []
        gir_node["name"] = []
        gir_node["supers"] = []
        gir_node["static_init"] = []
        gir_node["init"] = []
        gir_node["fields"] = []
        gir_node["methods"] = []
        gir_node["nested"] = []

        if node.type in self.CLASS_TYPE_MAP:
            gir_node["attrs"].append(self.CLASS_TYPE_MAP[node.type])

        # 取出所有modifier信息，加入attribute信息中
        modifier = self.find_children_by_type(node, "modifier")
        for child in modifier:
            modifier_content = self.read_node_text(child)
            gir_node["attrs"].append(modifier_content)

        name = self.find_child_by_field(node, "name")
        name = self.read_node_text(name)
        gir_node["name"] = name

        # 泛型的定义，如果没有可以不输出
        type_params = self.find_child_by_field(node, "type_parameters")
        type_params = self.read_node_text(type_params)
        if type_params:
            gir_node["type_parameters"] = type_params

        # record_declaration
        if gir_node["attrs"] and gir_node["attrs"][0] == 'record':
            gir_node["parameters"] = []
            child = self.find_child_by_field(node, "parameters") or self.find_child_by_type(node, "parameter_list")
            if child:
                for p in child.named_children:
                    if self.is_comment(p):
                        continue
                    type_node = self.find_child_by_field(p, "type")
                    name_node = self.find_child_by_field(p, "name")
                    shadow_type = self.read_node_text(type_node) if type_node else ""
                    shadow_name = self.read_node_text(name_node) if name_node else ""
                    if shadow_name:
                        gir_node["fields"].append({
                            "variable_decl": {
                                "attrs": ["private", "final"],
                                "data_type": shadow_type,
                                "name": shadow_name}})

        base_list = self.find_child_by_type(node, "base_list")
        if base_list:
            for c in base_list.named_children:
                if not self.is_comment(c):
                    gir_node["supers"].append(self.read_node_text(c))
        else:
            bases = self.find_children_by_field(node, "bases")
            for base in bases:
                for c in base.named_children:
                    if not self.is_comment(c):
                        gir_node["supers"].append(self.read_node_text(c))

        # 调用class_body函数来进一步分割body部分
        body = self.find_child_by_field(node, "body")
        self.class_body(body, gir_node)

        self.append_stmts(statements, node, {f"{self.CLASS_TYPE_MAP[node.type]}_decl": gir_node})

    def class_body(self, node, gir_node):
        if not node:
            return
        field_decl_types = ("field_declaration", "event_field_declaration", "property_declaration")
        decl = [child for child in node.named_children if child.type in field_decl_types]

        for child in decl:
            statements = []
            extra = gir_node["init"]
            if any(self.read_node_text(m) == "static" for m in self.find_children_by_type(child, "modifier")):
                extra = gir_node["static_init"]

            self.parse(child, statements)
            if statements:
                for stmt in statements:
                    if "variable_decl" in stmt or "constant_decl" in stmt or "field_decl" in stmt or "property_decl" in stmt:
                        gir_node["fields"].append(stmt)
                    elif "method_decl" in stmt:
                        gir_node["methods"].append(stmt)
                    elif "assign_stmt" in stmt:
                        field = stmt["assign_stmt"]
                        if "target" in field and "operand" in field and "operator" not in field:
                            extra.append({"field_write": {"receiver_object": self.global_this(),
                                                            "field": field["target"], "source": field["operand"]}})
                        else:
                            extra.append(stmt)
                    else:
                        extra.append(stmt)

        init = self.find_children_by_type(node, "block")
        if init:
            for child in init:
                if any(self.read_node_text(c) == "static" for c in child.children):
                    self.parse(child, gir_node["static_init"])
                else:
                    self.parse(child, gir_node["init"])

        subtypes = ["constructor_declaration", "method_declaration", "destructor_declaration"]
        for st in subtypes:
            children = self.find_children_by_type(node, st)
            if not children:
                continue

            for child in children:
                self.parse(child, gir_node["methods"])

        subtypes = ["class_declaration", "interface_declaration", "enum_declaration", "record_declaration", "struct_declaration"]
        for st in subtypes:
            children = self.find_children_by_type(node, st)
            if not children:
                continue

            for child in children:
                self.parse(child, gir_node["nested"])

    def attribute_list(self, node, statements):
        # Attribute and modifier lists are stored as plain strings on attrs.
        # append_stmts() expects a GIR operation dict and crashes on text.
        text = self.read_node_text(node).strip()
        if text:
            statements.append(text)


    def method_declaration(self, node, statements):

        child = self.find_child_by_type(node, "modifiers")
        modifiers = []
        for i in node.named_children:

            if i.type == "attribute_list":

                self.attribute_list(i,modifiers)
            if i.type == "modifier":
                self.attribute_list(i,modifiers)

        type_parameters =[]
        if self.find_child_by_field(node, "type_parameters"):
            child=  self.find_child_by_field(node, "type_parameters")
            type_parameters = self.read_node_text(child)[1:-1]

        type_node = self.find_child_by_field(node, "returns") or self.find_child_by_field(node, "type")
        mytype = self.read_node_text(type_node) if type_node else ""

        child = self.find_child_by_field(node, "name")
        name = self.read_node_text(child)

        new_parameters = []
        init = []
        child = self.find_child_by_field(node, "parameters")
        if child and child.named_child_count > 0:
            param_stmts = []
            self.parameter_list(child, param_stmts)
            for ps in param_stmts:
                if "parameter_decl" in ps:
                    new_parameters.append(ps)
                else:
                    init.append(ps)

        variable_constraint = []
        for i in node.named_children:

            if i.type == "type_parameter_constraints_clause":
                self.type_parameter_constraints_clause(i, variable_constraint)
        new_body = []
        child = self.find_child_by_field(node, "body") or self.find_child_by_type(node, "block")
        if child:
            for stmt in child.named_children:
                if self.is_comment(stmt):
                    continue

                self.parse(stmt, new_body)
        else:
            arrow = self.find_child_by_type(node, "arrow_expression_clause")
            if arrow:
                expr_node = next((c for c in arrow.named_children if not self.is_comment(c)), None)
                if expr_node:
                    expr_val = self.parse(expr_node, new_body)
                    new_body.append({"return_stmt": {"name": expr_val}})
        self.append_stmts(statements, node,
            {"method_decl": {"attrs": modifiers, "data_type": mytype, "name": name, "type_parameters": type_parameters,
                             "parameters": new_parameters, "init": init, "body": new_body}})
        for i in variable_constraint:
            self.append_stmts(statements, node, i)

    def type_parameter_constraints_clause(self,node,statements):
        name = self.find_child_by_field(node,"target")
        name = self.read_node_text(name)
        attrs = self.find_child_by_field(node,"constraints")
        attr_text = self.read_node_text(attrs)
        self.append_stmts(statements, node, {"variable_decl":{"attrs":attr_text,"name":name}})

        # statements[name]=attr_text

    def parameter_list(self, node, statements):
        for child in node.named_children:
            if self.is_comment(child):
                continue
            attrs = []
            for ch in child.children:
                if ch.type == 'attribute_list':
                    text = self.read_node_text(ch).strip()
                    if text:
                        attrs.append(text)
            type_node = self.find_child_by_field(child, "type") or self.find_child_by_type(child, "predefined_type")
            data_type = self.read_node_text(type_node) if type_node else ""
            name_node = self.find_child_by_field(child, "name")
            name = self.read_node_text(name_node) if name_node else ""

            self.append_stmts(statements, node, {"parameter_decl": {"attrs": attrs, "data_type": data_type, "name": name}})
            val_node = self._find_initializer_after_equals(child, name_node)
            if val_node is None:
                eq = self.find_child_by_type(child, "equals_value_clause")
                if eq and eq.named_child_count > 0:
                    val_node = next((c for c in eq.named_children if not self.is_comment(c)), None)
            if val_node is not None and name:
                val = self.parse(val_node, statements)
                self.append_stmts(statements, node, {"assign_stmt": {"data_type": data_type, "target": name, "operand": val}})


        # statements[name]=attr_text

    def namespace_declaration(self, node, statements):
        child = self.find_child_by_field(node, "name")
        name = self.read_node_text(child)

        new_body = []
        child = self.find_child_by_field(node, "body")
        if child:
            for decl in child.named_children:
                if self.is_comment(decl):
                    continue
                self.parse(decl, new_body)

        self.append_stmts(statements, node, {"namespace_decl": {"name": name, "body": new_body}})

    def struct_declaration(self, node, statements):

        child = self.find_child_by_type(node, "modifiers")
        modifiers = []
        for i in node.named_children:

            if i.type == "attribute_list":

                self.attribute_list(i,modifiers)
            if i.type == "modifier":
                self.attribute_list(i,modifiers)

        name = self.find_child_by_field(node, "name")
        name = self.read_node_text(name)

        field_body = []
        child = self.find_child_by_field(node, "body")
        if child:
            for decl in child.named_children:
                if self.is_comment(decl):
                    continue
                self.parse(decl, field_body)

        self.append_stmts(statements, node, {"struct_decl": {"attrs": modifiers, "name": name, "body": field_body}})

    def destructor_declaration(self, node, statements):
        child = self.find_child_by_type(node, "attribute_list")
        attrs = [a.strip() for a in self.read_node_text(child).strip('[]').split(',') if a.strip()] if child else []
        attrs.append("protected")
        attrs.append("override")

        new_parameters = []
        init = []
        child = self.find_child_by_field(node, "parameters")
        if child and child.named_child_count > 0:
            for p in child.named_children:
                if self.is_comment(p):
                    continue

                self.parse(p, init)
                if len(init) > 0:
                    new_parameters.append(init.pop())

        try_body = []
        body_node = self.find_child_by_type(node, "block") or self.find_child_by_type(node, "arrow_expression_clause")
        if body_node:
            if body_node.type == "block":
                for stmt in body_node.named_children:
                    if not self.is_comment(stmt):
                        self.parse(stmt, try_body)
            else:
                expr_node = next((c for c in body_node.named_children if not self.is_comment(c)), None)
                if expr_node:
                    self.parse(expr_node, try_body)

        final_body = []
        tmp_var0 = self.tmp_variable()
        tmp_var1 = self.tmp_variable()
        final_body.append({"field_read": {"target": tmp_var0, "receiver_object": '@base', "field": 'Finalize'}})
        final_body.append({"call_stmt": {"target": tmp_var1, "name": tmp_var0, "positional_args": []}})

        body = []
        body.append({"try_stmt": {"body": try_body, "final_body": final_body}})

        self.append_stmts(statements, node, {"method_decl": {"attrs": attrs, "data_type": 'void', "name": 'Finalize', "parameters": [], "body": body}})

    def property_declaration(self, node, statements):
        modifiers = [self.read_node_text(m) for m in self.find_children_by_type(node, "modifier") if self.read_node_text(m)]
        node_type = self.find_child_by_field(node, "type")
        data_type = self.read_node_text(node_type) if node_type else ""
        name_node = self.find_child_by_field(node, "name")
        prop_name = self.read_node_text(name_node) if name_node else ""
        if prop_name:
            self.append_stmts(statements, node, {"property_decl": {"attrs": modifiers, "data_type": data_type, "name": prop_name}})

        accessors = self.find_child_by_field(node, "accessors")
        if accessors:
            for accessor in self.find_children_by_type(accessors, "accessor_declaration"):
                acc_name_node = self.find_child_by_field(accessor, "name")
                acc_kw = self.read_node_text(acc_name_node) if acc_name_node else ""
                if not acc_kw and accessor.children:
                    acc_kw = self.read_node_text(accessor.children[-1 if len(accessor.children) == 1 else 0])
                    for tok in accessor.children:
                        if not tok.is_named and self.read_node_text(tok) in ("get", "set", "init"):
                            acc_kw = self.read_node_text(tok)
                            break
                acc_body = []
                blk = self.find_child_by_field(accessor, "body") or self.find_child_by_type(accessor, "block")
                arrow = self.find_child_by_type(accessor, "arrow_expression_clause")
                if blk:
                    self.parse(blk, acc_body)
                elif arrow:
                    expr_node = next((c for c in arrow.named_children if not self.is_comment(c)), None)
                    if expr_node:
                        expr_val = self.parse(expr_node, acc_body)
                        if acc_kw == "get":
                            acc_body.append({"return_stmt": {"name": expr_val}})
                if prop_name and acc_kw and acc_body:
                    self.append_stmts(statements, accessor, {
                        "method_decl": {"attrs": modifiers, "data_type": data_type if acc_kw == "get" else "void",
                                        "name": f"{acc_kw}_{prop_name}", "parameters": [], "body": acc_body}
                    })
        else:
            value = self.find_child_by_field(node, "value")
            if value:
                expr_node = next((c for c in value.named_children if not self.is_comment(c)), None) if value.type == "arrow_expression_clause" else value
                if expr_node and prop_name:
                    prop_body = []
                    val = self.parse(expr_node, prop_body)
                    prop_body.append({"return_stmt": {"name": val}})
                    self.append_stmts(statements, node, {
                        "method_decl": {"attrs": modifiers, "data_type": data_type,
                                        "name": f"get_{prop_name}", "parameters": [], "body": prop_body}
                    })


    def check_statement_handler(self, node):
        return self._statement_map.get(node.type, None)

    def label_statement(self, node, statements):
        named = [c for c in node.named_children if not self.is_comment(c)]
        if not named:
            return
        name = named[0]
        shadow_name = self.parse(name, statements)
        self.append_stmts(statements, node, {"label_stmt": {"name": shadow_name}})
        for stmt in named[1:]:
            self.parse(stmt, statements)

        if node.named_child_count > 1:
            # 递归处理后续的statement部分
            stmt = node.named_children[1]
            self.parse(stmt, statements)

    def if_statement(self, node, statements):
        condition = self.find_child_by_field(node, "condition")
        consequence = self.find_child_by_field(node, "consequence")
        alternative = self.find_child_by_field(node, "alternative")

        true_body = []
        shadow_condition = self.parse(condition, statements)
        # 单独取出consequence部分的statement存入body中
        self.parse(consequence, true_body)
        if alternative:
            false_body = []
            # 取alternative部分的statement存入body中
            self.parse(alternative, false_body)
            self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": true_body, "else_body": false_body}})
        else:
            self.append_stmts(statements, node, {"if_stmt": {"condition": shadow_condition, "then_body": true_body}})

    def while_statement(self, node, statements):
        condition = self.find_child_by_field(node, "condition")
        body = self.find_child_by_field(node, "body")

        condition_body = []
        shadow_condition = self.parse(condition, condition_body)

        while_body = []
        self.parse(body, while_body)

        self.append_stmts(statements, node, {"while_stmt": {
            "condition": shadow_condition, "condition_prebody": condition_body, "body": while_body
        }})

    def for_statement(self, node, statements):
        initializations = self.find_children_by_field(node, "initializer")
        condition = self.find_child_by_field(node, "condition")
        updates = self.find_children_by_field(node, "update")
        for_block = self.find_child_by_field(node, "body")

        init_body, condition_init, update_body, for_body = [], [], [], []

        shadow_condition = self.parse(condition, condition_init)

        for initialization in initializations:
            if not self.is_comment(initialization):
                self.parse(initialization, init_body)

        for update in updates:
            if not self.is_comment(update):
                self.parse(update, update_body)

        self.parse(for_block, for_body)

        self.append_stmts(statements, node, {"for_stmt": {
            "init_body": init_body,
            "condition": shadow_condition,
            "condition_prebody": condition_init,
            "update_body": update_body,
            "body": for_body,
        }})

    def each_statement(self, node, statements):
        mytype = self.find_child_by_field(node, "type")
        shadow_type = self.read_node_text(mytype)

        value = self.find_child_by_field(node, "right")
        shadow_value = self.parse(value, statements)

        for_body = []

        name = self.find_child_by_field(node, "left")
        if name is None:
            shadow_name = ""
        elif name.type != "tuple_pattern":
            shadow_name = self.parse(name, statements)
        else:
            tuple_names = [c for c in name.named_children if not self.is_comment(c)]
            tmp_var = self.tmp_variable()
            shadow_name = tmp_var
            for shadow_index, element in enumerate(tuple_names):
                identifier = self.read_node_text(element)
                for_body.append({"array_read": {"target": identifier, "array": tmp_var, "index": str(shadow_index)}})

        body = self.find_child_by_field(node, "body")
        self.parse(body, for_body)

        self.append_stmts(statements, node, {"forin_stmt":
                               {"data_type": shadow_type,
                                "name": shadow_name,
                                "receiver": shadow_value,
                                "body": for_body}})

    def goto_statement(self, node, statements):
        tokens = {self.read_node_text(c) for c in node.children if not c.is_named and not self.is_comment(c)}
        if "case" in tokens:
            shadow_name = "case "
        elif "default" in tokens:
            shadow_name = "default"
        else:
            shadow_name = ""

        name = next((c for c in node.named_children if not self.is_comment(c)), None)
        if name is not None:
            shadow_ret = self.parse(name, statements)
            if shadow_ret:
                shadow_name += str(shadow_ret)

        self.append_stmts(statements, node, {"goto_stmt": {"name": shadow_name}})

    def yield_statement(self, node, statements):
        shadow_expr = ""
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expr is not None:
            shadow_expr = self.parse(expr, statements)

        self.append_stmts(statements, node, {"yield_stmt": {"name": shadow_expr}})

    def using_statement(self, node, statements):
        using_body = self.find_child_by_field(node, "body")
        shadow_body = []
        if using_body:
            self.parse(using_body, shadow_body)

        shadow_argument = []
        argument = []
        for field_name in ("declaration", "expression"):
            child = self.find_child_by_field(node, field_name)
            if child:
                argument.append(child)
        if not argument:
            argument = [c for c in node.named_children if c != using_body and not self.is_comment(c)]

        for child in argument:
            self.parse(child, shadow_argument)

        self.append_stmts(statements, node, {"using_stmt": {"target": shadow_argument,
                                          "body": shadow_body}})
        return

    def dowhile_statement(self, node, statements):
        condition = self.find_child_by_field(node, "condition")
        body = self.find_child_by_field(node, "body")
        shadow_body = []
        self.parse(body, shadow_body)

        condition_body = []
        shadow_condition = self.parse(condition, condition_body)
        self.append_stmts(statements, node, {"dowhile_stmt": {
            "condition": shadow_condition,
            "condition_prebody": condition_body,
            "body": shadow_body,
        }})

    def break_statement(self,node,statements):
        self.append_stmts(statements, node, {"break_stmt":{}})
        return

    def try_statement(self, node, statements):
        body = self.find_child_by_field(node, "body")
        shadow_body = []
        if body:
            self.parse(body, shadow_body)
        catch_body = []
        final_body = []
        for child in node.named_children:
            if child == body or self.is_comment(child):
                continue
            if child.type == "catch_clause":
                self.catch_clause(child, catch_body)
            elif child.type == "finally_clause":
                self.finally_clause(child, final_body)
        try_op = {"body": shadow_body, "catch_body": catch_body, "final_body": final_body}
        self.append_stmts(statements, node, {"try_stmt": try_op})

    def catch_clause(self, node, statements):
        body = self.find_child_by_field(node, "body")
        shadow_body = []
        shadow_except = ""
        decl = self.find_child_by_type(node, "catch_declaration")
        if decl:
            exc_type = self.find_child_by_field(decl, "type")
            exc_name = self.find_child_by_field(decl, "name")
            shadow_except = self.read_node_text(exc_type) if exc_type else ""
            if exc_name:
                shadow_body.append({
                    "variable_decl": {"data_type": shadow_except, "name": self.read_node_text(exc_name)}
                })
        filter_clause = self.find_child_by_type(node, 'catch_filter_clause')
        if filter_clause:
            expr = next((c for c in filter_clause.named_children if not self.is_comment(c)), None)
            if expr:
                filter_val = self.parse(expr, shadow_body)
                if not shadow_except:
                    shadow_except = filter_val
        if body:
            self.parse(body, shadow_body)

        statements.append({"catch_clause": {"exception": shadow_except, "body": shadow_body}})

    def finally_clause(self, node, statements):
        body = self.find_child_by_type(node, "block")
        if body:
            self.parse(body, statements)

    def return_statement(self, node, statements):
        shadow_name = ""
        name = next((c for c in node.named_children if not self.is_comment(c)), None)
        if name is not None:
            shadow_name = self.parse(name, statements)

        self.append_stmts(statements, node, {"return_stmt": {"name": shadow_name}})
        return shadow_name

    def continue_statement(self, node, statements):
        shadow_name = ""
        self.append_stmts(statements, node, {"continue_stmt": {"name": shadow_name}})

    def throw_statement(self, node, statements):
        shadow_expr = ""
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expr is not None:
            shadow_expr = self.parse(expr, statements)
        self.append_stmts(statements, node, {"throw_stmt": {"name": shadow_expr}})

    def checked_statement(self, node, statements):
        body = next((c for c in node.named_children if not self.is_comment(c)), None)
        shadow_body = []
        if body:
            self.parse(body, shadow_body)

        tokens = [self.read_node_text(c) for c in node.children if not self.is_comment(c)]
        nodetext = tokens[0] if tokens else "checked"
        if nodetext == 'checked':
            self.append_stmts(statements, node, {'with_stmt': {"with_init": "checked", "body": shadow_body}})
        else:
            self.append_stmts(statements, node, {'with_stmt': {"with_init": "unchecked", "body": shadow_body}})

    def empty_statement(self,node,statements):
        return

    def switch_statement(self, node, statements):
        switch_ret = self.tmp_variable()

        condition = self.find_child_by_field(node, "value")
        switch_condition = self.parse(condition, statements)

        switch_stmt_list = []

        switch_block = self.find_child_by_field(node, "body")
        if switch_block:
            for child in switch_block.named_children:
                if self.is_comment(child) or not child.children:
                    continue

                non_comment_named = [c for c in child.named_children if not self.is_comment(c)]
                if not non_comment_named:
                    continue
                first_tok = self.read_node_text(child.children[0])
                if first_tok in ("default", "default:") or non_comment_named[0].type == "default_switch_label":
                    new_body = []
                    for stmt in non_comment_named[1:]:
                        self.parse(stmt, new_body)
                    switch_stmt_list.append({"default_stmt": {"body": new_body}})
                else:
                    label = non_comment_named[0]
                    case_conditions = [c for c in label.named_children if not self.is_comment(c)]
                    if not case_conditions:
                        case_conditions = [label]
                    for case_condition in case_conditions:
                        shadow_condition = self.parse(case_condition, statements)
                        if case_condition != case_conditions[-1]:
                            switch_stmt_list.append({"case_stmt": {"condition": shadow_condition}})
                        else:
                            if len(non_comment_named) > 1:
                                new_body = []
                                for stat in non_comment_named[1:]:
                                    self.parse(stat, new_body)
                                switch_stmt_list.append({"case_stmt": {"condition": shadow_condition, "body": new_body}})
                            else:
                                switch_stmt_list.append({"case_stmt": {"condition": shadow_condition}})

        self.append_stmts(statements, node, {"switch_stmt": {"condition": switch_condition, "body": switch_stmt_list}})
        return switch_ret






    def is_statement(self, node):
        return self.check_statement_handler(node) is not None

    def statement(self, node, statements):
        handler = self.check_statement_handler(node)
        return handler(node, statements)

    def regular_number_literal(self, node, statements, replacement):
        value = self.read_node_text(node)
        value = self.common_eval(value)
        return str(value)

    def regular_literal(self, node, statements, replacement):
        return self.read_node_text(node)

    def character_literal(self, node, statements, replacement):
        return self.read_node_text(node)

    def this_literal(self, node, statements, replacement):
        return self.global_this()

    def base_literal(self, node, statements, replacement):
        return "@base"

    def string_literal(self, node, statements, replacement):
        replacement = []
        for child in node.named_children:
            self.parse(child, statements, replacement)

        ret = self.read_node_text(node)
        if replacement:
            for expr, value in replacement:
                if expr:
                    ret = ret.replace(expr, "" if value is None else str(value))

        ret = self.handle_hex_string(ret)
        return self.escape_string(ret)

    def interpolation(self, node, statements, replacement):
        expr = next((c for c in node.named_children if c.type != "interpolation_brace" and not self.is_comment(c)), None)
        if expr is None:
            return ""
        shadow_expr = self.parse(expr, statements)
        replacement.append([self.read_node_text(expr), shadow_expr])
        return shadow_expr

    def obtain_literal_handler(self, node):
        return self._literal_map.get(node.type, None)

    def check_expression_handler(self, node):
        return self._expression_map.get(node.type, None)

    def tuple_expression(self, node, statements):
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_array": {"target": tmp_var}})
        for shadow_index, argument in enumerate(node.named_children):
            val = self.parse(argument, statements)
            self.append_stmts(
                statements, node, {"array_write": {"array": tmp_var, "index": str(shadow_index), "source": val}}
            )
        return tmp_var

    def assignment_expression(self, node, statements):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")
        operator = self.find_child_by_field(node, "operator")
        if operator is None:
            operator = node.children[1] if node.child_count > 1 else None
        shadow_operator = self.read_node_text(operator).replace("=", "") if operator else ""
        if left is None or right is None:
            return self.tmp_variable()

        shadow_right = self.parse(right, statements)
        if left.type == "member_access_expression":
            shadow_object, field = self.member_access(left, statements)
            if not shadow_operator:
                self.append_stmts(statements, node,
                    {"field_write": {"receiver_object": shadow_object, "field": field, "source": shadow_right}})
                return shadow_right

            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": shadow_object, "field": field, }})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt":
                                   {"target": tmp_var2, "operator": shadow_operator,
                                    "operand": tmp_var, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"field_write": {"receiver_object": shadow_object, "field": field, "source": tmp_var2}})

            return tmp_var2

        if left.type == "element_access_expression":
            shadow_array, shadow_index = self.parse_array(left, statements)

            if not shadow_operator:
                self.append_stmts(statements, node,
                    {"array_write": {"array": shadow_array, "index": shadow_index, "source": shadow_right}})
                return shadow_right

            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_array, "index": shadow_index, }})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt":
                                   {"target": tmp_var2, "operator": shadow_operator,
                                    "operand": tmp_var, "operand2": shadow_right}})
            self.append_stmts(statements, node, {"array_write": {"array": shadow_array, "index": shadow_index, "source": tmp_var2}})

            return tmp_var2

        shadow_left = self.read_node_text(left)
        if not shadow_operator:
            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operand": shadow_right}})
        else:
            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_left, "operator": shadow_operator,
                                               "operand": shadow_left, "operand2": shadow_right}})
        return shadow_left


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


    def lambda_expression(self, node, statements):
        tmp_func = self.tmp_method()

        parameters = []
        param_stmts = []
        child = self.find_child_by_field(node, "parameters") or self.find_child_by_field(node, "parameter")
        if child:
            if child.type == "implicit_parameter":
                parameters.append({"parameter_decl": {"name": self.read_node_text(child)}})
            elif child.type == "parameter_list":
                self.parameter_list(child, param_stmts)
                for ps in param_stmts:
                    if "parameter_decl" in ps:
                        parameters.append(ps)
            elif child.type == "parameter":
                name_node = self.find_child_by_field(child, "name")
                type_node = self.find_child_by_field(child, "type")
                parameters.append({"parameter_decl": {
                    "data_type": self.read_node_text(type_node) if type_node else "",
                    "name": self.read_node_text(name_node) if name_node else self.read_node_text(child),
                }})
            else:
                for p in child.named_children:
                    if self.is_comment(p):
                        continue
                    parameters.append({"parameter_decl": {"name": self.read_node_text(p)}})

        new_body = []
        body = self.find_child_by_field(node, "body")
        if body:
            if body.type != "block":
                shadow_expr = self.parse(body, new_body)
                new_body.append({"return_stmt": {"name": shadow_expr}})
            else:
                for stmt in body.named_children:
                    if self.is_comment(stmt):
                        continue
                    self.parse(stmt, new_body)

        self.append_stmts(statements, node, {"method_decl": {"name": tmp_func, "parameters": parameters, "body": new_body}})

        return tmp_func

    def as_expression(self, node, statements):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")

        shadow_left = self.parse(left, statements)
        shadow_right = self.read_node_text(right) if right else ""

        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": "as", "operand": shadow_left, "operand2": shadow_right}})

        return tmp_var

    def element_access_expression(self, node, statements):
        tmp_var = self.tmp_variable()
        shadow_array, shadow_index = self.parse_array(node, statements)
        self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_array, "index": shadow_index}})
        return tmp_var

    def parse_array(self, node, statements):
        array = self.find_child_by_field(node, "expression")
        subscript = self.find_child_by_field(node, "subscript")
        index = self.find_child_by_type(subscript, "argument")
        shadow_array = self.parse(array, statements)
        shadow_index = self.parse(index, statements)
        return (shadow_array, shadow_index)

    # def element_binding_expression(self, node, statements):
    #    tmp_var = self.tmp_variable()
    #    subscript = self.find_child_by_type(bracketed_argument_list)
    #    argument = self.find_child_by_type(subscript, "argument")
    #    shadow_argument = self.parse(argument, statements)


    def throw_expression(self, node, statements):
        shadow_expr = ""
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expr is not None:
            shadow_expr = self.parse(expr, statements)
        self.append_stmts(statements, node, {"throw_stmt": {"name": shadow_expr}})
        return shadow_expr

    def size_of_expression(self, node, statements):
        typenode = self.find_child_by_field(node, "type")
        type = self.read_node_text(typenode)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": "size_of",
        "operand": type}})
        return tmp_var

    def type_of_expression(self, node, statements):
        typenode = self.find_child_by_field(node, "type")
        type = self.read_node_text(typenode)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": "type_of",
        "operand": type}})
        return tmp_var

    def member_access(self, node, statements):
        expr_node = self.find_child_by_field(node, "expression") or self.find_child_by_field(node, "qualifier")
        name_node = self.find_child_by_field(node, "name")
        if expr_node is not None and name_node is not None:
            shadow_object = self.parse(expr_node, statements)
            return (shadow_object, self.read_node_text(name_node))
        children = [c for c in node.named_children if not self.is_comment(c)]
        if len(children) >= 2:
            shadow_object = self.parse(children[0], statements)
            shadow_field = self.read_node_text(children[1])
            return (shadow_object, shadow_field)
        if len(children) == 1:
            return ("", self.read_node_text(children[0]))
        return ("", self.read_node_text(node))

    def member_expression(self, node, statements):
        tmp_var = self.tmp_variable()
        shadow_object, shadow_field = self.member_access(node, statements)
        self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": shadow_object, "field": shadow_field}})
        return tmp_var

    def with_expression(self, node, statements):
        named = [c for c in node.named_children if not self.is_comment(c)]
        if not named:
            return self.tmp_variable()
        shadow_object = self.parse(named[0], statements)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operand": shadow_object}})
        for child in named[1:]:
            if child.type == "with_initializer":
                sub = [c for c in child.named_children if not self.is_comment(c)]
                if len(sub) >= 2:
                    field = self.read_node_text(sub[0])
                    value = self.parse(sub[1], statements)
                    self.append_stmts(statements, node, {"field_write": {"receiver_object": tmp_var, "field": field, "source": value}})
            else:
                for sub_init in child.named_children:
                    if self.is_comment(sub_init) or sub_init.named_child_count < 2:
                        continue
                    sub = [c for c in sub_init.named_children if not self.is_comment(c)]
                    if len(sub) >= 2:
                        field = self.read_node_text(sub[0])
                        value = self.parse(sub[1], statements)
                        self.append_stmts(statements, node, {"field_write": {"receiver_object": tmp_var, "field": field, "source": value}})
        return tmp_var

    def invocation_expression(self, node, statements):
        function = self.find_child_by_field(node, "function")
        shadow_name = self.parse(function, statements)

        args = self.find_child_by_field(node, "arguments")
        args_list = []

        if args and args.named_child_count > 0:
            for child in args.named_children:
                if self.is_comment(child):
                    continue

                shadow_variable = self.parse(child, statements)
                if shadow_variable:
                    args_list.append(shadow_variable)

        tmp_return = self.tmp_variable()
        self.append_stmts(statements, node, {"call_stmt": {"target": tmp_return, "name": shadow_name, "positional_args": args_list}})

        return tmp_return

    def new_array(self, node, statements):
        mytype = self.find_child_by_field(node, "type")
        shadow_type = self.read_node_text(mytype)

        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"new_array": {"data_type": shadow_type, "target": tmp_var}})

        if node.named_child_count > 1:
            value = node.named_children[1]
            if value.named_child_count > 0:
                index = 0
                for child in value.named_children:
                    if self.is_comment(child):
                        continue

                    shadow_child = self.parse(child, statements)
                    self.append_stmts(statements, node, {"array_write": {"array": tmp_var, "index": str(index), "source": shadow_child}})
                    index += 1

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

    def prefix_unary_expression(self, node, statements):
        shadow_node = self.read_node_text(node)
        expr_node = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expr_node is None:
            return self.tmp_variable()
        shadow_expression = self.parse(expr_node, statements)
        if shadow_node.startswith("++"):
            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_expression, "operator": "+", "operand": shadow_expression, "operand2": "1"}})
            return shadow_expression
        if shadow_node.startswith("--"):
            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_expression, "operator": "-", "operand": shadow_expression, "operand2": "1"}})
            return shadow_expression
        tmp_var = self.tmp_variable()
        op_node = next((c for c in node.children if not c.is_named and not self.is_comment(c)), None)
        shadow_operator = self.read_node_text(op_node) if op_node else shadow_node[0]
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": shadow_operator, "operand": shadow_expression}})
        return tmp_var

    def postfix_unary_expression(self, node, statements):
        shadow_node = self.read_node_text(node)
        expression = next((c for c in node.named_children if not self.is_comment(c)), None)
        if expression is None:
            return self.tmp_variable()
        shadow_expression = self.parse(expression, statements)

        if shadow_node.endswith("++"):
            operator = "+"
        elif shadow_node.endswith("--"):
            operator = "-"
        else:
            return shadow_expression

        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operand": shadow_expression}})
        self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_expression, "operator": operator, "operand": shadow_expression, "operand2": "1"}})

        return tmp_var

    def default_expression(self, node, statements):
        variable = self.tmp_variable()
        default_type_node = self.find_child_by_field(node, 'type')
        default_type = self.read_node_text(default_type_node) if default_type_node else ""
        self.append_stmts(statements, node, {"call_stmt": {"target": variable, "name": "default", "data_type": default_type}})
        return variable

    def parenthesized_expression(self, node, statements):
        variable = self.tmp_variable()
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        shadow_expr = self.parse(expr, statements) if expr is not None else ""

        self.append_stmts(statements, node, {"assign_stmt": {
            "target": variable, "operand": shadow_expr
        }})
        return variable

    def cast_expression(self, node, statements):
        value = self.find_child_by_field(node, "value")
        shadow_value = self.parse(value, statements)

        types = self.find_children_by_field(node, "type")
        tmp_var = self.tmp_variable()
        for t in types:
            self.append_stmts(statements, node,
                {"type_cast_stmt": {
                    "target": tmp_var, "data_type": self.read_node_text(t), "source": shadow_value
                }}
            )
            shadow_value = tmp_var
        return shadow_value

    def switch_expression(self, node, statements):
        switch_ret = self.tmp_variable()
        named = [c for c in node.named_children if not self.is_comment(c)]
        if not named:
            return switch_ret

        condition_element = self.parse(named[0], statements)
        switch_stmt_list = []
        for child in named[1:]:
            if child.type == "switch_expression_arm":
                arm_named = [c for c in child.named_children if not self.is_comment(c)]
                if len(arm_named) < 2:
                    continue
                new_body = []
                shadow_cond = self.pattern(arm_named[0], statements)
                for extra in arm_named[1:-1]:
                    if extra.type == "when_clause":
                        wexpr = next((c for c in extra.named_children if not self.is_comment(c)), None)
                        if wexpr:
                            self.parse(wexpr, new_body)
                arm_val = self.parse(arm_named[-1], new_body)
                new_body.append({"assign_stmt": {"target": switch_ret, "operand": arm_val}})
                new_body.append({"break_stmt": {}})
                switch_stmt_list.append({"case_stmt": {"condition": shadow_cond, "body": new_body}})
        self.append_stmts(statements, node, {"switch_stmt": {"condition": condition_element, "body": switch_stmt_list}})
        return switch_ret

    def switch_expression_arm(self, node, statements):
        tmp_var = self.tmp_variable()
        named = [c for c in node.named_children if not self.is_comment(c)]
        if len(named) < 2:
            return tmp_var
        shadow_pattern = self.pattern(named[0], statements)
        shadow_expr = self.parse(named[-1], statements)
        self.append_stmts(
            statements,
            node,
            {"assign_stmt": {"target": tmp_var, "operator": "=>", "operand": shadow_pattern, "operand2": shadow_expr}},
        )
        return tmp_var


    def pattern(self,node,statements):
        if node is None:
            return ""
        tmp_var = self.tmp_variable()
        if node.type == "constant_pattern" and node.named_children:
            return self.parse(node.named_children[0],statements)
        if node.type == "type_pattern" and node.named_children:
            return self.read_node_text(node.named_children[0])
        if (node.type == "and_pattern" or node.type == "or_pattern") and len(node.children) > 1:
            left = self.find_child_by_field(node,'left')
            operator= node.children[1]
            right= self.find_child_by_field(node,'right')
            tmp_var = self.tmp_variable()

            shadow_left = self.pattern(left,statements)
            shadow_right=  self.pattern(right,statements)
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": self.read_node_text(operator), "operand": shadow_left,
                                           "operand2": shadow_right}})
            return tmp_var
        if node.type in ("negated_pattern", "parenthesized_pattern") and node.named_children:
            inner = self.pattern(node.named_children[0], statements)
            return inner if inner is not None else self.read_node_text(node)
        return self.read_node_text(node)

    def is_pattern_expression(self,node,statements):
        tmp_var =self.tmp_variable()
        expr = self.find_child_by_field(node,'expression')
        patt = self.find_child_by_field(node,'pattern')
        shadow_expr = self.parse(expr,statements)
        shadow_patt = self.pattern(patt,statements)
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": "is_pattern", "operand": shadow_expr,
                                           "operand2": shadow_patt}})
        return tmp_var


    def ref_expression(self, node, statements):
        tmp_var = self.tmp_variable()
        expr = next((c for c in node.named_children if not self.is_comment(c)), None)
        out_expr = self.parse(expr, statements) if expr is not None else ""
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operand": out_expr}})
        return tmp_var

    def range_expression(self, node, statements):
        tmp_var = self.tmp_variable()
        children = [c for c in node.children if not self.is_comment(c)]
        if len(children) == 3:
            min_node = children[0]
            min_v = self.parse(min_node, statements)
            max_node = children[2]
            max_v = self.parse(max_node, statements)
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": "..", "operand": min_v,
                                           "operand2": max_v}})
            return tmp_var
        if len(children) == 2 and self.read_node_text(children[0]) == '..':
            min_v = -float('inf')
            max_node = children[1]
            max_v = self.parse(max_node, statements)
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": "..", "operand": min_v,
                                           "operand2": max_v}})
            return tmp_var
        if len(children) == 2 and self.read_node_text(children[1]) == '..':
            min_node = children[0]
            min_v = self.parse(min_node, statements)
            max_v = float('inf')
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": "..", "operand": min_v,
                                           "operand2": max_v}})
            return tmp_var
        min_v = -float('inf')
        max_v = float('inf')
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operator": "..", "operand": min_v,
                                       "operand2": max_v}})
        return tmp_var


    def object_creation_expression(self,node,statements):
        type = self.find_child_by_field(node,'type')
        type_out = self.read_node_text(type)
        arguments = self.find_child_by_field(node,'arguments')
        initializer = self.find_child_by_field(node,'initializer')
        arguments_out=[]
        gir_node= {}
        gir_node["data_type"] =type_out
        gir_node["init"]= ""
        tmp_var = self.tmp_variable()
        if arguments is not None and arguments.named_child_count>0:
            for i in arguments.named_children:

                arguments_out.append(self.argument(i,statements))
        gir_node["positional_args"] = arguments_out
        if initializer is not None :
            initializer_return = self.parse(initializer,statements)
            gir_node["init"]= initializer_return
        gir_node["target"]=tmp_var
        self.append_stmts(statements, node, {"new_object":gir_node})
        return tmp_var
    def argument(self, node, statements):
        name = self.find_child_by_field(node, 'name')
        if name and node.child_count >= 3:
            operator = self.read_node_text(node.children[1])
            expression = node.children[-1]
            expression_out = self.parse(expression, statements)
            tmp_var = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt": {
                "target": tmp_var,
                "operator": operator,
                "operand": self.read_node_text(name),
                "operand2": expression_out,
            }})
            return tmp_var
        if node.named_child_count > 0:
            return self.parse(node.named_children[-1], statements)
        if node.child_count > 0:
            return self.parse(node.children[-1], statements)
        return self.tmp_variable()

    def initializer_expression(self,node,statements):
        storage =[]
        for i in node.named_children:
            storage.append(self.parse(i,statements))
        return storage
