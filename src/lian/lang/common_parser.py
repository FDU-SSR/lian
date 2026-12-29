#!/usr/bin/env python3

import re
import sys

from tree_sitter import Node
from lian.util import util

from lian.config.constants import LIAN_INTERNAL

_HEX_STRING_RE = re.compile(r'^(\\x([0-9a-fA-F]{2}))+$')


class Parser:
    COMMENT_NODE_TYPES = frozenset({"comment", "line_comment", "block_comment"})
    IDENTIFIER_NODE_TYPES = frozenset({"identifier"})
    UPDATE_FIELD_NODE_TYPES = frozenset()
    UPDATE_ARRAY_NODE_TYPES = frozenset()
    PURE_LITERAL_INITIALIZER_NODE_TYPES = frozenset({
        "number_literal",
        "char_literal",
        "string_literal",
        "decimal_integer_literal",
        "hex_integer_literal",
        "octal_integer_literal",
        "binary_integer_literal",
        "decimal_floating_point_literal",
        "hex_floating_point_literal",
        "character_literal",
        "true",
        "false",
        "null",
        "null_literal",
        "integer",
        "float",
        "none",
        "string_start",
        "string_content",
        "string_end",
        "escape_sequence",
        "number",
        "undefined",
        "property_identifier",
        "string_fragment",
    })
    PURE_LITERAL_CONTAINER_NODE_TYPES = frozenset({
        "unary_expression",
        "unary_operator",
        "parenthesized_expression",
        "initializer_list",
        "array_initializer",
        "string",
        "concatenated_string",
        "list",
        "tuple",
        "dictionary",
        "pair",
        "array",
        "object",
    })

    def __init__(self, options, unit_info):
        """
        初始化解析器上下文：
        1. 初始化临时变量计数器（变量/方法/类）
        2. 设置解析选项
        3. 预定义常量映射表（当前注释状态）
        4. 初始化内部状态
        """
        sys.setrecursionlimit(max(sys.getrecursionlimit(), 10000))
        self.tmp_variable_id = 0
        self.method_id = 0
        self.class_id = 0
        self.options = options
        self.printed_flag = False
        self.unit_info = unit_info
        self.unit_path = unit_info.original_path
        self._literal_map = None
        self._declaration_map = None
        self._expression_map = None
        self._statement_map = None

        self.init()
        if self._literal_map is None and hasattr(self, "LITERAL_MAP") and type(self).literal is Parser.literal:
            self._literal_map = self.LITERAL_MAP
        if self._declaration_map is None and hasattr(self, "DECLARATION_HANDLER_MAP") and type(self).declaration is Parser.declaration:
            self._declaration_map = self.DECLARATION_HANDLER_MAP
        if self._expression_map is None and hasattr(self, "EXPRESSION_HANDLER_MAP") and type(self).expression is Parser.expression:
            self._expression_map = self.EXPRESSION_HANDLER_MAP
        if self._statement_map is None and hasattr(self, "STATEMENT_HANDLER_MAP") and type(self).statement is Parser.statement:
            self._statement_map = self.STATEMENT_HANDLER_MAP

    def init(self):
        pass

    def is_comment(self, node):
        return node is not None and node.type in self.COMMENT_NODE_TYPES

    def is_identifier(self, node):
        return node is not None and node.type in self.IDENTIFIER_NODE_TYPES

    def first_named_child(self, node):
        return next((c for c in node.named_children if not self.is_comment(c)), None)

    def obtain_literal_handler(self, node):
        if node is None:
            return None
        handler_map = self._literal_map if self._literal_map is not None else getattr(self, "LITERAL_MAP", None)
        return handler_map.get(node.type, None) if handler_map is not None else None

    def is_literal(self, node):
        return self.obtain_literal_handler(node) is not None

    def literal(self, node, statements, replacement):
        handler = self.obtain_literal_handler(node)
        return handler(node, statements, replacement)

    def check_declaration_handler(self, node):
        if node is None:
            return None
        handler_map = self._declaration_map if self._declaration_map is not None else getattr(self, "DECLARATION_HANDLER_MAP", None)
        return handler_map.get(node.type, None) if handler_map is not None else None

    def is_declaration(self, node):
        return self.check_declaration_handler(node) is not None

    def declaration(self, node, statements):
        handler = self.check_declaration_handler(node)
        return handler(node, statements)

    def check_expression_handler(self, node):
        if node is None:
            return None
        handler_map = self._expression_map if self._expression_map is not None else getattr(self, "EXPRESSION_HANDLER_MAP", None)
        return handler_map.get(node.type, None) if handler_map is not None else None

    def is_expression(self, node):
        return self.check_expression_handler(node) is not None

    def expression(self, node, statements):
        handler = self.check_expression_handler(node)
        return handler(node, statements)

    def check_statement_handler(self, node):
        if node is None:
            return None
        handler_map = self._statement_map if self._statement_map is not None else getattr(self, "STATEMENT_HANDLER_MAP", None)
        return handler_map.get(node.type, None) if handler_map is not None else None

    def is_statement(self, node):
        return self.check_statement_handler(node) is not None

    def statement(self, node, statements):
        handler = self.check_statement_handler(node)
        return handler(node, statements)

    # ---------- Shared AST Handlers ----------

    def regular_literal(self, node, statements, replacement):
        content = self.read_node_text(node)
        constants_map = getattr(self, "CONSTANTS_MAP", None)
        if constants_map is not None:
            return constants_map.get(content, content)
        return content

    def regular_number_literal(self, node, statements, replacement):
        return str(self.common_eval(self.read_node_text(node)))

    def this_literal(self, node, statements, replacement):
        return self.global_this()

    def super_literal(self, node, statements, replacement):
        return self.global_super()

    def empty_statement(self, node, statements):
        return ""

    def binary_expression(self, node, statements):
        left = self.find_child_by_field(node, "left")
        right = self.find_child_by_field(node, "right")
        operator = self.find_child_by_field(node, "operator")
        shadow_operator = self.read_node_text(operator)
        shadow_left = self.parse(left, statements)
        shadow_right = self.parse(right, statements)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {
            "assign_stmt": {
                "target": tmp_var,
                "operator": shadow_operator,
                "operand": shadow_left,
                "operand2": shadow_right,
            }
        })
        return tmp_var

    def unary_expression(self, node, statements):
        operand = self.find_child_by_field(node, "operand")
        if operand is None:
            operand = self.find_child_by_field(node, "argument")
        operator = self.find_child_by_field(node, "operator")
        shadow_operator = self.read_node_text(operator)
        shadow_operand = self.parse(operand, statements)
        tmp_var = self.tmp_variable()
        self.append_stmts(statements, node, {
            "assign_stmt": {
                "target": tmp_var,
                "operator": shadow_operator,
                "operand": shadow_operand,
            }
        })
        return tmp_var

    def return_statement(self, node, statements):
        shadow_name = ""
        name = self.first_named_child(node)
        if name is not None:
            shadow_name = self.parse(name, statements)
        self.append_stmts(statements, node, {"return_stmt": {"name": shadow_name}})
        return shadow_name

    def _jump_statement(self, node, statements, op):
        shadow_name = ""
        label = self.find_child_by_field(node, "label")
        if label is not None:
            shadow_name = self.read_node_text(label)
        else:
            name = self.first_named_child(node)
            if name is not None:
                shadow_name = self.parse(name, statements) or self.read_node_text(name)
        self.append_stmts(statements, node, {op: {"name": shadow_name}})

    def break_statement(self, node, statements):
        self._jump_statement(node, statements, "break_stmt")

    def continue_statement(self, node, statements):
        self._jump_statement(node, statements, "continue_stmt")

    def throw_statement(self, node, statements):
        expr = self.first_named_child(node)
        shadow_expr = self.parse(expr, statements) if expr is not None else ""
        self.append_stmts(statements, node, {"throw_stmt": {"name": shadow_expr}})

    def await_expression(self, node, statements):
        expr = self.first_named_child(node)
        if expr is None:
            return ""
        shadow_expr = self.parse(expr, statements)
        self.append_stmts(statements, node, {"await_stmt": {"target": shadow_expr}})
        return shadow_expr

    def if_statement(self, node, statements):
        condition_part = self.find_child_by_field(node, "condition")
        true_part = self.find_child_by_field(node, "consequence")
        false_part = self.find_child_by_field(node, "alternative")

        true_body = []
        shadow_condition = self.parse(condition_part, statements)
        self.parse(true_part, true_body)

        if false_part:
            false_body = []
            self.parse(false_part, false_body)
            self.append_stmts(statements, node, {
                "if_stmt": {
                    "condition": shadow_condition,
                    "then_body": true_body,
                    "else_body": false_body,
                }
            })
        else:
            self.append_stmts(statements, node, {
                "if_stmt": {
                    "condition": shadow_condition,
                    "then_body": true_body,
                }
            })

    def while_statement(self, node, statements):
        condition = self.find_child_by_field(node, "condition")
        body = self.find_child_by_field(node, "body")

        new_condition_init = []
        shadow_condition = self.parse(condition, new_condition_init)

        new_while_body = []
        self.parse(body, new_while_body)

        statements.extend(new_condition_init)
        new_while_body.extend(new_condition_init)

        self.append_stmts(statements, node, {
            "while_stmt": {
                "condition": shadow_condition,
                "body": new_while_body,
            }
        })

    def dowhile_statement(self, node, statements):
        body = self.find_child_by_field(node, "body")
        condition = self.find_child_by_field(node, "condition")

        do_body = []
        self.parse(body, do_body)
        shadow_condition = self.parse(condition, do_body)

        self.append_stmts(statements, node, {
            "dowhile_stmt": {
                "body": do_body,
                "condition": shadow_condition,
            }
        })

    def ternary_expression(self, node, statements):
        condition = self.find_child_by_field(node, "condition")
        consequence = self.find_child_by_field(node, "consequence")
        alternative = self.find_child_by_field(node, "alternative")

        shadow_condition = self.parse(condition, statements)

        then_body = []
        else_body = []
        tmp_var = self.tmp_variable()

        expr1 = self.parse(consequence, then_body)
        then_body.append({"assign_stmt": {"target": tmp_var, "operand": expr1}})

        expr2 = self.parse(alternative, else_body)
        else_body.append({"assign_stmt": {"target": tmp_var, "operand": expr2}})

        self.append_stmts(statements, node, {
            "if_stmt": {
                "condition": shadow_condition,
                "then_body": then_body,
                "else_body": else_body,
            }
        })
        return tmp_var

    def syntax_error(self, node: Node, msg: str):
        sys.stderr.write(
            f"Syntax Error: {msg}\n\n"
            f"--> {self.unit_path}:{node.start_point.row + 1}:{node.start_point.column}\n"
            f"      {self.read_node_text(node)}\n"
        )
        sys.exit(-1)

    def create_empty_node_with_init_list(self, *names):
        node = {}
        for each_name in names:
            node[each_name] = []
        return node

    def tmp_variable(self):
        self.tmp_variable_id += 1
        return LIAN_INTERNAL.VARIABLE_DECL_PREF + str(self.tmp_variable_id)

    def default_value_variable(self):
        self.tmp_variable_id += 1
        return LIAN_INTERNAL.DEFAULT_VALUE_PREF + str(self.tmp_variable_id)

    def tmp_method(self):
        self.method_id += 1
        return LIAN_INTERNAL.METHOD_DECL_PREF + str(self.method_id)

    def tmp_class(self):
        self.class_id += 1
        return LIAN_INTERNAL.CLASS_DECL_PREF + str(self.class_id)

    def append_stmts(self, stmts, node, content):
        if node:
            stmts.append(self.add_col_row_info(node, content))
        else:
            stmts.append(content)

    def handle_hex_string(self, input_string):
        """
        处理十六进制字符串转义：
        1. 检测xHH格式的字符串
        2. 将十六进制字节转换为UTF-8字符
        3. 转换失败时返回原始字符串
        """
        if self.is_hex_string(input_string):
            try:
                tmp_str = input_string.replace('\\x', "")
                tmp_str = bytes.fromhex(tmp_str).decode('utf8')
                return tmp_str
            except:
                pass

        return input_string

    def is_hex_string(self, input_string):
        if not input_string or '\\x' not in input_string:
            return False
        # Check if the string is in the format "\\xHH" where HH is a hexadecimal value
        return len(input_string) % 4 == 0 and bool(_HEX_STRING_RE.match(input_string))

    def is_string(self, input_string):
        """
        检测是否为字符串字面量：
        判断条件：
        - 输入为字符串类型
        - 首尾包含引号（单/双）
        """
        if not isinstance(input_string, str) or len(input_string) == 0:
            return False

        return input_string[0] in ('"', "'")

    def common_eval(self, input_string):
        """
        安全求值字符串：
        尝试将字符串转换为Python对象，失败返回原字符串
        """
        if isinstance(input_string, str) and input_string.isdigit():
            return input_string
        try:
            return str(util.strict_eval(input_string))
        except:
            pass
        return input_string

    def try_eval(self, input_string):
        try:
            return str(util.strict_eval(input_string))
        except Exception:
            return None

    def escape_string(self, input_string):
        """
        字符串转义处理：
        1. 移除多余的三引号
        2. 无引号时添加双引号
        3. 保留原始单/双引号
        """
        if not input_string:
            return input_string

        if not isinstance(input_string, str):
            return input_string

        input_string = input_string.replace("'''", "")
        input_string = input_string.replace('"""', '')

        if len(input_string) == 0:
            return input_string

        if input_string[0] != '"' and input_string[0] != "'":
            ret_val = f'"{input_string}"'
            return ret_val
        return input_string

    def global_this(self):
        return LIAN_INTERNAL.THIS

    def global_self(self):
        return LIAN_INTERNAL.THIS

    def current_class(self):
        return LIAN_INTERNAL.CLASS

    def global_super(self):
        return LIAN_INTERNAL.SUPER

    def find_children_by_type(self, input_node, input_type):
        """
        查找指定类型的所有子节点
        """
        ret = []
        for child in input_node.named_children:
            if child.type == input_type:
                ret.append(child)
        return ret

    def find_child_by_type(self, input_node, input_type):
        """
        通过字段名查找首个子节点
        """
        for child in input_node.named_children:
            if child.type == input_type:
                return child

    def find_children_by_field(self, input_node, input_field):
        return input_node.children_by_field_name(input_field)

    def find_child_by_field(self, input_node, input_field):
        return input_node.child_by_field_name(input_field)

    def find_child_by_type_type(self, input_node, input_type, input_type2):
        node = self.find_child_by_type(input_node, input_type)
        if node:
            return self.find_child_by_type(node, input_type2)

    def find_child_by_field_type(self, input_node, input_field, input_type):
        """
        组合查询：先按字段过滤，再按类型查找
        """
        node = self.find_child_by_field(input_node, input_field)
        if node:
            return self.find_child_by_type(node, input_type)

    def read_node_text(self, input_node):
        """
        读取节点文本内容：
        处理UTF-8编码异常
        """
        if not input_node:
            return ""
        return str(input_node.text, 'utf8')

    def print_tree(self, node, level=0, field = None):
        """
        打印AST树结构
        """
        if not node:
            return
        if field:
            print("   "*level + field, "-", node.type + f":{node.start_point.row+1}" + f"({node.text[:10]})")
        else:
            print("   "*level + node.type + f":{node.start_point.row+1}" + f"({node.text[:10]})")
        children = node.children
        for index, child in enumerate(children):
            if child.is_named:
                child_field = node.field_name_for_child(index)
                if child_field:
                    self.print_tree(child, level + 1, child_field)
                else:
                    self.print_tree(child, level + 1)

    def add_col_row_info(self, node, gir_dict):
        """
        添加行列信息
        """
        # Callers sometimes hand over raw text (attribute lists, modifiers).
        # Those are not GIR dicts and must pass through unchanged.
        if not node or not isinstance(gir_dict, dict) or not gir_dict:
            return gir_dict
        first_key = next(iter(gir_dict))
        content = gir_dict.get(first_key)
        if not isinstance(content, dict):
            return gir_dict
        start_line, start_col = node.start_point
        end_line, end_col = node.end_point
        content["start_row"] = start_line
        content["start_col"] = start_col
        content["end_row"] = end_line
        content["end_col"] = end_col
        return gir_dict

    def _dispatch_known_node(self, node, statements, replacement):
        if self.is_comment(node):
            return True, None

        if self.is_identifier(node):
            return True, self.read_node_text(node)

        node_type = node.type
        if self._literal_map is not None:
            handler = self._literal_map.get(node_type)
            if handler is not None:
                result = handler(node, statements, replacement)
                return True, self.read_node_text(node) if result is None else result
        elif self.is_literal(node):
            result = self.literal(node, statements, replacement)
            return True, self.read_node_text(node) if result is None else result

        if self._declaration_map is not None:
            handler = self._declaration_map.get(node_type)
            if handler is not None:
                return True, handler(node, statements)
        elif self.is_declaration(node):
            return True, self.declaration(node, statements)

        if self._statement_map is not None:
            handler = self._statement_map.get(node_type)
            if handler is not None:
                return True, handler(node, statements)
        elif self.is_statement(node):
            return True, self.statement(node, statements)

        if self._expression_map is not None:
            handler = self._expression_map.get(node_type)
            if handler is not None:
                return True, handler(node, statements)
        elif self.is_expression(node):
            return True, self.expression(node, statements)

        return False, None

    def parse(self, node, statements=None, replacement=None):
        if statements is None:
            statements = []
        if replacement is None:
            replacement = []
        """
        主解析入口：
        处理流程：
        1. 调试输出AST树（配置开启时）
        2. 空节点直接返回
        3. 过滤注释节点
        4. 根据Node type分发处理：
           - 标识符
           - 字面量
           - 声明语句
           - 控制语句
           - 表达式
        5. 递归处理子节点
        """
        #self.print_tree(node)
        if self.options.debug and self.options.print_stmts and not self.printed_flag:
            self.print_tree(node)
            self.printed_flag = True

        if not node:
            return ""

        handled, result = self._dispatch_known_node(node, statements, replacement)
        if handled:
            return result

        return self.parse_unhandled_node(node, statements, replacement)

    def parse_unhandled_node(self, node, statements, replacement):
        last_result = None
        pending = [node]

        while pending:
            current = pending.pop()
            if current is not node:
                handled, result = self._dispatch_known_node(current, statements, replacement)
                if handled:
                    last_result = result
                    continue

            children = [c for c in current.named_children if not self.is_comment(c)]
            if current.type == "parenthesized_expression":
                children = children[:1]
            if not children:
                last_result = None
                continue
            pending.extend(reversed(children))

        return last_result

    def start_parse(self, node, statements):
        pass

    def end_parse(self, node, statements):
        pass

    def validate_ast_tree(self, node):
        if node is None:
            return
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type == 'ERROR':
                self.syntax_error(current, f"Found an error AST node in code ({self.read_node_text(current)[:40]})")
            children = current.named_children
            if children:
                stack.extend(reversed(children))

    def parse_gir(self, node, statements):
        #self.print_tree(node)

        if self.options.strict_parse_mode:
            self.validate_ast_tree(node)

        replacement = []
        self.start_parse(node, statements)
        self.parse(node, statements, replacement)
        self.end_parse(node, statements)

    def is_pure_literal_initializer_node(self, node):
        """Return True when an initializer subtree contains only pure literals/casts."""
        if node is None:
            return False
        stack = [node]
        while stack:
            cur = stack.pop()
            ctype = cur.type
            if ctype in self.PURE_LITERAL_INITIALIZER_NODE_TYPES:
                continue
            if ctype in self.PURE_LITERAL_CONTAINER_NODE_TYPES:
                for child in cur.named_children:
                    if not self.is_comment(child):
                        stack.append(child)
                continue
            if ctype == "cast_expression":
                val = self.find_child_by_field(cur, "value")
                if val is None:
                    return False
                stack.append(val)
                continue
            return False
        return True

    def string_literal(self, node: Node, statements: list, replacement):
        replacement = []
        for child in node.named_children:
            self.parse(child, statements, replacement)

        ret = self.read_node_text(node)
        if replacement:
            for expr, value in replacement:
                if not expr:
                    continue
                expr_text = expr if isinstance(expr, str) else self.read_node_text(expr)
                ret = ret.replace(expr_text, "" if value is None else str(value))

        ret = self.handle_hex_string(ret)
        return self.escape_string(ret)

    def field_read_expression(self, node: Node, statements: list):
        tmp_var = self.tmp_variable()
        shadow_object, shadow_field = self.parse_field(node, statements)
        self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": shadow_object, "field": shadow_field}})
        return tmp_var

    def array_read_expression(self, node: Node, statements: list):
        tmp_var = self.tmp_variable()
        shadow_array, shadow_index = self.parse_array(node, statements)
        self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_array, "index": shadow_index}})
        return tmp_var

    def _parse_update_field(self, node: Node, statements: list):
        return self.parse_field(node, statements)

    def _parse_update_array(self, node: Node, statements: list):
        return self.parse_array(node, statements)

    def update_expression(self, node: Node, statements: list):
        shadow_node = self.read_node_text(node)
        if not shadow_node:
            return ""

        operator = "+" if ("+" == shadow_node[0] or "+" == shadow_node[-1]) else "-"
        is_after = shadow_node[-1] == operator

        expression = self.find_child_by_field(node, "argument") or self.first_named_child(node)
        if expression is None:
            return ""

        tmp_var = self.tmp_variable()
        if expression.type in self.UPDATE_FIELD_NODE_TYPES:
            shadow_object, field = self._parse_update_field(expression, statements)
            self.append_stmts(statements, node, {"field_read": {"target": tmp_var, "receiver_object": shadow_object, "field": field}})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var2, "operator": operator, "operand": tmp_var, "operand2": "1"}})
            self.append_stmts(statements, node, {"field_write": {"receiver_object": shadow_object, "field": field, "source": tmp_var2}})
            return tmp_var if is_after else tmp_var2

        if expression.type in self.UPDATE_ARRAY_NODE_TYPES:
            shadow_array, shadow_index = self._parse_update_array(expression, statements)
            self.append_stmts(statements, node, {"array_read": {"target": tmp_var, "array": shadow_array, "index": shadow_index}})
            tmp_var2 = self.tmp_variable()
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var2, "operator": operator, "operand": tmp_var, "operand2": "1"}})
            self.append_stmts(statements, node, {"array_write": {"array": shadow_array, "index": shadow_index, "source": tmp_var2}})
            return tmp_var if is_after else tmp_var2

        shadow_expression = self.parse(expression, statements)
        if is_after:
            self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operand": shadow_expression}})
            self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_expression, "operator": operator, "operand": shadow_expression, "operand2": "1"}})
            return tmp_var

        self.append_stmts(statements, node, {"assign_stmt": {"target": shadow_expression, "operator": operator, "operand": shadow_expression, "operand2": "1"}})
        self.append_stmts(statements, node, {"assign_stmt": {"target": tmp_var, "operand": shadow_expression}})
        return tmp_var

    def goto_statement(self, node: Node, statements: list):
        label = self.find_child_by_field(node, "label") or self.first_named_child(node)
        if label is not None:
            self.append_stmts(statements, node, {"goto_stmt": {"name": self.read_node_text(label)}})

    def yield_statement(self, node: Node, statements: list):
        expr = next(
            (c for c in node.named_children if not self.is_comment(c) and c.type != "yield"),
            None,
        )
        shadow_expr = self.parse(expr, statements) if expr is not None else ""
        self.append_stmts(statements, node, {"yield_stmt": {"name": shadow_expr}})
        return shadow_expr

    yield_expression = yield_statement
