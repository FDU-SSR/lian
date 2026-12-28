#!/usr/bin/env python3

stmt_id_to_scope_id_schema = [
    "stmt_id",
    "scope_id"
]

unit_id_to_stmt_id_schema = [
    "unit_id",
    "min_stmt_id",
    "max_stmt_id"
]

unit_id_to_method_id_schema = [
    "unit_id",
    "method_ids"
]

class_id_to_class_name_schema = [
    "class_name",
    "class_id"
]

method_id_to_method_name_schema = [
    "method_name",
    "method_id",
]

class_id_to_method_id_schema = [
    "class_id",
    "method_ids"
]

class_id_to_field_id_schema = [
    "class_id",
    "field_ids"
]

unit_id_to_class_id_schema = [
    "unit_id",
    "class_ids"
]

class_id_to_stmt_id_schema = [
    "class_id",
    "stmt_ids"
]

method_id_to_stmt_id_schema = [
    "method_id",
    "stmt_ids"
]

unit_id_to_namespace_id_schema = [
    "unit_id",
    "namespace_ids"
]

unit_id_to_variable_ids_schema = [
    "unit_id",
    "variable_ids"
]

unit_id_to_import_stmt_id_schema = [
    "unit_id",
    "import_stmt_ids"
]

method_id_to_parameter_id_schema = [
    "method_id",
    "parameter_ids"
]

class_id_to_methods_schema = [
    "unit_id",
    "class_id",
    "name",
    "stmt_id",
]

control_flow_graph_schema = {
    "method_id"                     : 0,
    "src_stmt_id"                   : 0,
    "dst_stmt_id"                   : 0,
    "control_flow_type"             : 0
}

symbol_graph_schema_p2 = [
    "method_id",
	"used_symbol_stmt_id",
	"used_symbol_index",
	"used_symbol_id",
	"stmt_id",
	"defined_symbol_stmt_id",
	"defined_symbol_index",
	"defined_symbol_id",
    "edge_type"
]

state_flow_graph_schema_p2 = [
    "method_id",
    "source_node",
    "edge",
    "dest_node"
]

stmt_status_schema = [
    "method_id",
    "callees",
    "stmt_id",
    "defined_symbol",
    "used_symbols",
    "field",
    "operation",
    "in_bits",
    "out_bits",
]

symbol_state_space_schema = [
    "method_id",
    # "callees",
    "stmt_id",
    "index",
    "symbol_or_state",
    "source_unit_id",
    "symbol_id",
    "name",
    "states",
    "default_data_type",
    "state_id",
    "state_type",
    "data_type",
    "array",
    "array_tangping_flag",
    "fields",
    "value" # 少这一行，dataframe中打印不出value
]

loader_indexing_schema = [
    "item_id",
    "bundle_id"
]


