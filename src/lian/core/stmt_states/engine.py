#!/usr/bin/env python3

from lian.config.constants import ANALYSIS_PHASE_ID
from lian.util.loader import Loader
from lian.core.resolver import Resolver
from lian.common_structs import (
    CallGraph,
    ComputeFrame,
    ComputeFrameStack,
    StateFlowGraph,
    StmtStatus,
)
from lian.core.stmt_states.array_stmts_mixin import ArrayStmtsMixin
from lian.core.stmt_states.basic_stmts_mixin import BasicStmtsMixin
from lian.core.stmt_states.call_args_mixin import CallArgsMixin
from lian.core.stmt_states.call_stmts_mixin import CallStmtsMixin
from lian.core.stmt_states.decl_and_alloc_mixin import DeclAndAllocMixin
from lian.core.stmt_states.field_stmts_mixin import FieldStmtsMixin
from lian.core.stmt_states.slice_stmts_mixin import SliceStmtsMixin
from lian.core.stmt_states.state_helpers_mixin import StateHelpersMixin
from lian.core.stmt_states.summary_apply_mixin import SummaryApplyMixin


class StmtStates(
    StateHelpersMixin,
    BasicStmtsMixin,
    DeclAndAllocMixin,
    CallArgsMixin,
    SummaryApplyMixin,
    CallStmtsMixin,
    ArrayStmtsMixin,
    SliceStmtsMixin,
    FieldStmtsMixin,
):
    def __init__(
        self, analysis_phase_id, event_manager, loader: Loader, resolver: Resolver,
        compute_frame: ComputeFrame, call_graph: CallGraph, analyzed_method_list=[], complete_graph=False
    ):
        self.event_manager = event_manager
        self.loader:Loader = loader
        self.resolver: Resolver = resolver
        self.frame: ComputeFrame = compute_frame
        self.frame_stack: ComputeFrameStack = compute_frame.frame_stack
        self.call_graph = call_graph
        self.analyzed_method_list = analyzed_method_list
        self.unit_id = self.frame.unit_id
        self.lang = self.frame.lang
        self.analysis_phase_id = analysis_phase_id
        self.sfg: StateFlowGraph = self.frame.state_flow_graph
        self.used_symbol_id_to_indexes = {}
        self.complete_graph = complete_graph

        # if self.analysis_phase_id == ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
        #     self.complete_graph = False

        self.context = None
        if self.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS:
            self.context = self.frame.get_context()

        self.state_analysis_handlers = {
            "comment_stmt": self.regular_stmt_state,
            "package_stmt": self.regular_stmt_state,
            "echo_stmt": self.regular_stmt_state,
            "exit_stmt": self.regular_stmt_state,
            "return_stmt": self.regular_stmt_state,
            "yield_stmt": self.regular_stmt_state,
            "sync_stmt": self.regular_stmt_state,
            "label_stmt": self.regular_stmt_state,
            "throw_stmt": self.regular_stmt_state,
            "try_stmt": self.regular_stmt_state,
            "catch_stmt": self.regular_stmt_state,
            "asm_stmt": self.regular_stmt_state,
            "assert_stmt": self.regular_stmt_state,
            "pass_stmt": self.regular_stmt_state,
            "with_stmt": self.regular_stmt_state,
            "await_stmt": self.regular_stmt_state,
            "catch_clause": self.regular_stmt_state,
            "unsafe_block": self.regular_stmt_state,

            "if_stmt": self.control_flow_stmt_state,
            "dowhile_stmt": self.control_flow_stmt_state,
            "while_stmt": self.control_flow_stmt_state,
            "for_stmt": self.control_flow_stmt_state,
            "switch_stmt": self.control_flow_stmt_state,
            "case_stmt": self.control_flow_stmt_state,
            "default_stmt": self.control_flow_stmt_state,
            "switch_type_stmt": self.control_flow_stmt_state,
            "break_stmt": self.regular_stmt_state,
            "continue_stmt": self.regular_stmt_state,
            "goto_stmt": self.control_flow_stmt_state,
            "block": self.control_flow_stmt_state,
            "block_start": self.regular_stmt_state,

            "forin_stmt": self.forin_stmt_state,
            "for_value_stmt": self.forin_stmt_state,

            "import_stmt": self.import_stmt_state,
            "from_import_stmt": self.from_import_stmt_state,
            "export_stmt": self.export_stmt_state,
            "export_from_stmt": self.export_from_stmt_state,
            "require_stmt": self.require_stmt_state,

            "assign_stmt": self.assign_stmt_state,
            "call_stmt": self.call_stmt_state,
            "object_call_stmt":self.object_call_state,
            "global_stmt": self.global_stmt_state,
            "nonlocal_stmt": self.nonlocal_stmt_state,
            "type_cast_stmt": self.type_cast_stmt_state,
            "type_alias_decl": self.type_alias_decl_state,
            "phi_stmt": self.phi_stmt_state,

            "namespace_decl": self.namespace_decl_stmt_state,
            "class_decl": self.class_decl_stmt_state,
            "record_decl": self.class_decl_stmt_state,
            "interface_decl": self.class_decl_stmt_state,
            "enum_decl": self.class_decl_stmt_state,
            "struct_decl": self.class_decl_stmt_state,
            "enum_constants": self.regular_stmt_state,
            "annotation_type_decl": self.regular_stmt_state,
            "annotation_type_elements_decl": self.regular_stmt_state,

            "parameter_decl": self.parameter_decl_stmt_state,
            "variable_decl": self.variable_decl_stmt_state,
            "method_decl": self.method_decl_stmt_state,

            "new_array": self.new_array_stmt_state,
            "new_object": self.new_object_stmt_state,
            "new_record": self.new_record_stmt_state,
            "new_set": self.new_set_stmt_state,
            "new_struct": self.new_object_stmt_state,

            "addr_of": self.addr_of_stmt_state,
            "mem_read": self.mem_read_stmt_state,
            "mem_write": self.mem_write_stmt_state,
            "array_write": self.common_element_write_stmt_state,
            "array_read": self.common_element_read_stmt_state,
            "array_insert": self.array_insert_stmt_state,
            "array_append": self.array_append_stmt_state,
            "array_extend": self.array_extend_stmt_state,
            "record_extend": self.record_extend_stmt_state,
            "record_write": self.field_write_stmt_state,
            "field_write": self.field_write_stmt_state,
            "field_read": self.field_read_stmt_state,
            "field_addr": self.field_addr_stmt_state,
            "slice_write": self.slice_write_stmt_state,
            "slice_read": self.slice_read_stmt_state,
            "del_stmt": self.del_stmt_state,
            "unset_stmt": self.unset_stmt_state,
        }

    def run(self, stmt_id, stmt, status: StmtStatus, in_states, used_symbol_id_to_indexes):
        self.used_symbol_id_to_indexes = used_symbol_id_to_indexes
        handler = self.state_analysis_handlers.get(stmt.operation, None)
        result = None
        if handler is None:
            result = self.regular_stmt_state(stmt_id, stmt, status, in_states)
        else:
            result = handler(stmt_id, stmt, status, in_states)
        self.used_symbol_id_to_indexes = {}
        return result
