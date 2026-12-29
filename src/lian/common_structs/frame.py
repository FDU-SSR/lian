#!/usr/bin/env python3

import dataclasses

from lian.config.constants import CONDITION_FLAG
from lian.util.gir_block import GIRBlockViewer
from lian.common_structs.call_path import CallPath, CallSite
from lian.common_structs.dataflow import BitVectorManager, StmtStatus, SymbolGraph
from lian.common_structs.graph import SimpleSet
from lian.common_structs.sfg import StateFlowGraph
from lian.common_structs.state_space import SymbolStateSpace
from lian.common_structs.summary import MethodDefUseSummary, MethodSummaryInstance, MethodSummaryTemplate

@dataclasses.dataclass
class InterruptionData:
    caller_id: int = -1
    call_stmt_id: int = -1
    callee_ids: list = dataclasses.field(default_factory=list)
    args_list: list = dataclasses.field(default_factory=list)
    classes_of_method: list = dataclasses.field(default_factory=list)
    this_class_ids: list = dataclasses.field(default_factory=list)
    this_state_set: set = dataclasses.field(default_factory=set)

@dataclasses.dataclass
class P2ResultFlag:
    state_changed: bool = False
    symbol_def_changed: bool = False
    symbol_use_changed: bool = False
    interruption_flag: bool = False
    interruption_data: InterruptionData = None
    condition_path_flag: int = CONDITION_FLAG.NO_PATH

@dataclasses.dataclass
class MetaComputeFrame:
    unit_id: int = 0
    method_id: int = 0
    # K/V: <key> / <SummaryData: summary + corresponding_s2space>
    # <key> formats:
    #       - call_stmt:    stmt_id, callee_id
    #       - other stmts:  stmt_id

    # K/V: <key> / {true, false}
    content_already_analyzed: dict = dataclasses.field(default_factory=dict)

    is_meta_frame:bool = True

class ComputeFrame(MetaComputeFrame):
    def __init__(self, method_id, caller_id = -1, call_stmt_id = -1, loader = None, space = None, params_list = None, classes_of_method = None, this_class_ids = None, state_flow_graph = None, call_site_analyze_counter=None, context_analyze_counter=None, this_state_set = None):
        super().__init__(method_id=method_id)
        if classes_of_method is None:
            classes_of_method = []
        if this_class_ids is None:
            this_class_ids = []
        self.is_meta_frame = False
        self.has_been_inited = False
        self.method_id = method_id
        self.caller_id = caller_id
        self.call_stmt_id = call_stmt_id
        self.call_site = CallSite(self.caller_id, self.call_stmt_id, self.method_id)

        self.loader = loader
        self.lang = "unknown"
        self.method_name = ""
        if self.loader:
            self.unit_id = self.loader.convert_method_id_to_unit_id(method_id)
            self.lang = self.loader.convert_unit_id_to_lang_name(self.unit_id)
            self.method_name = self.loader.convert_method_id_to_method_name(self.method_id)

        self.method_decl_stmt = None
        self.frame_stack = None

        self.stmt_def_use_analysis = None
        self.stmt_state_analysis = None

        self.interruption_flag = False
        self.interruption_data: InterruptionData = None

        self.stmt_worklist = None
        self.stmts_with_symbol_update = SimpleSet()
        self.unit_gir: GIRBlockViewer = GIRBlockViewer()
        self.stmt_id_to_status: dict[int, StmtStatus] = {}
        if space is None:
            self.symbol_state_space = SymbolStateSpace()
        else:
            self.symbol_state_space: SymbolStateSpace = space
        self.space_summary: SymbolStateSpace = SymbolStateSpace()
        self.all_symbol_defs = set()
        self.all_state_defs = set()
        self.defined_symbols = {}
        self.defined_states = {}
        self.used_symbols = {}
        self.method_def_use_summary: MethodDefUseSummary = MethodDefUseSummary(self.method_id)
        self.stmt_id_to_callee_info = {}

        self.stmt_counters = {}
        self.is_first_round = {}
        self.loop_total_rounds = {}
        self.symbol_bit_vector_manager: BitVectorManager = BitVectorManager()
        self.state_bit_vector_manager: BitVectorManager = BitVectorManager()
        self.symbol_graph = SymbolGraph(self.method_id)
        self.state_flow_graph: StateFlowGraph = state_flow_graph
        if self.state_flow_graph is None:
            self.state_flow_graph = StateFlowGraph(self.method_id)
        self.method_summary_template: MethodSummaryTemplate = MethodSummaryTemplate(self.method_id)
        self.method_summary_instance: MethodSummaryInstance = MethodSummaryInstance(self.call_site)

        self.basic_callees = set()
        self.content_already_analyzed = {}
        self.key_dynamic_content = {}
        self.all_local_symbol_ids = set()
        self.dead_temp_symbols_after_stmt = {}
        self.dead_temp_state_owners_after_stmt = {}
        self.tracked_dead_temp_owners = set()
        self.temp_owner_to_state_ids = {}
        self.used_external_symbol_id_to_state_id_set = {}
        self.initial_state_to_external_symbol = {}
        self.external_symbol_id_to_initial_state_index = {}
        self.call_path: CallPath = CallPath()

        self.args_list = None
        self.params_list = params_list
        self.classes_of_method = classes_of_method
        self.callee_classes_of_method = []
        self.this_class_ids = this_class_ids
        self.callee_this_class_ids = []
        self.this_state_set = set(this_state_set) if this_state_set else set()
        self.callee_this_state_set = set()
        self.call_site_analyze_counter = call_site_analyze_counter if call_site_analyze_counter is not None else {}
        self.context_analyze_counter = context_analyze_counter if context_analyze_counter is not None else {}

        self.latest_source_cache = {}

    def get_context(self):
        return self.call_site

    def hash_context(self):
        return hash(self.call_site)

class ComputeFrameStack:
    def __init__(self):
        self._stack = []
        self.method_ids = set()

    def push(self, element: ComputeFrame):
        return self.add(element)

    def add(self, element: ComputeFrame):
        self._stack.append(element)
        self.method_ids.add(element.method_id)
        return self

    def _update_method_ids(self):
        self.method_ids = set()
        for frame in self._stack:
            self.method_ids.add(frame.method_id)

    def pop(self) -> ComputeFrame:
        if len(self._stack) <= 0:
            return None
        element = self._stack.pop()
        self._update_method_ids()
        return element

    def peek(self) -> ComputeFrame:
        if len(self._stack) <= 0:
            return None
        return self._stack[-1]

    def __len__(self):
        return len(self._stack)

    def has_method_id(self, method_id):
        return method_id in self.method_ids

    def __getitem__(self, index):
        if -len(self._stack) <= index < len(self._stack):
            return self._stack[index]
        return None

    def __iter__(self):
        for row in self._stack:
            yield row
