#!/usr/bin/env python3

import numpy as np

from lian.config import config
from lian.config.constants import (
    ANALYSIS_PHASE_ID,
    LIAN_INTERNAL,
    LIAN_SYMBOL_KIND,
    SFG_EDGE_KIND,
    SFG_NODE_KIND,
    STATE_TYPE_KIND,
    SYMBOL_OR_STATE,
)
from lian.util import util
from lian.util.loader import Loader
from lian.core.resolver import Resolver
from lian.common_structs import (
    AccessPoint,
    CallGraph,
    ComputeFrame,
    ComputeFrameStack,
    MethodSummaryTemplate,
    SFGEdge,
    SFGNode,
    State,
    StateDefNode,
    StateFlowGraph,
    StmtStatus,
    Symbol,
    SymbolDefNode,
    SymbolStateSpace,
)


class StmtStatesBase:
    _STATE_ANALYSIS_HANDLER_NAMES = {
        "comment_stmt": "regular_stmt_state",
        "package_stmt": "regular_stmt_state",
        "echo_stmt": "regular_stmt_state",
        "exit_stmt": "regular_stmt_state",
        "return_stmt": "regular_stmt_state",
        "yield_stmt": "regular_stmt_state",
        "sync_stmt": "regular_stmt_state",
        "label_stmt": "regular_stmt_state",
        "throw_stmt": "regular_stmt_state",
        "try_stmt": "regular_stmt_state",
        "catch_stmt": "regular_stmt_state",
        "asm_stmt": "regular_stmt_state",
        "assert_stmt": "regular_stmt_state",
        "pass_stmt": "regular_stmt_state",
        "with_stmt": "regular_stmt_state",
        "await_stmt": "await_stmt_state",
        "catch_clause": "regular_stmt_state",
        "unsafe_block": "regular_stmt_state",

        "if_stmt": "control_flow_stmt_state",
        "dowhile_stmt": "control_flow_stmt_state",
        "while_stmt": "control_flow_stmt_state",
        "for_stmt": "control_flow_stmt_state",
        "switch_stmt": "control_flow_stmt_state",
        "case_stmt": "control_flow_stmt_state",
        "default_stmt": "control_flow_stmt_state",
        "switch_type_stmt": "control_flow_stmt_state",
        "break_stmt": "regular_stmt_state",
        "continue_stmt": "regular_stmt_state",
        "goto_stmt": "control_flow_stmt_state",
        "block": "control_flow_stmt_state",
        "block_start": "regular_stmt_state",

        "forin_stmt": "forin_stmt_state",
        "for_value_stmt": "forin_stmt_state",

        "import_stmt": "import_stmt_state",
        "from_import_stmt": "from_import_stmt_state",
        "export_stmt": "export_stmt_state",
        "export_from_stmt": "export_from_stmt_state",
        "require_stmt": "require_stmt_state",

        "assign_stmt": "assign_stmt_state",
        "call_stmt": "call_stmt_state",
        "object_call_stmt": "object_call_state",
        "global_stmt": "global_stmt_state",
        "nonlocal_stmt": "nonlocal_stmt_state",
        "type_cast_stmt": "type_cast_stmt_state",
        "type_alias_decl": "type_alias_decl_state",
        "phi_stmt": "phi_stmt_state",

        "namespace_decl": "namespace_decl_stmt_state",
        "class_decl": "class_decl_stmt_state",
        "record_decl": "class_decl_stmt_state",
        "interface_decl": "class_decl_stmt_state",
        "enum_decl": "class_decl_stmt_state",
        "struct_decl": "class_decl_stmt_state",
        "trait_decl": "class_decl_stmt_state",
        "union_decl": "class_decl_stmt_state",
        "implement_decl": "class_decl_stmt_state",
        "enum_constants": "regular_stmt_state",
        "annotation_type_decl": "regular_stmt_state",
        "annotation_type_elements_decl": "regular_stmt_state",

        "parameter_decl": "parameter_decl_stmt_state",
        "variable_decl": "variable_decl_stmt_state",
        "method_decl": "method_decl_stmt_state",

        "new_array": "new_array_stmt_state",
        "new_object": "new_object_stmt_state",
        "new_record": "new_record_stmt_state",
        "new_set": "new_set_stmt_state",
        "new_struct": "new_object_stmt_state",

        "addr_of": "addr_of_stmt_state",
        "mem_read": "mem_read_stmt_state",
        "mem_write": "mem_write_stmt_state",
        "array_write": "common_element_write_stmt_state",
        "array_read": "common_element_read_stmt_state",
        "array_insert": "array_insert_stmt_state",
        "array_append": "array_append_stmt_state",
        "array_extend": "array_extend_stmt_state",
        "record_extend": "record_extend_stmt_state",
        "record_write": "field_write_stmt_state",
        "field_write": "field_write_stmt_state",
        "field_read": "field_read_stmt_state",
        "field_addr": "field_addr_stmt_state",
        "slice_write": "slice_write_stmt_state",
        "slice_read": "slice_read_stmt_state",
        "del_stmt": "del_stmt_state",
        "unset_stmt": "unset_stmt_state",
    }
    _STATE_ANALYSIS_HANDLERS = None

    @classmethod
    def _build_state_analysis_handlers(cls):
        table = {op: getattr(cls, name) for op, name in cls._STATE_ANALYSIS_HANDLER_NAMES.items()}
        cls._STATE_ANALYSIS_HANDLERS = table
        return table

    def __init__(
        self, analysis_phase_id, event_manager, loader: Loader, resolver: Resolver,
        compute_frame: ComputeFrame, call_graph: CallGraph, analyzed_method_list=None, complete_graph=False
    ):
        self.event_manager = event_manager
        self.loader:Loader = loader
        self.resolver: Resolver = resolver
        self.frame: ComputeFrame = compute_frame
        self.frame_stack: ComputeFrameStack = compute_frame.frame_stack
        self.call_graph = call_graph
        self.analyzed_method_list = [] if analyzed_method_list is None else analyzed_method_list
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

    def run(self, stmt_id, stmt, status: StmtStatus, in_states, used_symbol_id_to_indexes):
        self.used_symbol_id_to_indexes = used_symbol_id_to_indexes
        cls = type(self)
        handlers = cls.__dict__.get("_STATE_ANALYSIS_HANDLERS")
        if handlers is None:
            handlers = cls._build_state_analysis_handlers()
        handler = handlers.get(stmt.operation)
        if handler is None:
            result = self.regular_stmt_state(stmt_id, stmt, status, in_states)
        else:
            result = handler(self, stmt_id, stmt, status, in_states)
        self.used_symbol_id_to_indexes = {}
        return result

    def _copy_access_path(self, access_path):
        if not access_path:
            return []
        return [
            AccessPoint(kind=p.kind, key=p.key, state_id=p.state_id)
            for p in access_path
        ]

    def copy_and_extend_access_path(self, original_access_path, access_point):
        new_path: list = original_access_path.copy()
        if len(new_path) < config.MAX_ACCESS_PATH_LEN:
            new_path.append(access_point)
        return new_path

    def _cap_tangping_elements(self, elements):
        return self.frame.symbol_state_space.cap_state_indexes(
            elements, config.MAX_TANGPING_ELEMENTS, dedup_state_id=True
        )

    def _find_subsuming_state_index(self, grp):
        space = self.frame.symbol_state_space
        raw_space = space.space
        space_len = len(raw_space)

        def _get(idx):
            return raw_space[idx] if (type(idx) is int and 0 <= idx < space_len) else space[idx]

        best_idx = max(
            grp,
            key=lambda i: (
                int((st := _get(i)).tangping_flag),
                len(st.fields),
                len(st.array),
                len(st.tangping_elements),
                i,
            ),
        )
        best = _get(best_idx)
        if not isinstance(best, State):
            return -1
        if len(best.tangping_elements) > config.MAX_TANGPING_ELEMENTS:
            return -1
        for slot in (*best.fields.values(), *best.array):
            if len(slot) <= 1:
                continue
            if len(slot) > config.MAX_FIELD_STATES:
                return -1
            seen_sids = set()
            for item_idx in slot:
                inner = _get(item_idx)
                if isinstance(inner, State) and inner.state_id != -1:
                    if inner.state_id in seen_sids:
                        return -1
                    seen_sids.add(inner.state_id)
        def _is_subset(sub, sup):
            if not sub:
                return True
            if isinstance(sub, set):
                return sub.issubset(sup)
            return all(x in sup for x in sub)

        for idx in grp:
            if idx == best_idx:
                continue
            other = _get(idx)
            if (
                not isinstance(other, State)
                or (other.state_type == STATE_TYPE_KIND.ANYTHING and best.state_type != STATE_TYPE_KIND.ANYTHING)
                or (other.tangping_flag and not best.tangping_flag)
                or not _is_subset(other.tangping_elements, best.tangping_elements)
                or len(other.array) > len(best.array)
                or any(arr_set and not _is_subset(arr_set, best.array[i]) for i, arr_set in enumerate(other.array))
                or any(fset and (k not in best.fields or not _is_subset(fset, best.fields[k])) for k, fset in other.fields.items())
            ):
                return -1
        return best_idx

    def widen_state_indexes(
        self, state_indexes, limit: int, stmt_id, stmt, status: StmtStatus, memo=None, _worklist=None, _slot_key=None
    ):
        """Semantically widen oversized state sets by scalar value while preserving field/array refs."""
        if not state_indexes:
            return set()
        if limit <= 0 or len(state_indexes) <= limit:
            if any(isinstance(x, np.integer) for x in state_indexes):
                return {int(x) if isinstance(x, np.integer) else x for x in state_indexes}
            return state_indexes

        space = self.frame.symbol_state_space
        raw_space = space.space
        space_len = len(raw_space)
        passthrough = set()
        groups = {}
        for raw_idx in state_indexes:
            if type(raw_idx) is int:
                idx = raw_idx
                state = raw_space[idx] if 0 <= idx < space_len else None
            elif isinstance(raw_idx, np.integer):
                idx = int(raw_idx)
                state = raw_space[idx] if 0 <= idx < space_len else None
            else:
                idx = raw_idx
                state = None
            if not isinstance(state, State) or state.data_type in (
                LIAN_INTERNAL.METHOD_DECL, LIAN_INTERNAL.CLASS_DECL
            ):
                passthrough.add(idx)
                continue
            val = state.value
            try:
                hash(val)
                val_key = val
            except TypeError:
                val_key = repr(val)
            gkey = (state.state_type, state.data_type, val_key)
            grp = groups.get(gkey)
            if grp is None:
                groups[gkey] = [idx]
            else:
                grp.append(idx)

        fused = set()
        if memo is None:
            memo = {}
        for gkey, grp in groups.items():
            if len(grp) == 1:
                fused.add(grp[0])
            else:
                wg_key = ("widen_group", _slot_key, gkey)
                if wg_key in memo:
                    fused_idx, merged_inputs = memo[wg_key]
                    if all(idx in merged_inputs or idx == fused_idx for idx in grp):
                        fused.add(fused_idx)
                    else:
                        fused.update(
                            self.fuse_states_to_one_state(
                                set(grp), stmt_id, stmt, status, _memo=memo, _worklist=_worklist, _memo_key=wg_key
                            )
                        )
                elif (subsuming := self._find_subsuming_state_index(grp)) != -1:
                    memo[wg_key] = (subsuming, set(grp))
                    fused.add(subsuming)
                else:
                    fused.update(
                        self.fuse_states_to_one_state(
                            set(grp), stmt_id, stmt, status, _memo=memo, _worklist=_worklist, _memo_key=wg_key
                        )
                    )

        if len(passthrough) + len(fused) > limit and len(fused) > 1:
            is_flat_leaves = all(
                0 <= i < space_len
                and isinstance((st := space[i]), State)
                and not st.fields
                and not st.array
                and not st.tangping_elements
                and not st.tangping_flag
                for i in fused
            )
            if is_flat_leaves:
                any_idx = next(
                    (i for i in fused if space[i].state_type == STATE_TYPE_KIND.ANYTHING),
                    -1,
                )
                if any_idx != -1:
                    fused = {any_idx}
                else:
                    dts = {space[i].data_type for i in fused}
                    common_dt = next(iter(dts)) if len(dts) == 1 else ""
                    widened_idx = space.add(
                        State(
                            stmt_id=stmt_id,
                            data_type=common_dt,
                            state_type=STATE_TYPE_KIND.ANYTHING,
                        )
                    )
                    if self.sfg:
                        widened_node = self.make_state_sfg_node(widened_idx)
                        edge = self.make_stmt_sfg_edge(
                            stmt_id,
                            SFG_EDGE_KIND.STATE_COPY,
                            name=stmt.operation if stmt is not None else "",
                        )
                        for src_idx in fused:
                            self.sfg.add_edge(self.make_state_sfg_node(src_idx), widened_node, edge)
                    fused = {widened_idx}
            else:
                wt_key = ("widen_top", _slot_key)
                fused = self.fuse_states_to_one_state(
                    fused, stmt_id, stmt, status, _memo=memo, _worklist=_worklist, _memo_key=wt_key
                )

        if len(passthrough) > limit:
            passthrough = space.cap_state_indexes(passthrough, limit)

        return passthrough | fused

    def _dedup_state_indexes_by_state_id(self, state_indexes, stmt_id, stmt, status: StmtStatus, memo=None, _worklist=None, _slot_key=None):
        if not state_indexes:
            return set()
        space = self.frame.symbol_state_space
        if len(state_indexes) == 1:
            return space.cap_state_indexes(state_indexes, config.MAX_FIELD_STATES)

        raw_space = space.space
        space_len = len(raw_space)
        groups = {}
        result = set()
        has_dup = False
        for raw_idx in state_indexes:
            if type(raw_idx) is int:
                idx = raw_idx
                state = raw_space[idx] if 0 <= idx < space_len else None
            elif isinstance(raw_idx, np.integer):
                idx = int(raw_idx)
                state = raw_space[idx] if 0 <= idx < space_len else None
            else:
                idx = raw_idx
                state = None
            if isinstance(state, State) and state.state_id != -1:
                grp = groups.get(state.state_id)
                if grp is None:
                    groups[state.state_id] = [idx]
                else:
                    grp.append(idx)
                    has_dup = True
            else:
                result.add(idx)

        if not has_dup:
            return self.widen_state_indexes(
                state_indexes, config.MAX_FIELD_STATES, stmt_id, stmt, status, memo=memo, _worklist=_worklist, _slot_key=_slot_key
            )

        if memo is None:
            memo = {}
        for sid, grp in groups.items():
            if len(grp) == 1:
                result.add(grp[0])
            elif sid in memo:
                fused_idx, merged_inputs = memo[sid]
                if all(idx in merged_inputs or idx == fused_idx for idx in grp):
                    result.add(fused_idx)
                else:
                    result.update(self.fuse_states_to_one_state(set(grp), stmt_id, stmt, status, _memo=memo, _worklist=_worklist))
            elif (subsuming := self._find_subsuming_state_index(grp)) != -1:
                memo[sid] = (subsuming, set(grp))
                result.add(subsuming)
            else:
                result.update(self.fuse_states_to_one_state(set(grp), stmt_id, stmt, status, _memo=memo, _worklist=_worklist))

        return self.widen_state_indexes(
            result, config.MAX_FIELD_STATES, stmt_id, stmt, status, memo=memo, _worklist=_worklist, _slot_key=_slot_key
        )

    def make_state_tangping(self, new_state):
        new_state.tangping_flag = True
        for each_array in new_state.array:
            new_state.tangping_elements.update(each_array)
        for each_field in new_state.fields.values():
            new_state.tangping_elements.update(each_field)
        new_state.array = []
        new_state.fields = {}
        new_state.tangping_elements = self._cap_tangping_elements(new_state.tangping_elements)

    def make_state_index_tangping_and_ensure_not_empty(self, new_state_index, status, stmt_id, stmt):
        new_state = self.frame.symbol_state_space[new_state_index]
        if not isinstance(new_state, State):
            return

        self.make_state_tangping(new_state)
        if new_state.tangping_elements:
            return
        tmp_state_index = self.create_state_and_add_space(
            status=status,
            stmt_id=stmt_id,
            source_symbol_id=new_state.source_symbol_id,
            data_type=new_state.data_type,
            source_state_id=new_state.source_state_id,
        )
        new_state.tangping_elements.add(tmp_state_index)
        if self.sfg:
            self.sfg.add_edge(
                self.make_state_sfg_node(new_state_index),
                self.make_state_sfg_node(tmp_state_index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.STATE_INCLUSION, name=stmt.operation)
            )

    def make_symbol_sfg_node(self, node_index):
        node = self.frame.symbol_state_space[node_index]
        if isinstance(node, Symbol):
            return SFGNode(
                node_type=SFG_NODE_KIND.SYMBOL,
                def_stmt_id=node.stmt_id,
                index=node_index,
                node_id=node.symbol_id,
                context=self.context,
                name=node.name,
            )
        return None

    def make_used_symbol_sfg_node(self, node_index):
        node = self.frame.symbol_state_space[node_index]
        if isinstance(node, Symbol):
            symbol_id = node.symbol_id
            if node.symbol_id not in self.used_symbol_id_to_indexes:
                return SFGNode(
                    node_type=SFG_NODE_KIND.SYMBOL,
                    def_stmt_id=node.stmt_id,
                    index=node_index,
                    node_id=node.symbol_id,
                    context=self.context,
                    name=node.name,
                )
            result = []
            for real_index in self.used_symbol_id_to_indexes[symbol_id]:
                result.append(self.make_symbol_sfg_node(real_index))
            return result
        return None

    def make_state_sfg_node(self, node_index):
        node = self.frame.symbol_state_space[node_index]
        if isinstance(node, State):
            return SFGNode(
                node_type=SFG_NODE_KIND.STATE,
                def_stmt_id=node.stmt_id,
                index=node_index,
                node_id=node.state_id,
                context=self.context,
                access_path=node.access_path,
            )
        return None

    def make_state_sfg_node_with_no_context(self, node_index):
        node = self.frame.symbol_state_space[node_index]
        if isinstance(node, State):
            return SFGNode(
                node_type=SFG_NODE_KIND.STATE,
                def_stmt_id=node.stmt_id,
                index=node_index,
                node_id=node.state_id,
                access_path=node.access_path,
            )
        return None

    def make_stmt_sfg_edge(self, stmt_id, edge_type=SFG_EDGE_KIND.SYMBOL_FLOW, round=-1, name=""):
        return SFGEdge(edge_type=edge_type, stmt_id=stmt_id, round=round, name=name)

    _NON_DECL_PRIMITIVE_DATA_TYPES = frozenset({
        LIAN_INTERNAL.INT, LIAN_INTERNAL.FLOAT, LIAN_INTERNAL.STRING,
        LIAN_INTERNAL.BOOL, LIAN_INTERNAL.NULL, LIAN_INTERNAL.UNDEFINED,
        LIAN_INTERNAL.ARRAY, LIAN_INTERNAL.RECORD, LIAN_INTERNAL.SET,
        LIAN_INTERNAL.TUPLE, LIAN_INTERNAL.POINTER,
        "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "f32", "f64",
    })

    def is_state_a_class_decl(self, state):
        if state.data_type == LIAN_INTERNAL.CLASS_DECL:
            return True
        if state.data_type in self._NON_DECL_PRIMITIVE_DATA_TYPES:
            return False
        val = state.value
        if isinstance(val, str) and val.lstrip("-").isdigit():
            val = int(val)
        if self.loader.is_class_decl(val):
            return True
        return False

    def _resolve_namespace_member_states(self, stmt_id, status, receiver_state, field_name):
        if receiver_state.data_type != LIAN_INTERNAL.NAMESPACE_DECL or not field_name:
            return set()
        ns_ids = []
        if isinstance(receiver_state.value, int) and receiver_state.value > 0:
            ns_ids.append(receiver_state.value)
        ns_name = receiver_state.access_path[-1].key if receiver_state.access_path else ""
        matched_nodes = []
        seen_sym_ids = set()

        def _collect_from_ns(nid):
            pairs = self.loader.get_edges_and_nodes_with_edge_attrs_in_import_graph(
                nid, {"real_name": field_name}
            )
            for pair in pairs:
                for node in (pair.node or ()):
                    if (
                        node.symbol_id > 0
                        and node.symbol_type != LIAN_SYMBOL_KIND.UNKNOWN_KIND
                        and node.symbol_id not in seen_sym_ids
                    ):
                        seen_sym_ids.add(node.symbol_id)
                        matched_nodes.append(node)

        for nid in ns_ids:
            _collect_from_ns(nid)

        # C++ namespaces may be split across .hpp and .cpp units.
        if not matched_nodes and ns_name:
            ns_cache = getattr(self.loader, "_ns_name_to_ids_cache", None)
            if ns_cache is None:
                ns_cache = {}
                ig_loader = getattr(self.loader, "_import_graph_loader", None)
                if ig_loader is not None:
                    ig_loader._ensure_restored()
                    for node in getattr(ig_loader, "import_graph_nodes", ()):
                        if node.symbol_type == LIAN_SYMBOL_KIND.NAMESPACE_KIND and node.symbol_name:
                            ns_cache.setdefault(node.symbol_name, []).append(node.symbol_id)
                self.loader._ns_name_to_ids_cache = ns_cache
            for sib_id in ns_cache.get(ns_name, ()):
                if sib_id not in ns_ids:
                    _collect_from_ns(sib_id)

        result = set()
        for node in matched_nodes:
            if node.symbol_type == LIAN_SYMBOL_KIND.METHOD_KIND:
                data_type = LIAN_INTERNAL.METHOD_DECL
            elif node.symbol_type == LIAN_SYMBOL_KIND.CLASS_KIND:
                data_type = LIAN_INTERNAL.CLASS_DECL
            elif node.symbol_type == LIAN_SYMBOL_KIND.NAMESPACE_KIND:
                data_type = LIAN_INTERNAL.NAMESPACE_DECL
            elif node.symbol_type == LIAN_SYMBOL_KIND.VARIABLE_DECL:
                data_type = LIAN_INTERNAL.VARIABLE_DECL
            else:
                continue
            state_index = self.create_state_and_add_space(
                status,
                stmt_id=stmt_id,
                source_symbol_id=node.symbol_id,
                source_state_id=receiver_state.source_state_id,
                data_type=data_type,
                value=node.symbol_id,
                access_path=self.copy_and_extend_access_path(
                    receiver_state.access_path,
                    AccessPoint(key=node.symbol_name),
                ),
            )
            self.update_access_path_state_id(state_index)
            result.add(state_index)
        return result

    def is_state_a_unit(self, state):
        if state.data_type == LIAN_INTERNAL.UNIT:
            return True

    def is_state_a_method_decl(self, state):
        if state.data_type == LIAN_INTERNAL.METHOD_DECL:
            return True
        if state.data_type in self._NON_DECL_PRIMITIVE_DATA_TYPES:
            return False
        val = state.value
        if isinstance(val, str) and val.lstrip("-").isdigit():
            val = int(val)
        if self.loader is not None and self.loader.is_method_decl(val):
            return True
        return False

    def _filter_tangping_elements_for_field(self, tangping_elements, field_name, field_state_type):
        if len(field_name) > 0 and field_state_type != STATE_TYPE_KIND.ANYTHING:
            filtered = set()
            for elem_idx in tangping_elements:
                elem_state = self.frame.symbol_state_space[elem_idx]
                if isinstance(elem_state, State) and self.is_state_a_method_decl(elem_state):
                    m_id = util.str_to_int(elem_state.value)
                    m_name = (
                        self.loader.convert_method_id_to_method_name(m_id)
                        if (m_id and self.loader is not None)
                        else ""
                    )
                    if m_name:
                        if m_name == field_name:
                            filtered.add(elem_idx)
                    else:
                        filtered.add(elem_idx)
                else:
                    filtered.add(elem_idx)
            return filtered
        return tangping_elements

    def node_is_state(self, node):
        if isinstance(node, SFGNode) and node.node_type == SFG_NODE_KIND.STATE:
            return True
        return False

    def is_first_round(self, stmt_id):
        return self.frame.stmt_counters[stmt_id] == 0

    def create_state_and_add_space(
        self, status: StmtStatus, stmt_id, source_symbol_id=-1, source_state_id=-1, value="", data_type="",
        state_type=STATE_TYPE_KIND.REGULAR, access_path=None, overwritten_flag=False, parent_state=None, parent_state_index = -1,args = None, edge_name = None
    ):
        item = State(
            stmt_id=stmt_id,
            value=value,
            source_symbol_id=source_symbol_id,
            source_state_id=source_state_id,
            data_type=data_type if type(data_type) is str else str(data_type),
            state_type=state_type,
            access_path=[] if access_path is None else access_path,
            fields={},
            array=[]
        )

        space = self.frame.symbol_state_space
        space_list = space.space
        index = len(space_list)
        space_list.append(item)
        sid = item.state_id
        space.state_index_to_id[index] = sid
        state_def_node = StateDefNode(index=index, state_id=sid, stmt_id=stmt_id)
        defined_states = self.frame.defined_states
        bucket = defined_states.get(sid)
        if bucket is None:
            defined_states[sid] = {state_def_node}
        else:
            bucket.add(state_def_node)
        if self.sfg:
            if parent_state:
                self.sfg.add_edge(
                    SFGNode(
                        node_type=SFG_NODE_KIND.STATE,
                        def_stmt_id=parent_state.stmt_id,
                        index=parent_state_index,
                        node_id=parent_state.state_id,
                        # context=self.context,
                        access_path=parent_state.access_path,
                    ),
                    SFGNode(
                        node_type=SFG_NODE_KIND.STATE,
                        def_stmt_id=item.stmt_id,
                        index=index,
                        node_id=item.state_id,
                        # context=self.context,
                        access_path=item.access_path,
                    ),
                    SFGEdge(
                        edge_type=SFG_EDGE_KIND.STATE_INCLUSION,
                        stmt_id=stmt_id
                    )
                )
            if args:
                positional_args = args.positional_args
                for pos_arg in positional_args:
                    for arg in pos_arg:
                        arg_state = self.frame.symbol_state_space[arg.index_in_space]
                        if not isinstance(arg_state, State):
                            continue
                        self.sfg.add_edge(
                            SFGNode(
                                node_type=SFG_NODE_KIND.STATE,
                                def_stmt_id=arg_state.stmt_id,
                                index=arg.index_in_space,
                                node_id=arg.state_id,
                                # context=self.context,
                                access_path=arg_state.access_path,
                            ),
                            SFGNode(
                                node_type=SFG_NODE_KIND.STATE,
                                def_stmt_id=item.stmt_id,
                                index=index,
                                node_id=item.state_id,
                                # context=self.context,
                                access_path=item.access_path,
                            ),
                            SFGEdge(
                                edge_type=SFG_EDGE_KIND.STATE_INCLUSION,
                                stmt_id=stmt_id,
                                name=edge_name,
                            )
                        )
        # if state_def_node not in self.frame.all_state_defs:
        #     self.frame.state_bit_vector_manager.add_bit_id(state_def_node)
        #     self.frame.all_state_defs.add(state_def_node)
        # status.defined_states.add(index)

        # 如果新建的state是基于我们在generate_external_state里手动给的state，说明该symbol也被我们define了，需添加到define集合中
        # if overwritten_flag and source_state_id in self.frame.initial_state_to_external_symbol:
        #     symbol_id = self.frame.initial_state_to_external_symbol[source_state_id]
        #     if symbol_id != self.frame.method_def_use_summary.this_symbol_id:
        #         self.frame.method_def_use_summary.defined_external_symbol_ids.add(symbol_id)
        return index

    def create_copy_of_state_and_add_space(
        self, status: StmtStatus, stmt_id, state_index, stmt, array_override=None,
        copy_containers: bool = True, copy_fields: bool = True,
    ):
        state = self.frame.symbol_state_space[state_index]
        if not isinstance(state, State):
            return -1
        new_state = state.copy(
            stmt_id,
            array_override=array_override,
            copy_containers=copy_containers,
            copy_fields=copy_fields,
        )
        index = self.frame.symbol_state_space.add(new_state)
        state_id = state.state_id
        if state_id != -1:
            state_def_node = StateDefNode(index=index, state_id=state_id, stmt_id=stmt_id)
            util.add_to_dict_with_default_set(
                self.frame.defined_states,
                state_id,
                state_def_node
            )
            if state_def_node not in self.frame.all_state_defs:
                if config.DEBUG_FLAG:
                    self.frame.state_bit_vector_manager.add_bit_id(state_def_node)
                self.frame.all_state_defs.add(state_def_node)

        if self.sfg:
            self.sfg.add_edge(
                self.make_state_sfg_node(state_index),
                self.make_state_sfg_node(index),
                self.make_stmt_sfg_edge(stmt_id, SFG_EDGE_KIND.STATE_COPY, name=stmt.operation if stmt is not None else "")
            )

        status.defined_states.discard(state_index)
        status.defined_states.add(index)
        return index

    def create_unsolved_state_and_update_symbol(
        self, status, stmt_id, receiver_symbol, data_type="", state_type=STATE_TYPE_KIND.UNSOLVED
    ):
        if isinstance(receiver_symbol, Symbol):
            index = self.create_state_and_add_space(
                status, stmt_id, receiver_symbol.symbol_id, data_type=data_type, state_type=state_type
            )
            receiver_symbol.states.add(index)
        else:
            index = self.create_state_and_add_space(
                status, stmt_id, stmt_id, data_type=data_type, state_type=state_type
            )

        return index

    def read_used_states(self, index, in_states):
        target = self.frame.symbol_state_space[index]
        if isinstance(target, Symbol):
            return in_states.get(target.symbol_id, set())
        if isinstance(target, State):
            return {index}
        return set()

    def find_defined_symbol_index_in_status(self, status: StmtStatus, symbol_id: int):
        candidate_indexes = [status.defined_symbol, *status.implicitly_defined_symbols]
        for symbol_index in candidate_indexes:
            symbol = self.frame.symbol_state_space[symbol_index]
            if isinstance(symbol, Symbol) and symbol.symbol_id == symbol_id:
                return symbol_index
        return -1

    def obtain_states(self, index):
        s = self.frame.symbol_state_space[index]
        if isinstance(s, State):
            return {index}
        elif isinstance(s, Symbol):
            return s.states
        return set()

    def resolve_latest_arg_state_index(
        self,
        stmt_id,
        status: StmtStatus,
        old_arg_state_index,
        old_to_latest_old_arg_state,
        available_state_indexes_cache=None,
    ):
        available_state_indexes = None
        available_defined_states = None
        unchanged_state_indexes = None
        required_state_indexes = None
        if available_state_indexes_cache is not None:
            available_state_indexes = available_state_indexes_cache.get(
                "available_state_indexes"
            )
            if available_state_indexes is None:
                available_defined_states = self.frame.state_bit_vector_manager.explain(
                    status.in_state_bits
                )
                available_state_indexes = (
                    self.resolver._index_available_state_definitions(
                        self.frame, available_defined_states
                    )
                )
                available_state_indexes_cache["available_state_indexes"] = (
                    available_state_indexes
                )
            unchanged_state_indexes = available_state_indexes_cache.setdefault(
                "unchanged_state_indexes", set()
            )
            required_state_indexes = available_state_indexes_cache.setdefault(
                "required_state_indexes", set()
            )
        else:
            available_defined_states = self.frame.state_bit_vector_manager.explain(
                status.in_state_bits
            )

        latest_old_arg_indexes = self.resolver.retrieve_latest_states(
            self.frame,
            stmt_id,
            self.frame.symbol_state_space,
            {old_arg_state_index},
            available_defined_states,
            old_to_latest_old_arg_state,
            available_state_indexes=available_state_indexes,
            unchanged_state_indexes=unchanged_state_indexes,
            required_state_indexes=required_state_indexes,
        )
        if not latest_old_arg_indexes:
            return -1
        return next(iter(latest_old_arg_indexes))

    def copy_on_write_arg_state(
        self,
        stmt_id,
        stmt,
        status: StmtStatus,
        old_arg_state_index,
        old_to_new_arg_state,
        old_to_latest_old_arg_state,
        available_state_indexes_cache=None,
        pre_resolved_latest_index=-1,
    ):
        if old_arg_state_index in old_to_new_arg_state:
            return old_to_new_arg_state[old_arg_state_index]

        latest_old_arg_index = (
            pre_resolved_latest_index
            if pre_resolved_latest_index >= 0
            else self.resolve_latest_arg_state_index(
                stmt_id,
                status,
                old_arg_state_index,
                old_to_latest_old_arg_state,
                available_state_indexes_cache,
            )
        )
        if latest_old_arg_index == -1:
            return -1
        new_arg_state_index = self.create_copy_of_state_and_add_space(status, stmt_id, latest_old_arg_index, stmt)
        old_to_new_arg_state[old_arg_state_index] = new_arg_state_index
        status.defined_states.add(new_arg_state_index)
        return new_arg_state_index

    def adjust_indexes(self, callee_space: SymbolStateSpace, callee_summary: MethodSummaryTemplate, index_set: set[int]):
        result_indexes = set()
        for index in index_set:
            new_index = callee_summary.raw_to_new_index.get(index, index)
            if new_index == -1:
                continue
            if self.analysis_phase_id != ANALYSIS_PHASE_ID.PRELIM_SEMANTICS:
                result_indexes.add(new_index)
                continue
            if new_index not in callee_space.old_index_to_new_index:
                continue
            index_in_appended_space = callee_space.old_index_to_new_index[new_index]
            result_indexes.add(index_in_appended_space)
        return result_indexes

    def extract_callee_param_last_states(self, mapping, callee_summary: MethodSummaryTemplate, callee_space: SymbolStateSpace):
        last_state_indexes = set()
        parameter_symbol_id = mapping.parameter_symbol_id
        parameter_symbols = callee_summary.parameter_symbols
        parameter_last_states = parameter_symbols.get(parameter_symbol_id, set())

        adjusted_indexes = self.adjust_indexes(callee_space, callee_summary, parameter_last_states)
        for index_in_appended_space in adjusted_indexes:
            each_parameter_last_state = self.frame.symbol_state_space[index_in_appended_space]
            if not (each_parameter_last_state and isinstance(each_parameter_last_state, State)):
                continue

            if mapping.parameter_type == LIAN_INTERNAL.PARAMETER_DECL:
                last_state_indexes.add(index_in_appended_space)

            elif mapping.parameter_type == LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER:
                parameter_access_path = mapping.parameter_access_path
                parameter_index_in_array = parameter_access_path.key
                if hasattr(each_parameter_last_state, "array") and \
                   len(each_parameter_last_state.array) > int(parameter_index_in_array):
                    states_at_pos = each_parameter_last_state.array[int(parameter_index_in_array)]
                    for idx in states_at_pos:
                        last_state_indexes.add(idx)

            elif mapping.parameter_type == LIAN_INTERNAL.PACKED_NAMED_PARAMETER:
                parameter_access_path = mapping.parameter_access_path
                parameter_field_name = parameter_access_path.key
                if hasattr(each_parameter_last_state, "fields"):
                    states_in_field = each_parameter_last_state.fields.get(parameter_field_name, set())
                    for idx in states_in_field:
                        last_state_indexes.add(idx)

        return last_state_indexes

    def unset_key_state_flag(self, symbol_id, state_index, stmt_id=-1):
        key_state = self.frame.symbol_state_space[state_index]
        if not (key_state and isinstance(key_state, State)):
            return

        if key_state.symbol_or_state == SYMBOL_OR_STATE.EXTERNAL_KEY_STATE:
            key_state.symbol_or_state = SYMBOL_OR_STATE.STATE
            key_dynamic_content = self.frame.method_summary_template.key_dynamic_content
            if symbol_id in key_dynamic_content:
                values = key_dynamic_content[symbol_id]
                values.discard(state_index)

        if stmt_id > 0:
            self.frame.method_summary_template.dynamic_call_stmts.discard(stmt_id)

    def tag_key_state_flag(self, stmt_id, symbol_id, state_index):
        key_state = self.frame.symbol_state_space[state_index]
        if not (key_state and isinstance(key_state, State)):
            return

        key_state.symbol_or_state = SYMBOL_OR_STATE.EXTERNAL_KEY_STATE
        key_dynamic_content = self.frame.method_summary_template.key_dynamic_content
        util.add_to_dict_with_default_set(
            key_dynamic_content, symbol_id, state_index
        )
        self.frame.method_summary_template.dynamic_call_stmts.add(stmt_id)

    def update_access_path_state_id(self, state_index):
        state = self.frame.symbol_state_space[state_index]
        if not isinstance(state, State):
            return
        if len(state.access_path) == 0:
            return
        last_point = state.access_path[-1]
        state.access_path[-1] = AccessPoint(
            kind=last_point.kind,
            key=last_point.key,
            state_id=state.state_id,
        )

    def is_abstract_method(self, callee_method_ids):
        for stmt_id in callee_method_ids:
            stmt = self.loader.get_stmt_gir(stmt_id)
            if stmt is not None and isinstance(stmt.attrs, str) and 'abstract' in stmt.attrs:
                return True
        return False
