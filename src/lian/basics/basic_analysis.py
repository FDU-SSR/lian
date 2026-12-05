#!/usr/bin/env python3
from collections import deque
import pprint
import sys
import traceback

from lian.common_structs.state_space import (
    configure_state_id_stride,
    get_global_state_id,
)
from lian.util import util
from lian.util.parallel import can_fork_parallel, partition_lpt, run_fork_workers
from lian.config import config
import lian.util.data_model as dm
from lian.config.constants import (
    EXPORT_NODE_TYPE,
    SYMBOL_DEPENDENCY_GRAPH_EDGE_KIND,
    LIAN_SYMBOL_KIND,
    LIAN_SYMBOL_KIND,
    EVENT_KIND,
    CALLEE_TYPE,
    BASIC_CALL_GRAPH_NODE_KIND
)
from lian.common_structs import (
    Symbol,
    State,
    ComputeFrame,
    ComputeFrameStack,
    SimpleWorkList,
    CallGraph,
    BasicCallGraph,
    BasicGraph,
    MethodDefUseSummary,
    MethodSummaryTemplate,
    MethodSummaryInstance,
    SimplyGroupedMethodTypes,
)
from lian.util.loader import Loader
from lian.util.gir_block import GIRBlockViewer
from lian.incremental.unit_level_incremental_checker import UnitLevelIncrementalChecker
from lian.core.resolver import Resolver
from lian.basics.scope_hierarchy import UnitScopeHierarchyAnalysis
from lian.basics.import_hierarchy import ImportHierarchy
from lian.basics.type_hierarchy import TypeHierarchy

from lian.basics.entry_points import EntryPointGenerator
from lian.basics.control_flow import ControlFlowAnalysis
from lian.basics.stmt_def_use_analysis import StmtDefUseAnalysis


_P1_SHARDED_LOADERS = (
    "_cfg_loader",
    "_stmt_status_p1_loader",
    "_symbol_state_space_p1_loader",
    "_defined_symbols_p1_loader",
    "_defined_states_p1_loader",
    "_used_symbols_loader",
)


def _p1_cfg_defuse_worker(state, worker_idx, num_workers, worker_units):
    p1, import_analysis = state
    configure_state_id_stride(get_global_state_id() + worker_idx, num_workers)
    id_assigner = p1.loader._unique_symbol_id_assigner_loader
    id_assigner.configure_worker_stride(worker_idx, num_workers)

    sharded_loaders = [getattr(p1.loader, name) for name in _P1_SHARDED_LOADERS]
    for loader_obj in sharded_loaders:
        loader_obj.begin_worker_shard(worker_idx, num_workers)

    p1.loader._method_id_to_method_decl_format_loader.method_id_to_method_decl_format = {}
    p1.loader._call_stmt_id_to_call_format_info_loader.call_stmt_id_to_call_format_info = {}
    p1.loader._method_internal_callees_loader.method_internal_callees_records = {}
    p1.loader._method_def_use_summary_loader.method_summary_records = {}
    p1.loader._external_symbol_id_collection_loader.method_id_to_external_symbol_id_collection = {}

    p1.basic_call_graph = BasicCallGraph()
    import_analysis.begin_delta_recording()

    for unit_id in worker_units:
        external_symbol_id_collection = {}
        all_unit_methods = p1.loader.convert_unit_id_to_method_ids(unit_id)
        p1.unit_symbol_decl_summary = p1.loader.get_unit_symbol_decl_summary(unit_id)
        for method_id in all_unit_methods:
            if p1.options.strict_parse_mode:
                external_symbol_id_collection = {}
                p1.analyze_method(method_id, import_analysis, external_symbol_id_collection, False)
                p1.loader.save_method_external_symbol_id_collection(method_id, external_symbol_id_collection)
            else:
                p1.analyze_method(method_id, import_analysis, external_symbol_id_collection, False)

    sharded_results = {
        name: loader_obj.finish_worker_shard()
        for name, loader_obj in zip(_P1_SHARDED_LOADERS, sharded_loaders)
    }
    return {
        "sharded_loaders": sharded_results,
        "method_decl_format": p1.loader._method_id_to_method_decl_format_loader.method_id_to_method_decl_format,
        "call_stmt_format": p1.loader._call_stmt_id_to_call_format_info_loader.call_stmt_id_to_call_format_info,
        "internal_callees": p1.loader._method_internal_callees_loader.method_internal_callees_records,
        "def_use_summary": p1.loader._method_def_use_summary_loader.method_summary_records,
        "external_symbols": p1.loader._external_symbol_id_collection_loader.method_id_to_external_symbol_id_collection,
        "call_graph_edges": list(p1.basic_call_graph.graph.edges(data="weight")),
        "import_deltas": import_analysis.finish_delta_recording(),
        "next_state_id": get_global_state_id(),
        "min_negative_id": id_assigner.finish_worker_stride(),
    }


class P1BasicSemanticAnalysis:
    def __init__(self, lian):
        self.lian = lian
        self.analysis_phases = []
        self.options = lian.options
        self.event_manager = lian.event_manager
        self.extern_system = lian.extern_system
        self.loader:Loader = lian.loader
        self.resolver: Resolver = lian.resolver
        self.entry_points = EntryPointGenerator(lian.options, lian.event_manager, lian.loader)
        self.basic_call_graph = BasicCallGraph()
        self.analyzed_method_ids = set()
        self.incremental_checker = None
        self.unit_symbol_decl_summary = None
        if self.options.incremental:
            self.incremental_checker = UnitLevelIncrementalChecker.unit_level_incremental_checker()

    def config(self):
        pass

    @profile
    def analyze_and_save_method_decl_format(self, method_id, method_decl_stmt, parameter_decl_block):
        unit_id = self.loader.convert_method_id_to_unit_id(method_id)
        parameters_info = []
        for each_parameter_stmt in parameter_decl_block.query_operation("parameter_decl"):
            parameters_info.append({
                "stmt_id": each_parameter_stmt.stmt_id,
                "name": each_parameter_stmt.name,
                "data_type": each_parameter_stmt.data_type
            })
        method_format = {
            "unit_id" : unit_id,
            "method_id" : method_id,
            "name": method_decl_stmt.name,
            "data_type": method_decl_stmt.data_type,
            "parameters": str(parameters_info)
        }
        self.loader.save_method_id_to_method_decl_format(method_id, method_format)

    def add_condition_prebody_stmt_ids(self, frame, stmt_ids):
        for stmt in frame.unit_gir:
            condition_prebody_id = getattr(stmt, "condition_prebody", None)
            if util.is_empty(condition_prebody_id):
                continue

            condition_prebody = frame.unit_gir.read_block(condition_prebody_id)
            if util.is_empty(condition_prebody):
                continue

            stmt_ids.update(condition_prebody.get_all_stmt_ids())

    @profile
    def analyze_method(self, method_id, import_analysis, external_symbol_id_collection, unit_is_analyzed = False):
        frame = ComputeFrame(method_id = method_id, loader = self.loader)
        method_decl_stmt, parameter_decls, method_body = self.loader.get_splitted_method_gir(method_id)
        frame.method_decl_stmt = method_decl_stmt

        parameter_decl_block = GIRBlockViewer(parameter_decls)
        method_body_block = GIRBlockViewer(method_body)
        frame.unit_gir = GIRBlockViewer.from_parts(parameter_decl_block, method_body_block)
        self.loader._method_gir_viewer_cache.put(method_id, frame.unit_gir)

        self.analyze_and_save_method_decl_format(method_id, method_decl_stmt, parameter_decl_block)

        if unit_is_analyzed:
            cfg = self.incremental_checker.fetch_cfg(method_id)
            if util.is_available(cfg):
                self.loader.save_method_cfg(method_id, cfg)
            else:
                cfg = ControlFlowAnalysis(self.loader, method_id, parameter_decl_block, method_body_block).analyze()
        else:
            cfg = ControlFlowAnalysis(self.loader, method_id, parameter_decl_block, method_body_block).analyze()
        all_cfg_nodes = set(cfg.nodes())
        self.add_condition_prebody_stmt_ids(frame, all_cfg_nodes)

        # Perform def-use analysis; This is flow-insensitive
        frame.stmt_def_use_analysis = StmtDefUseAnalysis(
            self.loader,
            self.resolver,
            self.basic_call_graph,
            compute_frame = frame,
            import_analysis=import_analysis,
            external_symbol_id_collection=external_symbol_id_collection,
            unit_symbol_decl_summary = self.unit_symbol_decl_summary
        )

        for stmt in frame.unit_gir:
            stmt_id = stmt.stmt_id
            if stmt_id in all_cfg_nodes:
                frame.stmt_def_use_analysis.analyze_stmt(stmt_id, stmt)

        self.loader.save_stmt_status_p1(method_id, frame.stmt_id_to_status)
        self.loader.save_symbol_state_space_p1(method_id, frame.symbol_state_space)
        self.loader.save_method_defined_symbols_p1(method_id, frame.defined_symbols)
        self.loader.save_method_used_symbols(method_id, frame.used_symbols)
        self.loader.save_method_defined_states_p1(frame.method_id, frame.defined_states)
        self.loader.save_method_internal_callees(method_id, frame.basic_callees)
        self.loader.save_method_def_use_summary(method_id, frame.method_def_use_summary)

    def search_impacted_parent_nodes(self, graph, node):
        if node not in graph:
            return set()

        results = set()
        worklist = deque([node])
        while worklist:
            cur_node = worklist.popleft()
            if cur_node in results:
                continue
            results.add(cur_node)
            for tmp_node in util.graph_predecessors(graph, cur_node):
                if tmp_node not in results:
                    worklist.append(tmp_node)
        return results

    def group_methods_by_callee_types(self):
        graph = self.basic_call_graph.graph

        containing_dynamic_callees = self.search_impacted_parent_nodes(graph, BASIC_CALL_GRAPH_NODE_KIND.DYNAMIC_METHOD)
        containing_error_callees = self.search_impacted_parent_nodes(graph, BASIC_CALL_GRAPH_NODE_KIND.ERROR_METHOD)

        leaf_nodes = util.find_graph_nodes_with_zero_out_degree(graph)

        only_direct_callees = set()
        mixed_direct_callees = set()
        dynamic_error_set = containing_error_callees | containing_dynamic_callees
        for method_id in dynamic_error_set:
            flag = False
            for child_id in util.graph_successors(graph, method_id):
                if child_id not in dynamic_error_set:
                    only_direct_callees.add(child_id)
                    flag = True
            if flag:
                mixed_direct_callees.add(method_id)

        only_dynamic_callees = containing_dynamic_callees - mixed_direct_callees
        only_direct_callees -= leaf_nodes
        has_calls = only_direct_callees | mixed_direct_callees | only_dynamic_callees | containing_error_callees | containing_dynamic_callees
        no_callees = self.loader.get_all_method_ids() - has_calls

        extra = {BASIC_CALL_GRAPH_NODE_KIND.DYNAMIC_METHOD, BASIC_CALL_GRAPH_NODE_KIND.ERROR_METHOD}
        types = SimplyGroupedMethodTypes(
            no_callees - extra,
            only_direct_callees - extra,
            mixed_direct_callees - extra,
            only_dynamic_callees - extra,
            containing_dynamic_callees - extra,
            containing_error_callees - extra
        )
        # if self.options.debug:
        #     util.debug(f"Grouped methods:\n{types}")
        self.loader.save_grouped_methods(types)
        return types
    @profile
    def analyze_unit_method_parameters(self, unit_id, unit_gir):
        unit_methods = self.loader.convert_unit_id_to_method_ids(unit_id)
        for method_id in unit_methods:
            method_decl_stmt, parameter_decls, method_body = self.loader.get_splitted_method_gir(method_id)
            if util.is_available(parameter_decls):
                for row in parameter_decls:
                    self.loader.save_method_parameter(method_id, row)

    def is_cookiecutter_file(self, unit_path):
        if "{{" in unit_path:
            return True
        return False

    def run(self):
        if not self.options.quiet:
            print("\n###########  # Phase I: Basic Analysis #  ###########")
        unit_list = []
        # Analyze each unit's scope hierarchy and entry points
        for unit_info in self.loader.get_all_unit_info():
            if self.is_cookiecutter_file(unit_info.unit_path):
                continue
            unit_id = unit_info.module_id
            unit_list.append(unit_id)
            unit_gir = self.loader.get_unit_gir(unit_id)
            if util.is_empty(unit_gir):
                continue

            unit_scope = None
            unit_is_analyzed = False
            if self.options.incremental:
                # if self.options.debug:
                #     util.debug("Scope incremental:")
                previous_scope_analysis_pack = self.incremental_checker.previous_scope_hierarchy_analysis_results(unit_info)
                if previous_scope_analysis_pack:
                    unit_is_analyzed = True
                    unit_scope = UnitScopeHierarchyAnalysis(self.lian, self.loader, unit_id, unit_info, unit_gir).reuse_analysis(previous_scope_analysis_pack)

            if not unit_is_analyzed:
                unit_scope = UnitScopeHierarchyAnalysis(self.lian, self.loader, unit_id, unit_info, unit_gir).analyze()
            self.entry_points.collect_entry_points_from_unit_scope(unit_info, unit_scope)
            if not self.options.nomock:
                self.extern_system.install_mock_code_file(unit_info, unit_scope)

        self.entry_points.save_results()
        self.loader.export_scope_hierarchy()
        self.loader.export_entry_points()

        if not self.options.nomock:
            self.extern_system.display_all_installed_rules()

        unit_list.reverse()
        import_analysis = ImportHierarchy(self.lian, self.loader, self.resolver, unit_list).run()
        TypeHierarchy(self.loader, self.resolver, unit_list).run()

        # Conduct basic analysis, i.e., context-insensitive and flow-insensitive analysis
        # reversed() is to improve cache hit rates
        unit_list.reverse()
        num_workers = 1 if self.options.incremental else can_fork_parallel(self.options.cores, len(unit_list))
        if num_workers > 1:
            self._run_cfg_defuse_parallel(unit_list, import_analysis, num_workers)
        else:
            for unit_id in unit_list:
                external_symbol_id_collection = {}
                all_unit_methods = self.loader.convert_unit_id_to_method_ids(unit_id)
                if self.options.incremental:
                    unit_is_analyzed = (self.incremental_checker.check_unit_id_analyzed(unit_id) is not None)
                else:
                    unit_is_analyzed = False
                self.unit_symbol_decl_summary = self.loader.get_unit_symbol_decl_summary(unit_id)
                for method_id in all_unit_methods:
                    if self.options.strict_parse_mode:
                        external_symbol_id_collection = {}
                        self.analyze_method(method_id, import_analysis, external_symbol_id_collection, unit_is_analyzed)
                        self.loader.save_method_external_symbol_id_collection(method_id, external_symbol_id_collection)
                    else:
                        self.analyze_method(method_id, import_analysis, external_symbol_id_collection, unit_is_analyzed)
        self.loader.save_classified_method_call(self.basic_call_graph)
        self.group_methods_by_callee_types()

        return self

    def _run_cfg_defuse_parallel(self, unit_list, import_analysis, num_workers):
        for name in _P1_SHARDED_LOADERS:
            getattr(self.loader, name).export()

        buckets = partition_lpt(
            unit_list,
            lambda uid: len(self.loader.convert_unit_id_to_stmt_ids(uid)),
            num_workers,
        )
        gir_bundles = self.loader._gir_loader.item_id_to_bundle_id
        for bucket in buckets:
            bucket.sort(key=lambda uid: gir_bundles.get(uid, -1))

        results = run_fork_workers((self, import_analysis), _p1_cfg_defuse_worker, buckets)

        decl_loader = self.loader._method_id_to_method_decl_format_loader
        call_loader = self.loader._call_stmt_id_to_call_format_info_loader
        callees_loader = self.loader._method_internal_callees_loader
        summary_loader = self.loader._method_def_use_summary_loader
        ext_loader = self.loader._external_symbol_id_collection_loader
        id_assigner = self.loader._unique_symbol_id_assigner_loader

        max_next_state_id = get_global_state_id()
        for res in results:
            for name in _P1_SHARDED_LOADERS:
                written, next_bundle_id = res["sharded_loaders"][name]
                getattr(self.loader, name).merge_worker_shard(written, next_bundle_id)

            if res["method_decl_format"]:
                decl_loader.method_id_to_method_decl_format.update(res["method_decl_format"])
                decl_loader._dirty = True
            if res["call_stmt_format"]:
                call_loader.call_stmt_id_to_call_format_info.update(res["call_stmt_format"])
                call_loader._dirty = True
            callees_loader.method_internal_callees_records.update(res["internal_callees"])
            summary_loader.method_summary_records.update(res["def_use_summary"])
            ext_loader.method_id_to_external_symbol_id_collection.update(res["external_symbols"])

            for u, v, w in res["call_graph_edges"]:
                self.basic_call_graph.graph.add_edge(u, v, weight=w)
            import_analysis.replay_delta_log(res["import_deltas"])

            if res["next_state_id"] > max_next_state_id:
                max_next_state_id = res["next_state_id"]
            id_assigner.merge_worker_negative_id(res["min_negative_id"])

        self.loader.save_import_graph_nodes(import_analysis.symbol_id_to_symbol_node)
        summary_loader._normalized_summary_cache.clean()
        configure_state_id_stride(max_next_state_id, 1)
