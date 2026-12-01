#!/usr/bin/env python3

from lian.util import util
from lian.util.data_model import DataModel
from lian.common_structs import StateFlowGraph


class LoaderSemanticMixin:
    def save_symbol_bit_vector_p1(self, method_id, bit_vector):
        return self._symbol_bit_vector_manager_p1_loader.save(method_id, bit_vector)

    def get_symbol_bit_vector_p1(self, method_id):
        return self._symbol_bit_vector_manager_p1_loader.get_item_by_id(method_id)

    def save_symbol_bit_vector_p2(self, method_id, bit_vector):
        return self._symbol_bit_vector_manager_p2_loader.save(method_id, bit_vector)

    def get_symbol_bit_vector_p2(self, method_id):
        return self._symbol_bit_vector_manager_p2_loader.get_item_by_id(method_id)

    def save_symbol_bit_vector_p3(self, method_id, bit_vector):
        return self._symbol_bit_vector_manager_p3_loader.save(method_id, bit_vector)

    def get_symbol_bit_vector_p3(self, method_id):
        return self._symbol_bit_vector_manager_p3_loader.get_item_by_id(method_id)

    def save_state_bit_vector_p2(self, method_id, bit_vector):
        return self._state_bit_vector_manager_p2_loader.save(method_id, bit_vector)

    def get_state_bit_vector_p2(self, method_id):
        return self._state_bit_vector_manager_p2_loader.get_item_by_id(method_id)

    def save_state_bit_vector_p3(self, method_id, bit_vector):
        return self._state_bit_vector_manager_p3_loader.save(method_id, bit_vector)

    def get_state_bit_vector_p3(self, method_id):
        return self._state_bit_vector_manager_p3_loader.get_item_by_id(method_id)

    def save_stmt_status_p1(self, method_id, status):
        return self._stmt_status_p1_loader.save(method_id, status)

    def get_stmt_status_p1(self, method_id):
        return self._stmt_status_p1_loader.get_item_by_id(method_id)

    def save_stmt_status_p2(self, method_id, status):
        self._invalidate_struct_field_access_cache()
        return self._stmt_status_p2_loader.save(method_id, status)

    def get_stmt_status_p2(self, method_id):
        return self._stmt_status_p2_loader.get_item_by_id(method_id)

    def save_stmt_status_p3(self, context_id, status):
        self._invalidate_struct_field_access_cache()
        return self._stmt_status_p3_loader.save(context_id, status)

    def get_stmt_status_p3(self, context_id):
        return self._stmt_status_p3_loader.get_item_by_id(context_id)

    def save_symbol_state_space_p1(self, method_id, state_space):
        return self._symbol_state_space_p1_loader.save(method_id, state_space)

    def get_symbol_state_space_p1(self, method_id):
        return self._symbol_state_space_p1_loader.get_item_by_id(method_id)

    def get_symbol_state_space_p1_copy(self, method_id):
        cached_item = self._symbol_state_space_p1_decoded_cache.get(method_id)
        if cached_item is not None:
            return cached_item.copy()

        p1_loader = self._symbol_state_space_p1_loader
        if (
            not p1_loader.item_cache.contain(method_id)
            and p1_loader.item_id_to_bundle_id.get(method_id) == -1
        ):
            active = p1_loader.active_bundle.get(method_id)
            if active is not None and active.data_model is None:
                decoded_item = p1_loader.unflatten_item_dataframe_when_loading(
                    method_id, active.flattened_item
                )
                self._symbol_state_space_p1_decoded_cache.put(method_id, decoded_item)
                return decoded_item.copy()

        item_df = p1_loader.get_raw_item_by_id(method_id)
        if item_df is None:
            return None
        if not isinstance(item_df, DataModel):
            if util.is_empty(item_df):
                item_df = DataModel([])
            else:
                return item_df.copy()

        decoded_item = (
            self._symbol_state_space_p1_loader
            .unflatten_item_dataframe_when_loading(method_id, item_df)
        )
        self._symbol_state_space_p1_decoded_cache.put(method_id, decoded_item)

        return decoded_item.copy()

    def contain_symbol_state_space_p1(self, method_id):
        return self._symbol_state_space_p1_loader.contain(method_id)

    def save_symbol_state_space_p2(self, method_id, state_space):
        self._invalidate_struct_field_access_cache()
        return self._symbol_state_space_p2_loader.save(method_id, state_space)

    def get_symbol_state_space_p2(self, method_id):
        return self._symbol_state_space_p2_loader.get_item_by_id(method_id)

    def release_p1_and_p2_write_only_caches(self):
        """Flush P1/P2 active bundles to feather storage and drop raw/bundle caches before P3."""
        for sub_loader in (
            self._stmt_status_p1_loader,
            self._symbol_state_space_p1_loader,
            self._defined_states_p1_loader,
            self._defined_symbols_p1_loader,
            self._used_symbols_loader,
            self._symbol_bit_vector_manager_p1_loader,
            self._state_flow_graph_p2_loader,
            self._stmt_status_p2_loader,
            self._symbol_state_space_p2_loader,
            self._symbol_state_space_summary_p2_loader,
            self._defined_states_p2_loader,
            self._defined_symbols_p2_loader,
            self._symbol_bit_vector_manager_p2_loader,
            self._state_bit_vector_manager_p2_loader,
            self._symbol_graph_p2_loader,
            self._callee_parameter_mapping_p2_loader,
        ):
            sub_loader.export()
            sub_loader.bundle_cache.clean()
            sub_loader.item_cache.clean()

        self._symbol_state_space_p1_decoded_cache.clean()

    def save_symbol_state_space_summary_p2(self, method_id, summary):
        return self._symbol_state_space_summary_p2_loader.save(method_id, summary)

    def get_symbol_state_space_summary_p2(self, method_id):
        return self._symbol_state_space_summary_p2_loader.get_item_by_id(method_id)

    def save_symbol_state_space_p3(self, method_id, state_space):
        self._invalidate_struct_field_access_cache()
        return self._symbol_state_space_p3_loader.save(method_id, state_space)

    def get_symbol_state_space_p3(self, method_id):
        return self._symbol_state_space_p3_loader.get_item_by_id(method_id)

    def save_symbol_state_space_summary_p3(self, context_id, summary):
        return self._symbol_state_space_summary_p3_loader.save(context_id, summary)

    def get_symbol_state_space_summary_p3(self, context_id):
        return self._symbol_state_space_summary_p3_loader.get_item_by_id(context_id)

    def save_method_internal_callees(self, method_id, callees):
        return self._method_internal_callees_loader.save(method_id, callees)

    def get_method_internal_callees(self, method_id):
        return self._method_internal_callees_loader.get(method_id)

    def save_grouped_methods(self, grouped_methods):
        return self._grouped_methods_loader.save(grouped_methods)

    def get_grouped_methods(self):
        return self._grouped_methods_loader.get()

    def save_import_graph(self, graph):
        return self._import_graph_loader.save(graph)

    def get_import_graph(self):
        return self._import_graph_loader.get()

    def save_import_graph_nodes(self, nodes):
        return self._import_graph_loader.save_nodes(nodes)

    def get_import_graph_nodes(self):
        return self._import_graph_loader.get_nodes()

    def save_import_deps(self, deps):
        return self._import_graph_loader.save_deps(deps)

    def get_import_deps(self):
        return self._import_graph_loader.get_deps()

    def get_internal_successor_nodes_in_import_graph(self, node_id):
        return self._import_graph_loader.get_internal_successor_nodes(node_id)

    def get_external_successor_nodes_in_import_graph(self, node_id):
        return self._import_graph_loader.get_external_successor_nodes(node_id)

    def get_edges_and_nodes_with_edge_attrs_in_import_graph(self, node_id, attr_dict):
        return self._import_graph_loader.get_edges_and_nodes_with_edge_attrs(node_id, attr_dict)

    def get_import_node_with_name(self, unit_id, import_name):
        return self._import_graph_loader.get_import_node_with_name(unit_id, import_name)

    def save_type_graph(self, graph):
        return self._type_graph_loader.save(graph)

    def get_type_graph(self):
        return self._type_graph_loader.get()

    def save_classified_method_call(self, graph):
        return self._classified_method_call_loader.save(graph)

    def get_classified_method_call(self):
        return self._classified_method_call_loader.get()

    def save_call_graph_p2(self, graph):
        return self._prelim_call_graph_loader.save(graph)

    def get_call_graph_p2(self):
        return self._prelim_call_graph_loader.get()

    def save_call_paths_p3(self, paths):
        return self._global_call_path_loader.save(paths)

    def get_call_paths_p3(self):
        return self._global_call_path_loader.get_all()

    def get_method_defined_symbols_p1(self, method_id):
        return self._defined_symbols_p1_loader.get_item_by_id(method_id)

    def get_method_defined_symbols_raw_p1(self, method_id):
        return self._defined_symbols_p1_loader.get_raw_item_by_id(method_id)

    def save_method_defined_symbols_p1(self, method_id, symbols):
        return self._defined_symbols_p1_loader.save(method_id, symbols)

    def get_method_defined_symbols_p2(self, method_id):
        return self._defined_symbols_p2_loader.get_item_by_id(method_id)

    def save_method_defined_symbols_p2(self, method_id, symbols):
        return self._defined_symbols_p2_loader.save(method_id, symbols)

    def get_method_defined_symbols_p3(self, context_id):
        return self._defined_symbols_p3_loader.get_item_by_id(context_id)

    def save_method_defined_symbols_p3(self, context_id, symbols):
        return self._defined_symbols_p3_loader.save(context_id, symbols)

    def get_method_defined_states_p1(self, method_id):
        return self._defined_states_p1_loader.get_item_by_id(method_id)

    def save_method_defined_states_p1(self, method_id, states):
        return self._defined_states_p1_loader.save(method_id, states)

    def get_method_defined_states_p2(self, method_id):
        return self._defined_states_p2_loader.get_item_by_id(method_id)

    def save_method_defined_states_p2(self, method_id, states):
        return self._defined_states_p2_loader.save(method_id, states)

    def get_method_used_symbols(self, method_id):
        return self._used_symbols_loader.get_item_by_id(method_id)

    def save_method_used_symbols(self, method_id, symbols):
        return self._used_symbols_loader.save(method_id, symbols)

    def get_method_symbol_graph_p2(self, method_id):
        return self._symbol_graph_p2_loader.get_item_by_id(method_id)

    def save_method_symbol_graph_p2(self, method_id, graph):
        return self._symbol_graph_p2_loader.save(method_id, graph)

    def save_method_symbol_graph_p3(self, method_id, graph):
        return self._symbol_graph_p3_loader.save(method_id, graph)

    def save_method_sfg(self, method_id, graph):
        self._invalidate_struct_field_access_cache()
        return self._state_flow_graph_p2_loader.save(method_id, graph)

    def get_method_sfg(self, method_id):
        return self._state_flow_graph_p2_loader.get_item_by_id(method_id)

    def get_global_sfg_by_entry_point(self, method_id):
        return self._state_flow_graph_p3_loader.get_item_by_id(method_id)

    def save_global_sfg_by_entry_point(self, method_id, graph: StateFlowGraph):
        self._invalidate_struct_field_access_cache()
        return self._state_flow_graph_p3_loader.save(method_id, graph.graph)

    def get_method_def_use_summary(self, method_id):
        return self._method_def_use_summary_loader.get_copy(method_id)

    def save_method_def_use_summary(self, method_id, summary):
        return self._method_def_use_summary_loader.save(method_id, summary)

    def get_method_summary_template(self, method_id):
        return self._method_summary_template_loader.get(method_id)

    def save_method_summary_template(self, method_id, template):
        return self._method_summary_template_loader.save(method_id, template)

    def get_method_summary_instance(self, context_id):
        return self._method_summary_template_instance.get(context_id)

    def save_method_summary_instance(self, context_id, instance):
        return self._method_summary_template_instance.save(context_id, instance)

    def get_parameter_mapping_p2(self, call_site):
        return self._callee_parameter_mapping_p2_loader.get_item_by_id(call_site)

    def save_parameter_mapping_p2(self, call_site, mapping):
        return self._callee_parameter_mapping_p2_loader.save(call_site, mapping)

    def get_parameter_mapping_p3(self, call_site):
        return self._callee_parameter_mapping_p3_loader.get_item_by_id(call_site)

    def save_parameter_mapping_p3(self, call_site, mapping):
        return self._callee_parameter_mapping_p3_loader.save(call_site, mapping)
