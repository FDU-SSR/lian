#!/usr/bin/env python3

import os
import numpy as np

from lian.config import config, schema
from lian.config.constants import GIR_COLUMNS_TO_BE_ADDED, LIAN_INTERNAL
from lian.util import util
from lian.util.data_model import DataModel
from lian.util.gir_block import GIRBlockViewer
from lian.common_structs import (
    MethodDeclParameters,
    Parameter,
    StateFlowGraph,
    UnitSymbolDeclSummary,
)
from lian.util.loader.basic_loaders import (
    CallStmtIDToCallFormatInfoLoader,
    ClassIDToFieldIDLoader,
    ClassIDToMembersLoader,
    ClassIDToMethodIDLoader,
    ClassIDToMethodsLoader,
    ClassIDToStmtIDLoader,
    ClassIDToNameLoader,
    EntryPointsLoader,
    ExternalSymbolIDCollectionLoader,
    GroupedMethodsLoader,
    MethodIDToMethodDeclFormatLoader,
    MethodIDToMethodNameLoader,
    MethodIDToParameterIDLoader,
    MethodIDToStmtIDLoader,
    ModuleSymbolsLoader,
    ScopeHierarchyLoader,
    ScopeIDToAvailableScopeIDsLoader,
    ScopeIDToSymbolInfoLoader,
    StmtIDToScopeIDLoader,
    SymbolNameToDeclIDsLoader,
    SymbolNameToScopeIDsLoader,
    UniqueSymbolIDAssignerLoader,
    UnitGIRLoader,
    UnitIDToClassIDLoader,
    UnitIDToExportSymbolsLoader,
    UnitIDToImportStmtIDLoader,
    UnitIDToMethodIDLoader,
    UnitIDToNamespaceIDLoader,
    UnitIDToStmtIDLoader,
    UnitIDToVariableIDLoader,
    UnitSymbolDeclSummaryLoader,
)
from lian.util.loader.graph_loaders import (
    CFGLoader,
    CallGraphLoader,
    CallPathLoader,
    ImportGraphLoader,
    StateFlowGraphLoader,
    SymbolGraphLoader,
    TypeGraphLoader,
)
from lian.util.loader.query_api import LoaderQueryMixin
from lian.util.loader.semantic_loaders import (
    BitVectorManagerLoader,
    CalleeParameterMapping,
    MethodDefUseSummaryLoader,
    MethodInternalCalleesLoader,
    MethodStateToDefinedLoader,
    MethodSummaryLoader,
    MethodSymbolToDefinedLoader,
    MethodSymbolToUsedLoader,
    StmtStatusLoader,
    SymbolStateSpaceLoader,
)


class Loader(LoaderQueryMixin):
    def __init__(self, options):
        self.options = options
        self.frontend_path = os.path.join(options.workspace, config.FRONTEND_DIR)
        self.semantic_p1_path = os.path.join(options.workspace, config.SEMANTIC_P1_DIR)
        self.semantic_p2_path = os.path.join(options.workspace, config.SEMANTIC_P2_DIR)
        self.semantic_p3_path = os.path.join(options.workspace, config.SEMANTIC_P3_DIR)
        self._struct_field_access_cache = None

        self.stmt_gir_cache = util.LRUCache(capacity = config.MAX_STMT_CACHE_CAPACITY)
        self._symbol_state_space_p1_decoded_cache = util.LRUCache(
            capacity=config.P1_SYMBOL_STATE_SPACE_DECODED_CACHE_CAPACITY
        )
        self._unit_source_code_cache = util.LRUCache(capacity=64)

        self._module_symbols_loader: ModuleSymbolsLoader = ModuleSymbolsLoader(
            options,
            os.path.join(self.frontend_path, config.MODULE_SYMBOLS_PATH),
        )

        self._gir_loader = UnitGIRLoader(
            options,
            # schema.gir_schema,
            [],
            os.path.join(self.frontend_path, config.GIR_BUNDLE_PATH),
            config.GIR_CACHE_CAPACITY,
            config.BUNDLE_CACHE_CAPACITY
        )

        self._unique_symbol_id_assigner_loader = UniqueSymbolIDAssignerLoader(
            os.path.join(self.frontend_path, config.UNIQUE_SYMBOL_IDS_PATH),
        )

        self._external_symbol_id_collection_loader = ExternalSymbolIDCollectionLoader(
            os.path.join(self.semantic_p1_path, config.EXTERNAL_SYMBOL_ID_COLLECTION_PATH)
        )

        self._cfg_loader: CFGLoader = CFGLoader(
            options,
            schema.control_flow_graph_schema,
            os.path.join(self.semantic_p1_path, config.CFG_BUNDLE_PATH),
            config.LRU_CACHE_CAPACITY,
            config.P1_BUNDLE_CACHE_CAPACITY,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            cache_on_save=True,
        )

        self._scope_hierarchy_loader = ScopeHierarchyLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.SCOPE_HIERARCHY_BUNDLE_PATH),
            config.LRU_CACHE_CAPACITY,
            config.BUNDLE_CACHE_CAPACITY
        )

        self._unit_id_to_export_symbols_loader = UnitIDToExportSymbolsLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.UNIT_EXPORT_PATH),
            config.LRU_CACHE_CAPACITY,
            config.BUNDLE_CACHE_CAPACITY
        )

        self._class_id_to_methods_loader = ClassIDToMethodsLoader(
            os.path.join(self.semantic_p1_path, config.CLASS_METHODS_PATH),
        )

        self._call_stmt_id_to_call_format_info_loader = CallStmtIDToCallFormatInfoLoader(
            os.path.join(self.semantic_p1_path, config.CALL_STMT_ID_TO_CALL_FORMAT_INFO_PATH)
        )

        self._method_id_to_method_decl_format_loader = MethodIDToMethodDeclFormatLoader(
            os.path.join(self.semantic_p1_path, config.METHOD_ID_TO_METHOD_DECL_FORMAT_PATH)
        )

        self._unit_id_to_stmt_id_loader = UnitIDToStmtIDLoader(
            os.path.join(self.semantic_p1_path, config.UNIT_ID_TO_STMT_ID_PATH)
        )

        self._unit_id_to_method_id_loader = UnitIDToMethodIDLoader(
            os.path.join(self.semantic_p1_path, config.UNIT_ID_TO_METHOD_ID_PATH)
        )

        self._unit_id_to_class_id_loader = UnitIDToClassIDLoader(
            os.path.join(self.semantic_p1_path, config.UNIT_ID_TO_CLASS_ID_PATH)
        )

        self._class_id_to_stmt_id_loader = ClassIDToStmtIDLoader(
            os.path.join(self.semantic_p1_path, config.CLASS_ID_TO_STMT_ID_PATH)
        )

        self._method_id_to_stmt_id_loader = MethodIDToStmtIDLoader(
            os.path.join(self.semantic_p1_path, config.METHOD_ID_TO_STMT_ID_PATH)
        )

        self._unit_id_to_namespace_id_loader = UnitIDToNamespaceIDLoader(
            os.path.join(self.semantic_p1_path, config.UNIT_ID_TO_NAMESPACE_ID_PATH)
        )

        self._unit_id_to_variable_id_loader = UnitIDToVariableIDLoader(
            os.path.join(self.semantic_p1_path, config.UNIT_ID_TO_VARIABLE_ID_PATH)
        )

        self._unit_id_to_import_stmt_id_loader = UnitIDToImportStmtIDLoader(
            os.path.join(self.semantic_p1_path, config.UNIT_ID_TO_IMPORT_STMT_ID_PATH)
        )

        self._method_id_to_parameter_id_loader = MethodIDToParameterIDLoader(
            os.path.join(self.semantic_p1_path, config.METHOD_ID_TO_PARAMETER_ID_PATH)
        )

        self._class_id_to_method_id_loader = ClassIDToMethodIDLoader(
            os.path.join(self.semantic_p1_path, config.CLASS_ID_TO_METHOD_ID_PATH)
        )

        self._class_id_to_field_id_loader = ClassIDToFieldIDLoader(
            os.path.join(self.semantic_p1_path, config.CLASS_ID_TO_FIELD_ID_PATH)
        )

        self._class_id_to_class_name_loader = ClassIDToNameLoader(
            os.path.join(self.semantic_p1_path, config.CLASS_ID_TO_CLASS_NAME_PATH)
        )

        self._method_id_to_method_name_loader = MethodIDToMethodNameLoader(
            os.path.join(self.semantic_p1_path, config.METHOD_ID_TO_METHOD_NAME_PATH)
        )

        self._symbol_name_to_scope_ids_loader = SymbolNameToScopeIDsLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.SYMBOL_NAME_TO_SCOPE_IDS_PATH),
            config.LRU_CACHE_CAPACITY,
            config.BUNDLE_CACHE_CAPACITY
        )

        self._symbol_name_to_decl_ids_loader = SymbolNameToDeclIDsLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.SYMBOL_NAME_TO_DECL_IDS_PATH),
            config.LRU_CACHE_CAPACITY,
            config.BUNDLE_CACHE_CAPACITY
        )

        self._scope_id_to_symbol_info_loader = ScopeIDToSymbolInfoLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.SCOPE_ID_TO_SYMBOL_INFO_PATH),
            config.LRU_CACHE_CAPACITY,
            config.BUNDLE_CACHE_CAPACITY
        )

        self._scope_id_to_available_scope_ids_loader = ScopeIDToAvailableScopeIDsLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.SCOPE_ID_TO_AVAILABLE_SCOPE_IDS_PATH),
            config.LRU_CACHE_CAPACITY,
            config.BUNDLE_CACHE_CAPACITY
        )

        # self._call_stmt_id_to_info = ScopeIDToAvailableScopeIDsLoader(
        #     options,
        #     [],
        #     os.path.join(self.semantic_path_p1, config.CALL_STMT_ID_TO_INFO_PATH),
        #     config.LRU_CACHE_CAPACITY,
        #     config.BUNDLE_CACHE_CAPACITY
        # )

        self._unit_symbol_decl_summary_loader = UnitSymbolDeclSummaryLoader(
            self._symbol_name_to_scope_ids_loader,
            self._scope_id_to_symbol_info_loader,
            self._scope_id_to_available_scope_ids_loader
        )

        self._entry_points_loader = EntryPointsLoader(
            os.path.join(self.semantic_p1_path, config.ENTRY_POINTS_PATH)
        )

        self._import_graph_loader = ImportGraphLoader(
            os.path.join(self.semantic_p1_path, config.IMPORT_GRAPH_PATH),
        )

        self._type_graph_loader = TypeGraphLoader(
            os.path.join(self.semantic_p1_path, config.TYPE_GRAPH_PATH),
        )

        self._symbol_bit_vector_manager_p1_loader = BitVectorManagerLoader(
            options,
            # schema.bit_vector_manager_schema,
            [],
            os.path.join(self.semantic_p1_path, config.SYMBOL_BIT_VECTOR_MANAGER_BUNDLE_PATH_P1),
            config.LRU_CACHE_CAPACITY,
            config.P1_BUNDLE_CACHE_CAPACITY
        )

        self._symbol_bit_vector_manager_p2_loader = BitVectorManagerLoader(
            options,
            # schema.bit_vector_manager_schema,
            [],
            os.path.join(self.semantic_p2_path, config.SYMBOL_BIT_VECTOR_MANAGER_BUNDLE_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            decoded_cache_capacity=0,
            cache_on_save=False,
        )

        self._class_id_to_members_loader = ClassIDToMembersLoader(
            options,
            [],
            os.path.join(self.semantic_p2_path, config.CLASS_ID_TO_MEMBERS_PATH),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY
        )

        self._stmt_id_to_scope_id_loader = StmtIDToScopeIDLoader(
            os.path.join(self.semantic_p1_path, config.STMT_ID_TO_SCOPE_ID_PATH)
        )

        self._symbol_bit_vector_manager_p3_loader = BitVectorManagerLoader(
            options,
            # schema.bit_vector_manager_schema,
            [],
            os.path.join(self.semantic_p3_path, config.SYMBOL_BIT_VECTOR_MANAGER_BUNDLE_PATH_P3),
            config.MIN_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False
        )

        self._state_bit_vector_manager_p2_loader = BitVectorManagerLoader(
            options,
            # schema.bit_vector_manager_schema,
            [],
            os.path.join(self.semantic_p2_path, config.STATE_BIT_VECTOR_MANAGER_BUNDLE_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            decoded_cache_capacity=0,
            cache_on_save=False,
        )

        self._state_bit_vector_manager_p3_loader = BitVectorManagerLoader(
            options,
            # schema.bit_vector_manager_schema,
            [],
            os.path.join(self.semantic_p3_path, config.STATE_BIT_VECTOR_MANAGER_BUNDLE_PATH_P3),
            config.MIN_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False
        )

        self._stmt_status_p1_loader = StmtStatusLoader(
            options,
            # schema.stmt_status_schema,
            [],
            os.path.join(self.semantic_p1_path, config.STMT_STATUS_BUNDLE_PATH_P1),
            config.LRU_CACHE_CAPACITY,
            config.P1_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.STMT_STATUS_MAX_ROWS,
            max_bytes=config.STMT_STATUS_MAX_BYTES,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            decoded_max_size=config.P2_DECODED_STMT_STATUS_MAX_STMTS,
            copy_on_hit=True,
            cache_on_save=True,
        )

        self._stmt_status_p2_loader = StmtStatusLoader(
            options,
            # schema.stmt_status_schema,
            [],
            os.path.join(self.semantic_p2_path, config.STMT_STATUS_BUNDLE_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.STMT_STATUS_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.STMT_STATUS_MAX_ROWS,
            max_bytes=config.STMT_STATUS_MAX_BYTES,
            decoded_cache_capacity=512,
            decoded_max_size=config.P2_DECODED_STMT_STATUS_MAX_STMTS,
            cache_on_save=False,
        )

        self._stmt_status_p3_loader = StmtStatusLoader(
            options,
            # schema.stmt_status_schema,
            [],
            os.path.join(self.semantic_p3_path, config.STMT_STATUS_BUNDLE_PATH_P3),
            config.MIN_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.STMT_STATUS_MAX_ROWS,
            max_bytes=config.STMT_STATUS_MAX_BYTES
        )

        self._symbol_state_space_p1_loader = SymbolStateSpaceLoader(
            options,
            # schema.symbol_state_space_schema,
            [],
            os.path.join(self.semantic_p1_path, config.SYMBOL_STATE_SPACE_BUNDLE_PATH_P1),
            config.LRU_CACHE_CAPACITY,
            config.P1_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.S2SPACE_MAX_ROWS,
            max_bytes=config.S2SPACE_MAX_BYTES,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            decoded_max_size=config.P2_DECODED_SPACE_MAX_ITEMS,
            copy_on_hit=True,
            cache_on_save=True,
        )

        self._symbol_state_space_p2_loader = SymbolStateSpaceLoader(
            options,
            # schema.symbol_state_space_schema,
            [],
            os.path.join(self.semantic_p2_path, config.SYMBOL_STATE_SPACE_BUNDLE_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.S2SPACE_MAX_ROWS,
            max_bytes=config.S2SPACE_MAX_BYTES,
            decoded_cache_capacity=512,
            decoded_max_size=config.P2_DECODED_SPACE_MAX_ITEMS,
            cache_on_save=False,
        )

        self._symbol_state_space_summary_p2_loader = SymbolStateSpaceLoader(
            options,
            # schema.symbol_state_space_schema,
            [],
            os.path.join(self.semantic_p2_path, config.SYMBOL_STATE_SPACE_SUMMARY_BUNDLE_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            max_rows=config.S2SPACE_MAX_ROWS,
            max_bytes=config.S2SPACE_MAX_BYTES,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            copy_on_hit=True,
            cache_on_save=True,
        )

        self._symbol_state_space_p3_loader = SymbolStateSpaceLoader(
            options,
            # schema.symbol_state_space_schema,
            [],
            os.path.join(self.semantic_p3_path, config.SYMBOL_STATE_SPACE_BUNDLE_PATH_P3),
            config.MIN_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.S2SPACE_MAX_ROWS,
            max_bytes=config.S2SPACE_MAX_BYTES
        )

        self._symbol_state_space_summary_p3_loader = SymbolStateSpaceLoader(
            options,
            # schema.symbol_state_space_schema,
            [],
            os.path.join(self.semantic_p3_path, config.SYMBOL_STATE_SPACE_SUMMARY_BUNDLE_PATH_P3),
            config.MIN_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.S2SPACE_MAX_ROWS,
            max_bytes=config.S2SPACE_MAX_BYTES
        )

        self._method_internal_callees_loader = MethodInternalCalleesLoader(
            os.path.join(self.semantic_p1_path, config.METHOD_INTERNAL_CALLEES_PATH),
        )

        self._method_def_use_summary_loader = MethodDefUseSummaryLoader(
            os.path.join(self.semantic_p1_path, config.METHOD_DEF_USE_SUMMARY_PATH),
        )

        self._method_summary_template_loader = MethodSummaryLoader(
            os.path.join(self.semantic_p2_path, config.METHOD_SUMMARY_TEMPLATE_PATH),
        )

        self._method_summary_instance_loader = MethodSummaryLoader(
            os.path.join(self.semantic_p3_path, config.METHOD_SUMMARY_INSTANCE_PATH),
        )

        self._classified_method_call_loader = CallGraphLoader(
            os.path.join(self.semantic_p1_path, config.CALL_GRAPH_BUNDLE_PATH_P1),
        )

        self._prelim_call_graph_loader = CallGraphLoader(
            os.path.join(self.semantic_p2_path, config.STATIC_CALL_GRAPH_BUNDLE_PATH_P2),
        )

        self._global_call_path_loader = CallPathLoader(
            os.path.join(self.semantic_p3_path, config.GLOBAL_CALL_PATH_BUNDLE_PATH),
        )

        self._defined_symbols_p1_loader = MethodSymbolToDefinedLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.DEFINED_SYMBOLS_PATH),
            config.LRU_CACHE_CAPACITY,
            config.P1_BUNDLE_CACHE_CAPACITY,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            copy_on_hit=True,
            cache_on_save=True,
        )

        self._defined_symbols_p2_loader = MethodSymbolToDefinedLoader(
            options,
            [],
            os.path.join(self.semantic_p2_path, config.DEFINED_SYMBOLS_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            decoded_cache_capacity=512,
            copy_on_hit=True,
            cache_on_save=False,
        )

        self._defined_symbols_p3_loader = MethodSymbolToDefinedLoader(
            options,
            [],
            os.path.join(self.semantic_p3_path, config.DEFINED_SYMBOLS_PATH_P3),
            config.MIN_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False
        )

        self._defined_states_p1_loader = MethodStateToDefinedLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.DEFINED_STATES_PATH_P1),
            config.LRU_CACHE_CAPACITY,
            config.P1_BUNDLE_CACHE_CAPACITY,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            copy_on_hit=True,
            cache_on_save=True,
        )

        self._defined_states_p2_loader = MethodStateToDefinedLoader(
            options,
            [],
            os.path.join(self.semantic_p2_path, config.DEFINED_STATES_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            decoded_cache_capacity=512,
            copy_on_hit=True,
            cache_on_save=False,
        )

        self._used_symbols_loader = MethodSymbolToUsedLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.USED_SYMBOLS_PATH),
            config.LRU_CACHE_CAPACITY,
            config.P1_BUNDLE_CACHE_CAPACITY,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            copy_on_hit=True,
            cache_on_save=True,
        )

        self._grouped_methods_loader: GroupedMethodsLoader = GroupedMethodsLoader(
            os.path.join(self.semantic_p1_path, config.GROUPED_METHODS_PATH)
        )

        self._symbol_graph_p2_loader: SymbolGraphLoader = SymbolGraphLoader(
            options,
            schema.symbol_graph_schema_p2,
            os.path.join(self.semantic_p2_path, config.SYMBOL_GRAPH_BUNDLE_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            decoded_cache_capacity=512,
            copy_on_hit=True,
            cache_on_save=False,
        )

        self._symbol_graph_p3_loader: SymbolGraphLoader = SymbolGraphLoader(
            options,
            schema.symbol_graph_schema_p2,
            os.path.join(self.semantic_p3_path, config.SYMBOL_GRAPH_BUNDLE_PATH_P3),
            config.MIN_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False
        )

        self._state_flow_graph_p2_loader: StateFlowGraphLoader = StateFlowGraphLoader(
            options,
            schema.state_flow_graph_schema_p2,
            os.path.join(self.semantic_p2_path, config.SFG_BUNDLE_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.SFG_MAX_ROWS
        )

        self._state_flow_graph_p3_loader: StateFlowGraphLoader = StateFlowGraphLoader(
            options,
            schema.state_flow_graph_schema_p2,
            os.path.join(self.semantic_p3_path, config.SFG_BUNDLE_PATH_P3),
            config.MIN_CACHE_CAPACITY,
            config.MIN_CACHE_CAPACITY,
            cache_on_export=False,
            max_rows=config.SFG_MAX_ROWS
        )

        self._callee_parameter_mapping_p2_loader: CalleeParameterMapping = CalleeParameterMapping(
            options,
            [],
            os.path.join(self.semantic_p2_path, config.CALLEE_PARAMETER_MAPPING_BUNDLE_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False
        )

        self._callee_parameter_mapping_p3_loader: CalleeParameterMapping = CalleeParameterMapping(
            options,
            [],
            os.path.join(self.semantic_p3_path, config.CALLEE_PARAMETER_MAPPING_BUNDLE_PATH_P3),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY
        )

        self.method_header_cache = util.LRUCache(config.METHOD_HEADER_CACHE_CAPACITY)
        self._method_decl_parameters_cache = util.LRUCache(
            config.METHOD_HEADER_CACHE_CAPACITY
        )
        self.method_body_cache = util.LRUCache(config.METHOD_BODY_CACHE_CAPACITY)
        self._method_gir_viewer_cache = util.LRUCache(config.METHOD_BODY_CACHE_CAPACITY)
        self.stmt_scope_cache = util.LRUCache(config.STMT_SCOPE_CACHE_CAPACITY)

        self._all_loaders = self.init_loading()

    def init_loading(self):
        results = []
        loader_list = list(self.__dict__.keys())
        avoidings = ["_all_loaders"]
        for loader in loader_list:
            if loader not in avoidings:
                if loader.startswith("_") and loader.endswith("_loader"):
                    results.append(getattr(self, loader))
        return results

    def export(self):
        for loader in self._all_loaders:
            loader.export()
            if hasattr(loader, 'export_indexing'):
                loader.export_indexing()

    def restore(self):
        for loader in self._all_loaders:
            if hasattr(loader, 'restore_indexing'):
                #util.debug(loader.__class__.__name__ + " is restoring index")
                try:
                    loader.restore_indexing()
                except (FileNotFoundError, TypeError, Exception) as e:
                    # Ensure one loader failure doesn't block others
                    if not isinstance(e, FileNotFoundError):
                        util.warn(f"Failed to restore indexing for {loader.__class__.__name__}: {e}")
                    pass
            if hasattr(loader, 'restore'):
                #util.debug(loader.__class__.__name__ + " is restoring")
                try:
                    loader.restore()
                except (FileNotFoundError, Exception) as e:
                    if not isinstance(e, FileNotFoundError):
                        util.warn(f"Failed to restore {loader.__class__.__name__}: {e}")
                    pass

    def get_method_header(self, method_id):
        if isinstance(method_id, bool) or not isinstance(method_id, (int, np.integer)) or method_id <= 0:
            return (None, None)

        if self.method_header_cache.contain(method_id):
            return self.method_header_cache.get(method_id)

        unit_id = self._unit_id_to_method_id_loader.convert_many_to_one(method_id)
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        if util.is_empty(unit_gir):
            return (None, None)
        method_decl_stmt = unit_gir.query_index_column_value_first("stmt_id", method_id)
        if method_decl_stmt is None:
            return (None, None)
        method_parameters = unit_gir.read_block(method_decl_stmt.parameters)
        result = (method_decl_stmt, method_parameters)
        self.method_header_cache.put(method_id, result)
        return result

    def get_method_decl_parameters(self, method_id):
        _, parameters_block = self.get_method_header(method_id)
        if not parameters_block:
            return MethodDeclParameters()

        cached_item = self._method_decl_parameters_cache.get(method_id)
        if cached_item is not None and cached_item[0] is parameters_block:
            return cached_item[1].copy()

        result = MethodDeclParameters()
        counter = 0
        for row in parameters_block:
            if row.operation != "parameter_decl":
                continue

            parameter = Parameter(
                method_id=method_id,
                position=counter,
                name=row.name,
                symbol_id=row.stmt_id,
            )
            is_attr = not util.isna(row.attrs)
            result.all_parameters.add(parameter)
            if is_attr and LIAN_INTERNAL.PACKED_NAMED_PARAMETER in row.attrs:
                result.packed_named_parameter = parameter
            elif is_attr and LIAN_INTERNAL.PACKED_POSITIONAL_PARAMETER in row.attrs:
                result.packed_positional_parameter = parameter
            else:
                result.positional_parameters.append(parameter)

            counter += 1

        self._method_decl_parameters_cache.put(
            method_id, (parameters_block, result)
        )
        return result.copy()

    def _load_method_body_by_header(self, method_id, method_decl_stmt):
        if util.is_empty(method_decl_stmt):
            return None

        if self.method_body_cache.contain(method_id):
            return self.method_body_cache.get(method_id)

        unit_id = self.convert_method_id_to_unit_id(method_id)
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        if util.is_empty(unit_gir):
            return None
        method_body = unit_gir.read_block(method_decl_stmt.body)
        self.method_body_cache.put(method_id, method_body)
        return method_body

    def get_method_body(self, method_id):
        method_decl_stmt, _ = self.get_method_header(method_id)
        return self._load_method_body_by_header(method_id, method_decl_stmt)

    def get_splitted_method_gir(self, method_id):
        method_decl_stmt, method_parameters = self.get_method_header(method_id)
        method_body = self._load_method_body_by_header(method_id, method_decl_stmt)
        return (method_decl_stmt, method_parameters, method_body)

    def get_method_gir_viewer(self, method_id):
        if self._method_gir_viewer_cache.contain(method_id):
            return self._method_gir_viewer_cache.get(method_id)
        _, parameter_decls, method_body = self.get_splitted_method_gir(method_id)
        viewer = GIRBlockViewer.from_parts(parameter_decls, method_body)
        self._method_gir_viewer_cache.put(method_id, viewer)
        return viewer

    def _get_whole_method_gir(self, method_id):
        if method_id <= 0:
            return None

        unit_id = self._unit_id_to_method_id_loader.convert_many_to_one(method_id)
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        if util.is_empty(unit_gir):
            return None
        method_decl_stmt = unit_gir.query_index_column_value_first("stmt_id", method_id)
        if method_decl_stmt is None:
            return None
        max_id = unit_gir.boundary_of_multi_blocks([method_decl_stmt.parameters, method_decl_stmt.body])
        if max_id <= 0:
            return None
        method_whole_gir = unit_gir.slice(method_decl_stmt.get_index(), max_id + 1)
        return method_whole_gir

    def _clone_method_gir(self, unit_id, method_id, method_gir, new_name):
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        unit_gir_to_dict = unit_gir.convert_to_dict_list()
        start_stmt_id = self.get_max_gir_id()
        interval = start_stmt_id - method_id

        new_method_gir = []
        for stmt in method_gir:
            stmt_to_dict = stmt.copy().to_dict()
            for column in GIR_COLUMNS_TO_BE_ADDED:
                if column in stmt_to_dict:
                    if isinstance(stmt_to_dict[column], (int, float)) and (stmt_to_dict[column] > 0):
                        stmt_to_dict[column] += interval
            new_method_gir.append(stmt_to_dict)

        self._gir_loader.remove_unit_id(unit_id)
        new_method_gir[0]["name"] = new_name
        unit_gir_to_dict.extend(new_method_gir)

        self.save_max_gir_id(start_stmt_id + len(new_method_gir))
        self._gir_loader.save(unit_id, unit_gir_to_dict)
        self._method_gir_viewer_cache.clean()

        return start_stmt_id

    def clone_method_in_strict_mode(self, method_id, new_name):
        unit_id = self.convert_method_id_to_unit_id(method_id)
        method_gir = self._get_whole_method_gir(method_id)
        if util.is_empty(method_gir):
            return -1
        new_method_id = self._clone_method_gir(unit_id, method_id, method_gir, new_name)
        self.add_method_id_to_unit_id(new_method_id, unit_id)
        #self._clone_method_symbol_state_space_p1(method_id, stmt_ids, new_method_id)
        return new_method_id

    def get_stmt_gir(self, stmt_id):
        if stmt_id <= 0:
            return None

        if self.stmt_gir_cache.contain(stmt_id):
            return self.stmt_gir_cache.get(stmt_id)

        unit_id = self.convert_stmt_id_to_unit_id(stmt_id)
        unit_gir = self._gir_loader.get_item_by_id(unit_id)
        if unit_id < 0 or util.is_empty(unit_gir):
            return None
        stmt_gir = unit_gir.query_index_column_value_first("stmt_id", stmt_id)
        self.stmt_gir_cache.put(stmt_id, stmt_gir)
        return stmt_gir

    def get_module_symbol_table(self):
        return self._module_symbols_loader.get_module_symbol_table()

    def save_module_symbols(self, module_symbol_results):
        return self._module_symbols_loader.save(module_symbol_results)

    def get_all_module_ids(self):
        return self._module_symbols_loader.get_all_module_ids()

    def get_all_unit_info(self):
        return self._module_symbols_loader.get_all_unit_info()

    def get_all_unit_ids(self):
        return self._module_symbols_loader.get_all_unit_ids()

    def convert_module_id_to_module_info(self, module_id):
        return self._module_symbols_loader.convert_module_id_to_module_info(module_id)

    def convert_unit_id_to_unit_path(self, unit_id):
        return self._module_symbols_loader.convert_unit_id_to_unit_path(unit_id)

    def convert_unit_path_to_unit_id(self, unit_path):
        return self._module_symbols_loader.convert_unit_path_to_unit_id(unit_path)

    def is_module_id(self, module_id):
        return self._module_symbols_loader.is_module_id(module_id)

    def is_unit_id(self, unit_id):
        return self._module_symbols_loader.is_unit_id(unit_id)

    def is_module_dir_id(self, module_dir_id):
        return self._module_symbols_loader.is_module_dir_id(module_dir_id)

    def convert_unit_id_to_lang_name(self, unit_id):
        return self._module_symbols_loader.convert_unit_id_to_unit_lang_name(unit_id)

    def convert_module_id_to_child_ids(self, module_id):
        return self._module_symbols_loader.convert_module_id_to_child_ids(module_id)

    def get_unit_gir(self, unit_id):
        return self._gir_loader.get_item_by_id(unit_id)

    def save_unit_gir(self, unit_id, unit_gir):
        self._gir_loader.save(unit_id, unit_gir)

    def export_gir(self):
        return self._gir_loader.export()

    def get_unit_scope_hierarchy(self, unit_id) -> DataModel:
        return self._scope_hierarchy_loader.get_item_by_id(unit_id)

    def save_unit_scope_hierarchy(self, unit_id, scope_hierarchy):
        return self._scope_hierarchy_loader.save(unit_id, scope_hierarchy)

    def get_all_scope_hierarchy(self):
        return self._scope_hierarchy_loader.get_all()

    def export_scope_hierarchy(self):
        return self._scope_hierarchy_loader.export()

    def get_unit_export_symbols(self, unit_id) -> DataModel:
        return self._unit_id_to_export_symbols_loader.get_item_by_id(unit_id)

    def save_unit_export_symbols(self, unit_id, export_symbols):
        return self._unit_id_to_export_symbols_loader.save(unit_id, export_symbols)

    def get_methods_in_class(self, class_id):
        return self._class_id_to_methods_loader.convert_one_to_many(class_id)

    def save_methods_in_class(self, class_id, methods):
        return self._class_id_to_methods_loader.save(class_id, methods)

    def convert_stmt_id_to_call_stmt_format(self, stmt_id):
        return self._call_stmt_id_to_call_format_info_loader.get(stmt_id)

    def save_stmt_id_to_call_stmt_format(self, stmt_id, call_format_info):
        return self._call_stmt_id_to_call_format_info_loader.save(stmt_id, call_format_info)

    def get_map_call_stmt_id_to_call_format_info(self):
        return self._call_stmt_id_to_call_format_info_loader.get_map_call_stmt_id_to_call_format_info()

    def convert_method_id_to_method_decl_format(self, method_id):
        return self._method_id_to_method_decl_format_loader.get(method_id)

    def save_method_id_to_method_decl_format(self, method_id, method_decl_format):
        return self._method_id_to_method_decl_format_loader.save(method_id, method_decl_format)

    def convert_unit_id_to_stmt_ids(self, unit_id):
        return self._unit_id_to_stmt_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_stmt_ids(self, unit_id, stmt_ids):
        return self._unit_id_to_stmt_id_loader.save(unit_id, stmt_ids)

    def convert_stmt_id_to_unit_id(self, stmt_id):
        return self._unit_id_to_stmt_id_loader.get(stmt_id)

    def get_all_stmt_ids(self):
        return self._unit_id_to_stmt_id_loader.get_all_stmt_ids()

    def save_method_external_symbol_id_collection(self, method_id, external_symbol_id_collection):
        self._external_symbol_id_collection_loader.save_external_symbol_id_collection(method_id, external_symbol_id_collection)

    def get_method_external_symbol_id_collection(self, method_id):
        return self._external_symbol_id_collection_loader.get_external_symbol_id_collection(method_id)

    def convert_unit_id_to_variable_ids(self, unit_id):
        return self._unit_id_to_variable_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_variable_ids(self, unit_id, variable_ids):
        return self._unit_id_to_variable_id_loader.save(unit_id, variable_ids)

    def convert_variable_id_to_unit_id(self, variable_id):
        return self._unit_id_to_variable_id_loader.convert_many_to_one(variable_id)

    def get_all_variable_ids(self):
        return self._unit_id_to_variable_id_loader.get_all_items_in_many()

    def is_variable_decl(self, variable_id):
        return self._unit_id_to_variable_id_loader.is_variable_decl(variable_id)

    def convert_unit_id_to_import_stmt_ids(self, unit_id):
        return self._unit_id_to_import_stmt_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_import_stmt_ids(self, unit_id, import_stmt_ids):
        return self._unit_id_to_import_stmt_id_loader.save(unit_id, import_stmt_ids)

    def convert_import_stmt_id_to_unit_id(self, import_stmt_id):
        return self._unit_id_to_import_stmt_id_loader.convert_many_to_one(import_stmt_id)

    def get_all_import_stmt_ids(self):
        return self._unit_id_to_import_stmt_id_loader.get_all_items_in_many()

    def is_import_stmt(self, import_stmt_id):
        return self._unit_id_to_import_stmt_id_loader.is_import_stmt(import_stmt_id)

    def convert_method_id_to_parameter_ids(self, method_id):
        return self._method_id_to_parameter_id_loader.convert_one_to_many(method_id)

    def convert_parameter_id_to_method_id(self, parameter_id):
        return self._method_id_to_parameter_id_loader.convert_many_to_one(parameter_id)

    def save_method_id_to_parameter_ids(self, method_id, parameter_ids):
        return self._method_id_to_parameter_id_loader.save(method_id, parameter_ids)

    def is_parameter_decl(self, parameter_id):
        return self._method_id_to_parameter_id_loader.is_parameter_decl(parameter_id)

    def is_parameter_decl_of_method(self, parameter_id, method_id):
        return self._method_id_to_parameter_id_loader.is_parameter_decl_of_method(parameter_id, method_id)

    def convert_class_id_to_method_ids(self, class_id):
        return self._class_id_to_method_id_loader.convert_one_to_many(class_id)

    def save_class_id_to_method_ids(self, class_id, method_ids):
        return self._class_id_to_method_id_loader.save(class_id, method_ids)

    def convert_method_id_to_class_id(self, method_id):
        return self._class_id_to_method_id_loader.convert_many_to_one(method_id)

    def is_method_decl_of_class(self, method_id, class_id):
        return self._class_id_to_method_id_loader.is_method_decl_of_class(method_id, class_id)

    def save_class_id_to_members(self, class_id, class_members):
        return self._class_id_to_members_loader.save(class_id, class_members)

    def save_all_class_id_to_members(self, class_id_to_members):
        return self._class_id_to_members_loader.save_all(class_id_to_members)

    def convert_class_id_to_members(self, class_id, create_if_not_exists = False):
        class_members: DataModel = self._class_id_to_members_loader.get_item_by_id(class_id)
        nil_members = {}
        if util.is_empty(class_members):
            if create_if_not_exists:
                self.save_class_id_to_members(class_id, nil_members)
            return nil_members

        # class_members_df = class_members.get_data()
        if util.is_available(class_members):
            return class_members
        return nil_members

    def get_map_class_id_to_members(self):
        return self._class_id_to_members_loader.get_all()

    def convert_class_id_to_field_ids(self, class_id):
        return self._class_id_to_field_id_loader.convert_one_to_many(class_id)

    def save_class_id_to_field_ids(self, class_id, field_ids):
        return self._class_id_to_field_id_loader.save(class_id, field_ids)

    def convert_field_id_to_class_id(self, field_id):
        return self._class_id_to_field_id_loader.convert_many_to_one(field_id)

    def is_field_decl(self, field_id):
        return self._class_id_to_field_id_loader.is_field_decl(field_id)

    def is_field_decl_of_class(self, field_id, class_id):
        return self._class_id_to_field_id_loader.is_field_decl_of_class(field_id, class_id)

    def convert_unit_id_to_method_ids(self, unit_id):
        return self._unit_id_to_method_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_method_ids(self, unit_id, method_ids):
        return self._unit_id_to_method_id_loader.save(unit_id, method_ids)

    def convert_method_id_to_unit_id(self, method_id):
        return self._unit_id_to_method_id_loader.convert_many_to_one(method_id)

    def add_method_id_to_unit_id(self, method_id, unit_id):
        return self._unit_id_to_method_id_loader.add_method_id_to_unit_id(method_id, unit_id)

    def get_all_method_ids(self):
        return self._unit_id_to_method_id_loader.get_all_items_in_many()

    def is_method_decl(self, method_id):
        return self._unit_id_to_method_id_loader.is_method_decl(method_id)

    def convert_unit_id_to_class_ids(self, unit_id):
        return self._unit_id_to_class_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_class_ids(self, unit_id, class_ids):
        return self._unit_id_to_class_id_loader.save(unit_id, class_ids)

    def convert_class_id_to_unit_id(self, class_id):
        return self._unit_id_to_class_id_loader.convert_many_to_one(class_id)

    def get_all_class_ids(self):
        return self._unit_id_to_class_id_loader.get_all_items_in_many()

    def is_class_decl(self, class_id):
        return self._unit_id_to_class_id_loader.is_class_decl(class_id)

    def save_class_id_to_stmt_ids(self, class_id, stmt_ids):
        return self._class_id_to_stmt_id_loader.save(class_id, stmt_ids)

    def convert_class_id_to_stmt_ids(self, class_id):
        return self._class_id_to_stmt_id_loader.convert_one_to_many(class_id)

    def convert_stmt_id_to_class_id(self, stmt_id):
        return self._class_id_to_stmt_id_loader.convert_many_to_one(stmt_id)

    def save_method_id_to_stmt_ids(self, method_id, stmt_ids):
        return self._method_id_to_stmt_id_loader.save(method_id, stmt_ids)

    def convert_method_id_to_stmt_ids(self, method_id):
        return self._method_id_to_stmt_id_loader.convert_one_to_many(method_id)

    def convert_stmt_id_to_method_id(self, stmt_id):
        return self._method_id_to_stmt_id_loader.convert_many_to_one(stmt_id)

    def convert_unit_id_to_namespace_ids(self, unit_id):
        return self._unit_id_to_namespace_id_loader.convert_one_to_many(unit_id)

    def save_unit_id_to_namespace_ids(self, unit_id, namespace_ids):
        return self._unit_id_to_namespace_id_loader.save(unit_id, namespace_ids)

    def convert_namespace_id_to_unit_id(self, namespace_id):
        return self._unit_id_to_namespace_id_loader.convert_many_to_one(namespace_id)

    def get_all_namespace_ids(self):
        return self._unit_id_to_namespace_id_loader.get_all_items_in_many()

    def is_namespace_decl(self, namespace_id):
        return self._unit_id_to_namespace_id_loader.is_namespace_decl(namespace_id)

    def convert_class_id_to_class_name(self, class_id):
        return self._class_id_to_class_name_loader.convert_many_to_one(class_id)

    def convert_class_name_to_class_ids(self, class_name):
        return self._class_id_to_class_name_loader.convert_one_to_many(class_name)

    def save_class_id_to_class_name(self, class_id, class_name):
        return self._class_id_to_class_name_loader.save(class_name, class_id)

    def convert_method_id_to_method_name(self, method_id):
        return self._method_id_to_method_name_loader.convert_many_to_one(method_id)

    def convert_method_name_to_method_ids(self, method_name):
        return self._method_id_to_method_name_loader.convert_one_to_many(method_name)

    def save_method_id_to_method_name(self, method_id, method_name):
        return self._method_id_to_method_name_loader.save(method_name, method_id)

    def save_unit_symbol_decl_summary(self, unit_id, summary):
        return self._unit_symbol_decl_summary_loader.save(unit_id, summary)

    def get_unit_symbol_decl_summary(self, unit_id) -> UnitSymbolDeclSummary:
        return self._unit_symbol_decl_summary_loader.get(unit_id)

    def save_max_gir_id(self, max_gir_id):
        return self._unique_symbol_id_assigner_loader.save_max_gir_id(max_gir_id)

    def get_max_gir_id(self):
        return self._unique_symbol_id_assigner_loader.get_max_gir_id()

    def is_greater_than_max_gir_id(self, symbol_id):
        return self._unique_symbol_id_assigner_loader.is_greater_than_max_gir_id(symbol_id)

    def assign_new_unique_positive_id(self):
        return self._unique_symbol_id_assigner_loader.assign_new_unique_positive_id()

    def assign_new_unique_negative_id(self):
        return self._unique_symbol_id_assigner_loader.assign_new_unique_negative_id()

    def save_stmt_id_to_scope_id(self, stmt_id_to_scope_id_cache):
        return self._stmt_id_to_scope_id_loader.save(stmt_id_to_scope_id_cache)

    def _convert_id_to_scope(self, scope_id):
        """返回指定id对应的scope"""
        if scope_id <= 0:
            return None
        if self.stmt_scope_cache.contain(scope_id):
            return self.stmt_scope_cache.get(scope_id)
        unit_id = self.convert_stmt_id_to_unit_id(scope_id)
        if unit_id < 0: return None # 可能的，比如import的fake节点的symbol_id是虚构的
        scope_data = self.get_unit_scope_hierarchy(unit_id)
        stmt_scope = scope_data.query_index_column_value_first("stmt_id", scope_id)
        self.stmt_scope_cache.put(scope_id, stmt_scope)
        return stmt_scope

    def convert_stmt_id_to_scope_id(self, stmt_id):
        scope_id = self._stmt_id_to_scope_id_loader.get(stmt_id)
        if scope_id == -1:
            # 可能自己就是scope
            self_scope = self._convert_id_to_scope(stmt_id)
            if self_scope:
                scope_id = self_scope.scope_id
        return scope_id

    def save_unit_symbol_name_to_decl_ids(self, unit_id, symbol_name_to_decl_ids):
        return self._symbol_name_to_decl_ids_loader.save(unit_id, symbol_name_to_decl_ids)

    def get_unit_symbol_name_to_decl_ids(self, unit_id):
        return self._symbol_name_to_decl_ids_loader.get_item_by_id(unit_id)

    def save_entry_points(self, entry_points):
        return self._entry_points_loader.save(entry_points)

    def get_entry_points(self):
        return self._entry_points_loader.get_entry_points()

    def export_entry_points(self):
        return self._entry_points_loader.export()

    def get_method_cfg(self, method_id):
        return self._cfg_loader.get_item_by_id(method_id)

    def save_method_cfg(self, method_id, cfg):
        return self._cfg_loader.save(method_id, cfg)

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
        self._symbol_state_space_p1_decoded_cache.remove(method_id)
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
        p1_only_loaders = (
            self._stmt_status_p1_loader,
            self._symbol_state_space_p1_loader,
            self._defined_states_p1_loader,
            self._defined_symbols_p1_loader,
            self._used_symbols_loader,
            self._symbol_bit_vector_manager_p1_loader,
        )
        for sub_loader in (
            *p1_only_loaders,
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
            self._cfg_loader,
            self._scope_id_to_available_scope_ids_loader,
            self._symbol_name_to_scope_ids_loader,
            self._symbol_name_to_decl_ids_loader,
            self._scope_id_to_symbol_info_loader,
            self._unit_id_to_export_symbols_loader,
        ):
            sub_loader.export()
            sub_loader.bundle_cache.clean()
            sub_loader.item_cache.clean()

        for sub_loader in (*p1_only_loaders, self._symbol_state_space_summary_p2_loader):
            if sub_loader.decoded_cache is not None:
                sub_loader.decoded_cache.clean()

        self._symbol_state_space_p1_decoded_cache.clean()
        self._method_gir_viewer_cache.clean()
        self.method_body_cache.clean()
        self.stmt_gir_cache.clean()

    def evict_p1_decoded_method(self, method_id):
        """Drop per-method P1 decoded entries once P2 finishes initializing the method."""
        for sub_loader in (
            self._stmt_status_p1_loader,
            self._symbol_state_space_p1_loader,
            self._defined_symbols_p1_loader,
            self._defined_states_p1_loader,
            self._used_symbols_loader,
        ):
            if sub_loader.decoded_cache is not None:
                sub_loader.decoded_cache.remove(method_id)

    def save_symbol_state_space_summary_p2(self, method_id, summary):
        return self._symbol_state_space_summary_p2_loader.save(method_id, summary)

    def get_symbol_state_space_summary_p2(self, method_id, copy_on_hit=None):
        return self._symbol_state_space_summary_p2_loader.get_item_by_id(
            method_id, copy_on_hit=copy_on_hit
        )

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
        return self._method_summary_instance_loader.get(context_id)

    def save_method_summary_instance(self, context_id, instance):
        return self._method_summary_instance_loader.save(context_id, instance)

    def get_parameter_mapping_p2(self, call_site):
        return self._callee_parameter_mapping_p2_loader.get_item_by_id(call_site)

    def save_parameter_mapping_p2(self, call_site, mapping):
        return self._callee_parameter_mapping_p2_loader.save(call_site, mapping)

    def get_parameter_mapping_p3(self, call_site):
        return self._callee_parameter_mapping_p3_loader.get_item_by_id(call_site)

    def save_parameter_mapping_p3(self, call_site, mapping):
        return self._callee_parameter_mapping_p3_loader.save(call_site, mapping)
