#!/usr/bin/env python3

import os

from lian.config import config, schema
from lian.util.loader.facade_gir_mixin import LoaderGIRAndIndexMixin
from lian.util.loader.facade_query_mixin import LoaderQueryMixin
from lian.util.loader.facade_semantic_mixin import LoaderSemanticMixin
from lian.util.loader.frontend_loaders import (
    ModuleSymbolsLoader,
    UniqueSymbolIDAssignerLoader,
    UnitGIRLoader,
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
from lian.util.loader.index_loaders import (
    CallStmtIDToCallFormatInfoLoader,
    ClassIDToFieldIDLoader,
    ClassIDToMembersLoader,
    ClassIDToMethodIDLoader,
    ClassIDToMethodsLoader,
    ClassIDToStmtIDLoader,
    ClassIdToNameLoader,
    EntryPointsLoader,
    ExternalSymbolIDCollectionLoader,
    GroupedMethodsLoader,
    MethodIDToMethodDeclFormatLoader,
    MethodIDToMethodNameLoader,
    MethodIDToParameterIDLoader,
    MethodIDToStmtIDLoader,
    ScopeHierarchyLoader,
    ScopeIDToAvailableScopeIDsLoader,
    ScopeIDToSymbolInfoLoader,
    StmtIDToScopeIDLoader,
    SymbolNameToDeclIDsLoader,
    SymbolNameToScopeIDsLoader,
    UnitIDToClassIDLoader,
    UnitIDToExportSymbolsLoader,
    UnitIDToImportStmtIDLoader,
    UnitIDToMethodIDLoader,
    UnitIDToNamespaceIDLoader,
    UnitIDToStmtIDLoader,
    UnitIDToVariableIDLoader,
    UnitSymbolDeclSummaryLoader,
)
from lian.util.loader.state_loaders import (
    BitVectorManagerLoader,
    MethodStateToDefinedLoader,
    MethodSymbolToDefinedLoader,
    MethodSymbolToUsedLoader,
    StmtStatusLoader,
    SymbolStateSpaceLoader,
)
from lian.util.loader.summary_loaders import (
    CalleeParameterMapping,
    MethodDefUseSummaryLoader,
    MethodInternalCalleesLoader,
    MethodSummaryLoader,
)
from lian.util import util


class Loader(LoaderGIRAndIndexMixin, LoaderSemanticMixin, LoaderQueryMixin):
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

        self._class_id_to_class_name_loader = ClassIdToNameLoader(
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
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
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
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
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
            max_bytes=config.STMT_STATUS_MAX_BYTES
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
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            decoded_max_size=config.P2_DECODED_STMT_STATUS_MAX_STMTS,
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
            max_bytes=config.S2SPACE_MAX_BYTES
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
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            decoded_max_size=config.P2_DECODED_SPACE_MAX_ITEMS,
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

        self._method_summary_template_instance = MethodSummaryLoader(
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
            config.P1_BUNDLE_CACHE_CAPACITY
        )

        self._defined_symbols_p2_loader = MethodSymbolToDefinedLoader(
            options,
            [],
            os.path.join(self.semantic_p2_path, config.DEFINED_SYMBOLS_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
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
            config.P1_BUNDLE_CACHE_CAPACITY
        )

        self._defined_states_p2_loader = MethodStateToDefinedLoader(
            options,
            [],
            os.path.join(self.semantic_p2_path, config.DEFINED_STATES_PATH_P2),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY,
            cache_on_export=False,
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
        )

        self._used_symbols_loader = MethodSymbolToUsedLoader(
            options,
            [],
            os.path.join(self.semantic_p1_path, config.USED_SYMBOLS_PATH),
            config.LRU_CACHE_CAPACITY,
            config.P1_BUNDLE_CACHE_CAPACITY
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
            decoded_cache_capacity=config.P2_DECODED_CACHE_CAPACITY,
            copy_on_hit=True,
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
            os.path.join(self.semantic_p2_path, config.CALLEE_PARAMETER_MAPPING_BUNDLE_PATH_P3),
            config.LRU_CACHE_CAPACITY,
            config.P2_BUNDLE_CACHE_CAPACITY
        )

        self.method_header_cache = util.LRUCache(config.METHOD_HEADER_CACHE_CAPABILITY)
        self._method_decl_parameters_cache = util.LRUCache(
            config.METHOD_HEADER_CACHE_CAPABILITY
        )
        self.method_body_cache = util.LRUCache(config.METHOD_BODY_CACHE_CAPABILITY)
        self._method_gir_viewer_cache = util.LRUCache(config.P2_DECODED_CACHE_CAPACITY)
        self.stmt_scope_cache = util.LRUCache(config.STMT_SCOPE_CACHE_CAPABILITY)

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
