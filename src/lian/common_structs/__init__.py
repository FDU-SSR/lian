#!/usr/bin/env python3

import builtins

if not hasattr(builtins, "profile"):
    def _noop_profile(func):
        return func
    builtins.profile = _noop_profile

from lian.config.constants import (
    ACCESS_POINT_KIND,
    BUILTIN_OR_CUSTOM_DATA_TYPE,
    CALLEE_TYPE,
    CONDITION_FLAG,
    EXPORT_NODE_TYPE,
    EXTERNAL_KEY_STATE_TYPE,
    LIAN_INTERNAL,
    LIAN_SYMBOL_KIND,
    SFG_EDGE_KIND,
    SFG_NODE_KIND,
    STATE_TYPE_KIND,
    SYMBOL_OR_STATE,
)
from lian.common_structs.graph import (
    BasicElement,
    BasicSpace,
    BasicGraph,
    BasicGraphWithSelfCircle,
    SimpleWorkList,
    SimpleSet,
    CFGNode,
    ControlFlowGraph,
)

from lian.common_structs.state_space import (
    global_state_id,
    _EMPTY_FROZENSET,
    AccessPoint,
    State,
    Symbol,
    ParameterMapping,
    ShiftIndexResult,
    SymbolStateSpace,
)

from lian.common_structs.dataflow import (
    StateDefNode,
    SymbolDefNode,
    StmtStatus,
    BitVectorManager,
    SymbolGraph,
)

from lian.common_structs.call_path import (
    MethodCall,
    BasicCallGraph,
    CallGraph,
    MethodCallArguments,
    MethodDeclParameters,
    Argument,
    Parameter,
    CallSite,
    CallPath,
    TrieNode,
    PathTrie,
    PathManager,
)

from lian.common_structs.summary import (
    SimplyGroupedMethodTypes,
    MethodDefUseSummary,
    _copy_int_set_dict,
    MethodSummaryTemplate,
    DeferredIndexUpdate,
    MethodSummaryInstance,
    MethodInternalCallee,
    SummaryData,
)

from lian.common_structs.sfg import (
    StateFlowGraph,
    NullStateFlowGraph,
    SFGNode,
    SFGEdge,
)

from lian.common_structs.scope import (
    Scope,
    ScopeSpace,
    SourceSymbolScopeInfo,
    UnitSymbolDeclSummary,
    SymbolNodeInImportGraph,
    MethodInClass,
    TypeNode,
    TypeGraphEdge,
    CountStmtDefStateNode,
)

from lian.common_structs.frame import (
    InterruptionData,
    P2ResultFlag,
    MetaComputeFrame,
    ComputeFrame,
    ComputeFrameStack,
)

__all__ = [
    "BasicElement",
    "BasicSpace",
    "BasicGraph",
    "BasicGraphWithSelfCircle",
    "SimpleWorkList",
    "SimpleSet",
    "CFGNode",
    "ControlFlowGraph",
    "global_state_id",
    "_EMPTY_FROZENSET",
    "AccessPoint",
    "State",
    "Symbol",
    "ParameterMapping",
    "ShiftIndexResult",
    "SymbolStateSpace",
    "StateDefNode",
    "SymbolDefNode",
    "StmtStatus",
    "BitVectorManager",
    "SymbolGraph",
    "MethodCall",
    "BasicCallGraph",
    "CallGraph",
    "MethodCallArguments",
    "MethodDeclParameters",
    "Argument",
    "Parameter",
    "CallSite",
    "CallPath",
    "TrieNode",
    "PathTrie",
    "PathManager",
    "SimplyGroupedMethodTypes",
    "MethodDefUseSummary",
    "_copy_int_set_dict",
    "MethodSummaryTemplate",
    "DeferredIndexUpdate",
    "MethodSummaryInstance",
    "MethodInternalCallee",
    "SummaryData",
    "StateFlowGraph",
    "SFGNode",
    "SFGEdge",
    "Scope",
    "ScopeSpace",
    "SourceSymbolScopeInfo",
    "UnitSymbolDeclSummary",
    "SymbolNodeInImportGraph",
    "MethodInClass",
    "TypeNode",
    "TypeGraphEdge",
    "CountStmtDefStateNode",
    "InterruptionData",
    "P2ResultFlag",
    "MetaComputeFrame",
    "ComputeFrame",
    "ComputeFrameStack",
]
