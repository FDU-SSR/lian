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
    ToDict,
    BasicSpace,
    BasicGraph,
    BasicGraphWithSelfCircle,
    MultipleDirectedGraph,
    SimpleWorkList,
    SimpleSet,
    CFGNode,
    ControlFlowGraph,
    UnionFind,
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
    LastSymbolDefNode,
    StmtStatus,
    BitVectorManager,
    SymbolGraph,
    StateGraph,
)

from lian.common_structs.call_path import (
    MethodCall,
    BasicCallGraph,
    CallGraph,
    CGNode,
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
    DeferedIndexUpdate,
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
    ImportStmtInfo,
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
    "ToDict",
    "BasicSpace",
    "BasicGraph",
    "BasicGraphWithSelfCircle",
    "MultipleDirectedGraph",
    "SimpleWorkList",
    "SimpleSet",
    "CFGNode",
    "ControlFlowGraph",
    "UnionFind",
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
    "LastSymbolDefNode",
    "StmtStatus",
    "BitVectorManager",
    "SymbolGraph",
    "StateGraph",
    "MethodCall",
    "BasicCallGraph",
    "CallGraph",
    "CGNode",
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
    "DeferedIndexUpdate",
    "MethodSummaryInstance",
    "MethodInternalCallee",
    "SummaryData",
    "StateFlowGraph",
    "SFGNode",
    "SFGEdge",
    "ImportStmtInfo",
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
