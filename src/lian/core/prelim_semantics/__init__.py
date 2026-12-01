#!/usr/bin/env python3

import builtins

if not hasattr(builtins, "profile"):
    def _noop_profile(func):
        return func
    builtins.profile = _noop_profile

stmt_counts = 0

from lian.core.prelim_semantics.analyzer import P2PrelimSemanticAnalysis
from lian.core.prelim_semantics.reachability import ReachabilityMixin
from lian.core.prelim_semantics.summary_builder import SummaryBuilderMixin

__all__ = [
    "P2PrelimSemanticAnalysis",
    "ReachabilityMixin",
    "SummaryBuilderMixin",
    "stmt_counts",
]
