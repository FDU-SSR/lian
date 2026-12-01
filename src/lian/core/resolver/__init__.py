#!/usr/bin/env python3

from lian.config import config
from lian.util import util
from lian.util.loader import Loader
from lian.core.resolver.state_resolution import StateResolutionMixin
from lian.core.resolver.summary_resolution import SummaryResolutionMixin
from lian.core.resolver.symbol_lookup import SymbolLookupMixin


class Resolver(SymbolLookupMixin, StateResolutionMixin, SummaryResolutionMixin):
    def __init__(self, options, event_manager, loader):
        self.options = options
        self.loader:Loader = loader
        self.event_manager = event_manager
        self.file_path_to_unit_ids = {}

        # Please note that the variable decls in class scope should not be included
        self.unit_id_to_variable_dec_summary = {}
        self.variable_id_to_scope = {}

        self.implicit_root_scopes_cache = util.LRUCache(config.IMPLICIT_ROOT_SCOPES_CACHE_CAPACITY)

        self.ras_result_cache = {}

__all__ = [
    "Resolver",
    "StateResolutionMixin",
    "SummaryResolutionMixin",
    "SymbolLookupMixin",
]
