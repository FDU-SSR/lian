#!/usr/bin/env python3

import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from tests import _bootstrap  # noqa: F401

from lian import common_structs as common_structure
from lian.core.stmt_states import StmtStates


class TestStmtStates(unittest.TestCase):
    def test_ignores_missing_field_state_indexes_when_resolving_anything(self):
        analysis = StmtStates.__new__(StmtStates)
        analysis.frame = SimpleNamespace(
            symbol_state_space=common_structure.SymbolStateSpace()
        )
        analysis.resolver = SimpleNamespace(
            resolve_anything_in_summary_generation=Mock()
        )

        analysis.resolve_anything_in_arg_fields(
            {"field": {0}},
            stmt_id=1,
            parameter_symbol_id=2,
            callee_id=3,
            deferred_index_updates=set(),
        )

        analysis.resolver.resolve_anything_in_summary_generation.assert_not_called()
