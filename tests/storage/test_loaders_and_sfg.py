#!/usr/bin/env python3

import json
import os
import tempfile
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace

import networkx as nx
import numpy as np
import pandas as pd

from tests import _bootstrap  # noqa: F401

from lian import common_structs as common_structure
from lian.common_structs import (
    AccessPoint,
    BitVectorManager,
    CallSite,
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
from lian.config import config, schema
from lian.config.constants import (
    ACCESS_POINT_KIND,
    ANALYSIS_PHASE_ID,
    LIAN_INTERNAL,
    SFG_EDGE_KIND,
    SFG_NODE_KIND,
    STATE_TYPE_KIND,
)
from lian.core.stmt_states import StmtStates
from lian.util import util
from lian.util.data_model import DataModel, Row
from lian.util.loader import (
    GeneralLoader,
    Loader,
    StateFlowGraphLoader,
    StmtStatusLoader,
    SymbolStateSpaceLoader,
)
from lian.util.loader.base import _iter_loader_columns
from lian.util.loader.basic_loaders import (
    ClassIDToMembersLoader,
    ScopeIDToSymbolInfoLoader,
    StmtIDToScopeIDLoader,
    SymbolNameToScopeIDsLoader,
    UnitIDToStmtIDLoader,
)
from lian.util.loader.metadata_store import MetadataStore
from lian.util.loader.semantic_loaders import (
    BitVectorManagerLoader,
    MethodSymbolToDefinedLoader,
    MethodSymbolToUsedLoader,
)


class TestSimpleWorkList(unittest.TestCase):
    def test_fifo_uses_constant_time_queue_without_changing_order(self):
        worklist = common_structure.SimpleWorkList([3, 1, 2, 1])

        self.assertIsInstance(worklist.work_list, deque)
        self.assertEqual([worklist.pop(), worklist.pop(), worklist.pop()], [3, 1, 2])

    def test_fifo_insert_to_first_preserves_priority(self):
        worklist = common_structure.SimpleWorkList([2, 3])

        worklist.insert_to_first(1)

        self.assertEqual([worklist.pop(), worklist.pop(), worklist.pop()], [1, 2, 3])


class TestStateFlowGraphStateIndex(unittest.TestCase):
    def test_tracks_state_nodes_from_both_edge_ends(self):
        graph = common_structure.StateFlowGraph(method_id=1)
        source_state = common_structure.SFGNode(
            node_type=common_structure.SFG_NODE_KIND.STATE, index=10, node_id=1
        )
        target_state = common_structure.SFGNode(
            node_type=common_structure.SFG_NODE_KIND.STATE, index=20, node_id=2
        )

        graph.add_edge(source_state, target_state)

        self.assertEqual(graph.state_index_to_nodes[10], {source_state})
        self.assertEqual(graph.state_index_to_nodes[20], {target_state})

    def test_keeps_all_distinct_state_nodes_for_an_index_without_duplicates(self):
        graph = common_structure.StateFlowGraph(method_id=1)
        first_state = common_structure.SFGNode(
            node_type=common_structure.SFG_NODE_KIND.STATE, index=10, node_id=1
        )
        second_state = common_structure.SFGNode(
            node_type=common_structure.SFG_NODE_KIND.STATE, index=10, node_id=2
        )
        target_symbol = common_structure.SFGNode(
            node_type=common_structure.SFG_NODE_KIND.SYMBOL, index=30, node_id=3
        )

        graph.add_edge([first_state, second_state, first_state], target_symbol)

        self.assertEqual(graph.state_index_to_nodes[10], {first_state, second_state})
        self.assertNotIn(30, graph.state_index_to_nodes)


class TestSearchGraph(unittest.TestCase):
    def setUp(self):
        graph = nx.MultiDiGraph()
        graph.add_edge(11, 1)
        graph.add_edge(12, 1)
        graph.add_edge(1, 2)
        graph.add_edge(21, 2)
        graph.add_edge(22, 2)
        graph.add_edge(211, 21)
        graph.add_edge(212, 21)
        graph.add_edge(2, 3)

        # 3 -> 2 -> 21 -> 211
        #              -> 212
        #        -> 22
        #        -> 1  -> 11
        #              -> 12

        self.result = {
            1: False,
            11: [11],
            12: [12],
            2: False,
            21: False,
            211: True,
            212: True,
            22: None,
            3: None,
        }

        self.graph = graph

    def test_backward_search(self):
        result = self.result
        class Test:
            def test(self, node):
                nonlocal result
                return result.get(node)

        search = common_structure.BasicGraph()
        search.graph = self.graph
        self.assertEqual(search.backward_search(3, Test().test), {11, 12, 211, 212})


class TestLoaderCachingAndIsolation(unittest.TestCase):
    def test_general_loader_cache_on_export_false_does_not_retain_bundle(self):
        class DummyLoader(GeneralLoader):
            def flatten_item_when_saving(self, _id, item_content):
                return [{"method_id": _id, "val": item_content}]

            def query_flattened_item_when_loading(self, _id, bundle_data):
                return bundle_data.query_index_column_value("method_id", _id)

        with tempfile.TemporaryDirectory(prefix="lian_loader_cache_") as tmp_dir:
            summary_path = os.path.join(tmp_dir, "dummy")
            loader = DummyLoader(
                options=SimpleNamespace(),
                item_schema=["method_id", "val"],
                bundle_path_summary=summary_path,
                item_cache_capacity=4,
                bundle_cache_capacity=4,
                cache_on_export=False,
            )
            loader.save(1, "hello")
            loader.export()

            self.assertTrue(os.path.exists(f"{summary_path}.bundle0"))
            self.assertEqual(len(loader.bundle_cache.cache), 0)

    def test_p2_decoded_cache_copy_isolation_and_invalidation(self):
        with tempfile.TemporaryDirectory(prefix="lian_p2_decoded_") as tmp_dir:
            options = SimpleNamespace(workspace=os.path.join(tmp_dir, "lian_workspace"))
            os.makedirs(os.path.join(options.workspace, config.FRONTEND_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P1_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P2_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P3_DIR), exist_ok=True)
            loader = Loader(options)

            sp = SymbolStateSpace()
            sp.add(State(stmt_id=1, value="x"))
            loader.save_symbol_state_space_summary_p2(101, sp)

            node_a = SymbolDefNode(index=0, symbol_id=10, stmt_id=2)
            node_b = SymbolDefNode(index=1, symbol_id=11, stmt_id=4)
            node_c = SymbolDefNode(index=2, symbol_id=12, stmt_id=8)

            g = nx.DiGraph()
            g.add_edge(1, node_a)
            loader.save_method_symbol_graph_p2(101, g)

            # Mutate returned space summary and graph; cached copies must stay isolated.
            sp1 = loader.get_symbol_state_space_summary_p2(101)
            sp1.old_index_to_new_index[0] = 999
            sp2 = loader.get_symbol_state_space_summary_p2(101)
            self.assertNotIn(0, sp2.old_index_to_new_index)

            g1 = loader.get_method_symbol_graph_p2(101)
            g1.add_edge(3, node_b)
            g2 = loader.get_method_symbol_graph_p2(101)
            self.assertFalse(g2.has_edge(3, node_b))

            # Invalidation on re-save
            g_new = nx.DiGraph()
            g_new.add_edge(7, node_c)
            loader.save_method_symbol_graph_p2(101, g_new)
            g3 = loader.get_method_symbol_graph_p2(101)
            self.assertTrue(g3.has_edge(7, node_c))
            self.assertFalse(g3.has_edge(1, node_a))


class TestSimpleWorkListPriorityHeap(unittest.TestCase):
    def test_diamond_cfg_pops_in_reverse_postorder_and_supports_init_data(self):
        from lian.common_structs import SimpleWorkList

        cfg = nx.DiGraph()
        cfg.add_edges_from([(1, 2), (1, 3), (2, 4), (3, 4)])

        wl = SimpleWorkList(graph=cfg)
        wl.add([4, 3, 2, 1])
        popped = [wl.pop(), wl.pop(), wl.pop(), wl.pop()]
        self.assertEqual(popped[0], 1)
        self.assertEqual(set(popped[1:3]), {2, 3})
        self.assertEqual(popped[3], 4)

        wl_init = SimpleWorkList(init_data=[4, 2, 1], graph=cfg)
        self.assertEqual([wl_init.pop(), wl_init.pop(), wl_init.pop()], [1, 2, 4])

    def test_insert_to_first_preempts_entry_node_in_priority_mode(self):
        from lian.common_structs import SimpleWorkList

        cfg = nx.DiGraph()
        cfg.add_edges_from([(1, 2), (2, 3)])
        wl = SimpleWorkList(graph=cfg)
        wl.add([2, 1])
        wl.insert_to_first(99)
        self.assertEqual(wl.peek(), 99)
        self.assertEqual(wl.pop(), 99)
        self.assertEqual(wl.pop(), 1)
        self.assertEqual(wl.pop(), 2)


class TestSFGFastEdgeAndSerialization(unittest.TestCase):
    def test_sfg_serialize_node_and_edge_match_json_dumps_byte_for_byte(self):
        from lian.util.loader import StateFlowGraphLoader

        sfg_loader = StateFlowGraphLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        nodes = [
            SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=10, index=2, node_id=30, context=5, name="ep"),
            SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=11, index=3, node_id=31, name='a"b\\c\n中文'),
            SFGNode(
                node_type=SFG_NODE_KIND.STATE,
                def_stmt_id=12,
                index=4,
                node_id=32,
                access_path=[AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="f", state_id=32)],
            ),
            SFGNode(
                node_type=SFG_NODE_KIND.STMT,
                def_stmt_id=13,
                name="",
                stmt=SimpleNamespace(operation="assign_stmt", start_row=9, target="a", operand="b", operator="", operand2="", to_dict=lambda: {"operation": "assign_stmt"}),
            ),
        ]
        for node in nodes:
            self.assertEqual(
                sfg_loader._serialize_node(node),
                json.dumps(node.to_tuple(), default=sfg_loader._json_default),
            )

        edges = [
            SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1, round=2, pos=3, name=""),
            SFGEdge(edge_type=SFG_EDGE_KIND.STATE_INCLUSION, stmt_id=2, round=1, pos=-1, name='k"1\\中'),
        ]
        for edge in edges:
            self.assertEqual(
                sfg_loader._serialize_edge(edge),
                json.dumps(edge.to_tuple(), default=sfg_loader._json_default),
            )

    def test_sfg_add_edge_fast_path_and_list_path_index_states_identically(self):
        sfg = StateFlowGraph(method_id=1)
        s_sym = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=10, name="x")
        s_st1 = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=2, index=1, node_id=20)
        s_st2 = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=3, index=2, node_id=21)
        e = SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=2)

        sfg.add_edge(s_sym, s_st1, e)
        sfg.add_edge([s_st1, s_st2], s_sym, e)
        self.assertTrue(sfg.graph.has_edge(s_sym, s_st1))
        self.assertTrue(sfg.graph.has_edge(s_st2, s_sym))
        self.assertEqual(sfg.state_index_to_nodes[1], {s_st1})
        self.assertEqual(sfg.state_index_to_nodes[2], {s_st2})


class TestActiveBundleUnflattenAndSFGStmtCache(unittest.TestCase):
    def test_active_bundle_unflatten_matches_exported_disk_across_loaders(self):
        from lian.util.loader import (
            BitVectorManagerLoader,
            CFGLoader,
            Loader,
            MethodStateToDefinedLoader,
            MethodSymbolToDefinedLoader,
            StmtStatusLoader,
            SymbolGraphLoader,
            SymbolStateSpaceLoader,
        )
        from lian.config import schema

        with tempfile.TemporaryDirectory(prefix="lian_active_unflatten_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            sym_node = SymbolDefNode(index=0, symbol_id=10, stmt_id=5)
            st_node = StateDefNode(index=1, state_id=20, stmt_id=6)

            # 1. StmtStatusLoader (active non-empty and empty, then exported)
            ss_loader = StmtStatusLoader(options, [], os.path.join(tmp_dir, "ss"), 8, 4, cache_on_export=False, max_rows=1000)
            ss_map = {5: StmtStatus(stmt_id=5, defined_symbol=0, used_symbols=[1], in_symbol_bits={sym_node}, out_symbol_bits={sym_node}, defined_states={1}, in_state_bits={st_node}, out_state_bits={st_node}, field_name="f")}
            ss_loader.save(1, ss_map)
            ss_loader.save(2, {})
            self.assertIsNone(ss_loader.active_bundle[1].data_model)
            active_ss = ss_loader.get_item_by_id(1)
            self.assertEqual(ss_loader.get_item_by_id(2), {})
            self.assertIsNone(ss_loader.active_bundle[1].data_model)
            ss_loader.export()
            disk_ss = ss_loader.get_item_by_id(1)
            self.assertEqual(active_ss[5].in_symbol_bits, disk_ss[5].in_symbol_bits)
            self.assertEqual(active_ss[5].in_state_bits, disk_ss[5].in_state_bits)
            self.assertEqual(active_ss[5].field_name, disk_ss[5].field_name)
            self.assertEqual(ss_loader.get_item_by_id(2), {})

            # 2. SymbolStateSpaceLoader
            sp_loader = SymbolStateSpaceLoader(options, [], os.path.join(tmp_dir, "sp"), 8, 4, cache_on_export=False, max_rows=1000)
            sp = SymbolStateSpace()
            sp.add(Symbol(stmt_id=5, symbol_id=10, name="x", states={1}))
            sp.add(State(stmt_id=6, state_id=20, data_type="int", value="7", fields={"k": {1}}, array=[{1}], tangping_elements={1}, access_path=[AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="k", state_id=20)]))
            sp_loader.save(1, sp)
            sp_loader.save(2, SymbolStateSpace())
            active_sp = sp_loader.get_item_by_id(1)
            self.assertEqual(len(sp_loader.get_item_by_id(2)), 0)
            self.assertIsNone(sp_loader.active_bundle[1].data_model)
            sp_loader.export()
            disk_sp = sp_loader.get_item_by_id(1)
            self.assertEqual(len(active_sp), len(disk_sp))
            self.assertEqual(active_sp[0].states, disk_sp[0].states)
            self.assertEqual(active_sp[1].fields, disk_sp[1].fields)
            self.assertEqual(active_sp[1].access_path, disk_sp[1].access_path)

            # 3. CFGLoader
            cfg_loader = CFGLoader(options, schema.control_flow_graph_schema, os.path.join(tmp_dir, "cfg"), 8, 4, max_rows=1000)
            g = nx.MultiDiGraph()
            g.add_edge(5, 6, weight=1)
            cfg_loader.save(1, g)
            active_cfg = cfg_loader.get_item_by_id(1)
            self.assertIsNone(cfg_loader.active_bundle[1].data_model)
            cfg_loader.export()
            disk_cfg = cfg_loader.get_item_by_id(1)
            self.assertEqual(list(active_cfg.edges(data="weight")), list(disk_cfg.edges(data="weight")))

            # 4. BitVectorManagerLoader (symbol vs state loaders)
            sym_bv_loader = BitVectorManagerLoader(options, [], os.path.join(tmp_dir, "sbv"), 8, 4, max_rows=1000)
            sym_bvm = BitVectorManager()
            sym_bvm.init({sym_node})
            sym_bv_loader.save(1, sym_bvm)
            active_sbvm = sym_bv_loader.get_item_by_id(1)
            self.assertIsNone(sym_bv_loader.active_bundle[1].data_model)
            sym_bv_loader.export()
            self.assertEqual(active_sbvm.bit_pos_to_id, sym_bv_loader.get_item_by_id(1).bit_pos_to_id)

            st_bv_loader = BitVectorManagerLoader(options, [], os.path.join(tmp_dir, "stbv"), 8, 4, max_rows=1000)
            st_bvm = BitVectorManager()
            st_bvm.init({st_node})
            st_bv_loader.save(1, st_bvm)
            active_stbvm = st_bv_loader.get_item_by_id(1)
            self.assertIsNone(st_bv_loader.active_bundle[1].data_model)
            st_bv_loader.export()
            self.assertEqual(active_stbvm.bit_pos_to_id, st_bv_loader.get_item_by_id(1).bit_pos_to_id)

            # 5. MethodSymbolToDefinedLoader
            ms_loader = MethodSymbolToDefinedLoader(options, [], os.path.join(tmp_dir, "ms"), 8, 4, max_rows=1000)
            ms_loader.save(1, {10: {sym_node}})
            ms_loader.save(2, {10: {5, 6}})
            active_ms1 = ms_loader.get_item_by_id(1)
            active_ms2 = ms_loader.get_item_by_id(2)
            self.assertIsNone(ms_loader.active_bundle[1].data_model)
            ms_loader.export()
            self.assertEqual(active_ms1, ms_loader.get_item_by_id(1))
            self.assertEqual(active_ms2, ms_loader.get_item_by_id(2))

            # 6. MethodStateToDefinedLoader
            mst_loader = MethodStateToDefinedLoader(options, [], os.path.join(tmp_dir, "mst"), 8, 4, max_rows=1000)
            mst_loader.save(1, {20: {st_node}})
            mst_loader.save(2, {})
            active_mst1 = mst_loader.get_item_by_id(1)
            self.assertEqual(mst_loader.get_item_by_id(2), {})
            self.assertIsNone(mst_loader.active_bundle[1].data_model)
            mst_loader.export()
            self.assertEqual(active_mst1, mst_loader.get_item_by_id(1))

            # 7. SymbolGraphLoader
            sg_loader = SymbolGraphLoader(options, schema.symbol_graph_schema_p2, os.path.join(tmp_dir, "sg"), 8, 4, max_rows=1000, copy_on_hit=True)
            sg = nx.DiGraph()
            sg.add_edge(5, sym_node, weight=1)
            sg.add_edge(sym_node, 6, weight=2)
            sg_loader.save(1, sg)
            active_sg = sg_loader.get_item_by_id(1)
            self.assertIsNone(sg_loader.active_bundle[1].data_model)
            sg_loader.export()
            disk_sg = sg_loader.get_item_by_id(1)
            self.assertEqual(set(active_sg.edges(data="weight")), set(disk_sg.edges(data="weight")))

            # 8. Loader.get_symbol_state_space_p1_copy bypasses DataModel when in active_bundle
            top_loader = Loader(options)
            top_loader.save_symbol_state_space_p1(101, sp)
            c1 = top_loader.get_symbol_state_space_p1_copy(101)
            self.assertIsNone(top_loader._symbol_state_space_p1_loader.active_bundle[101].data_model)
            self.assertEqual(len(c1), 2)
            c1[0].states.add(999)
            c2 = top_loader.get_symbol_state_space_p1_copy(101)
            self.assertEqual(c2[0].states, {1})

    def test_sfg_loader_serializes_access_path_and_caches_stmt_byte_identically(self):
        from lian.util.loader import StateFlowGraphLoader
        from lian.util.data_model import DataModel

        sfg_loader = StateFlowGraphLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        dm = DataModel([{"stmt_id": 7, "operation": "assign_stmt", "start_row": 12, "target": "a", "operand": "b"}])
        row_stmt = dm.access(0)
        nodes = [
            SFGNode(
                node_type=SFG_NODE_KIND.STATE,
                def_stmt_id=10,
                index=1,
                node_id=20,
                access_path=[
                    AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key='f"x', state_id=21),
                    AccessPoint(kind=ACCESS_POINT_KIND.ARRAY_ELEMENT, key=3, state_id=22),
                ],
            ),
            SFGNode(
                node_type=SFG_NODE_KIND.STMT,
                def_stmt_id=7,
                name="assign_stmt",
                context=55,
                stmt=row_stmt,
            ),
            SFGNode(
                node_type=SFG_NODE_KIND.STMT,
                def_stmt_id=8,
                name="fallback_nan",
                stmt=SimpleNamespace(operation="return_stmt", start_row=float("nan"), name="x", target="x", to_dict=lambda: {"operation": "return_stmt"}),
            ),
        ]
        for node in nodes:
            expected = json.dumps(node.to_tuple(), default=sfg_loader._json_default)
            self.assertEqual(sfg_loader._serialize_node(node), expected)
            # Second call hits _stmt_json_cache for row_stmt and matches byte-for-byte
            self.assertEqual(sfg_loader._serialize_node(node), expected)

        self.assertTrue(sfg_loader._stmt_json_cache.contain(id(row_stmt)))
        sfg_loader.export()
        self.assertFalse(sfg_loader._stmt_json_cache.contain(id(row_stmt)))


class TestDirtyFlagExportSkipping(unittest.TestCase):
    def test_dirty_flags_skip_redundant_exports_and_reexport_on_save(self):
        from unittest.mock import patch
        from lian.util.loader import (
            ClassIDToMethodsLoader,
            MethodIDToMethodNameLoader,
            ModuleSymbolsLoader,
            StmtIDToScopeIDLoader,
            StmtStatusLoader,
            UnitIDToMethodIDLoader,
            UnitIDToStmtIDLoader,
        )
        from lian.util.data_model import DataModel

        with tempfile.TemporaryDirectory(prefix="lian_dirty_export_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            calls = []
            orig_save = DataModel.save

            def _counting_save(dm_self, path):
                calls.append(path)
                return orig_save(dm_self, path)

            with patch.object(DataModel, "save", _counting_save):
                # 1. StmtIDToScopeIDLoader
                scope_loader = StmtIDToScopeIDLoader(os.path.join(tmp_dir, "stmt_scope"))
                scope_loader.export()  # clean -> skipped
                self.assertEqual(calls, [])
                scope_loader.save({10: 1, 11: 1})
                scope_loader.export()
                scope_loader.export()  # second export skipped
                self.assertEqual(calls.count(scope_loader.path), 1)
                restored_scope = StmtIDToScopeIDLoader(scope_loader.path)
                restored_scope.restore()
                self.assertEqual(restored_scope.get(10), 1)
                restored_scope.export()  # restored -> not dirty
                self.assertEqual(calls.count(scope_loader.path), 1)
                scope_loader.save({12: 2})
                scope_loader.export()
                self.assertEqual(calls.count(scope_loader.path), 2)

                # 2. UnitIDToStmtIDLoader & UnitIDToMethodIDLoader & MethodIDToMethodNameLoader
                ustmt = UnitIDToStmtIDLoader(os.path.join(tmp_dir, "ustmt"))
                ustmt.save(1, [5, 6, 7])
                ustmt.export()
                ustmt.export()
                self.assertEqual(calls.count(ustmt.path), 1)

                umeth = UnitIDToMethodIDLoader(os.path.join(tmp_dir, "umeth"))
                umeth.save(1, [10])
                umeth.export()
                umeth.export()
                self.assertEqual(calls.count(umeth.path), 1)
                umeth.add_method_id_to_unit_id(20, 1)
                umeth.export()
                self.assertEqual(calls.count(umeth.path), 2)

                mname = MethodIDToMethodNameLoader(os.path.join(tmp_dir, "mname"))
                mname.save("foo", 10)
                mname.export()
                mname.export()
                self.assertEqual(calls.count(mname.path), 1)

                # 3. ClassIDToMethodsLoader
                cmeth = ClassIDToMethodsLoader(os.path.join(tmp_dir, "cmeth"))
                cmeth.save(1, [SimpleNamespace(unit_id=1, class_id=1, name="m", stmt_id=10)])
                cmeth.export()
                cmeth.export()
                self.assertEqual(calls.count(cmeth.path), 1)

                # 4. ModuleSymbolsLoader
                msym = ModuleSymbolsLoader(options, os.path.join(tmp_dir, "mod"))
                msym.save([{"module_id": 1, "parent_module_id": 0, "symbol_type": 0, "symbol_name": "a", "lang": "python", "unit_path": "a.py"}])
                msym.export()
                msym.export()
                self.assertEqual(calls.count(msym.path), 1)

                # 5. GeneralLoader.export_indexing (initial empty export -> skip repeat -> re-export after save)
                g_loader = StmtStatusLoader(options, [], os.path.join(tmp_dir, "ss"), 8, 4, max_rows=100)
                g_loader.export_indexing()
                g_loader.export_indexing()
                self.assertEqual(calls.count(g_loader.loader_indexing_path), 1)
                g_loader.save(1, {5: StmtStatus(stmt_id=5)})
                g_loader.export()
                g_loader.export_indexing()
                g_loader.export_indexing()
                self.assertEqual(calls.count(g_loader.loader_indexing_path), 2)


class TestCalleeParameterMappingFastPath(unittest.TestCase):
    def test_active_unflatten_json_and_literal_fallback_with_cache_isolation(self):
        from lian.util.loader import CalleeParameterMapping
        from lian.common_structs import CallSite, ParameterMapping

        with tempfile.TemporaryDirectory(prefix="lian_cpm_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            loader = CalleeParameterMapping(
                options, [], os.path.join(tmp_dir, "cpm"), 8, 4, cache_on_export=False, max_rows=100
            )
            cs = CallSite(caller_id=1, call_stmt_id=2, callee_id=3)
            pm = ParameterMapping(
                arg_index_in_space=4,
                arg_state_id=5,
                arg_source_symbol_id=6,
                arg_access_path=[AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="a'b", state_id=7)],
                parameter_symbol_id=8,
                parameter_type=1,
                parameter_access_path=AccessPoint(kind=ACCESS_POINT_KIND.ARRAY_ELEMENT, key="0", state_id=9),
                is_default_value=False,
            )
            loader.save(cs, [pm])
            self.assertIsNone(loader.active_bundle[cs].data_model)
            active_res1 = loader.get_item_by_id(cs)
            self.assertIsNone(loader.active_bundle[cs].data_model)
            self.assertEqual(len(active_res1), 1)
            self.assertEqual(active_res1[0].arg_access_path[0].key, "a'b")
            self.assertEqual(active_res1[0].parameter_access_path.key, "0")

            # Returns isolated copies and invalidates on re-save
            active_res1[0].arg_access_path.clear()
            active_res2 = loader.get_item_by_id(cs)
            self.assertEqual(len(active_res2[0].arg_access_path), 1)

            loader.export()
            disk_res = loader.get_item_by_id(cs)
            self.assertEqual(disk_res[0].arg_access_path, active_res2[0].arg_access_path)
            self.assertEqual(disk_res[0].parameter_access_path, active_res2[0].parameter_access_path)

            pm2 = ParameterMapping(arg_index_in_space=99, arg_state_id=100, arg_source_symbol_id=101, parameter_symbol_id=102)
            loader.save(cs, [pm2])
            self.assertEqual(loader.get_item_by_id(cs)[0].arg_index_in_space, 99)


class TestLoadersAndSFG(unittest.TestCase):
    def test_sfg_normalized_storage_and_legacy_compat(self):
        import os
        import tempfile
        from lian.common_structs import AccessPoint, SFGEdge, SFGNode, StateFlowGraph
        from lian.config import schema
        from lian.config.constants import SFG_EDGE_KIND, SFG_NODE_KIND
        from lian.util.data_model import DataModel, Row
        from lian.util.loader.graph_loaders import StateFlowGraphLoader

        row_schema = {
            "stmt_id": 0,
            "operation": 1,
            "start_row": 2,
            "start_col": 3,
            "end_row": 4,
            "end_col": 5,
        }
        stmt_row = Row((10, "call_stmt", 3, 0, 3, 12), row_schema, 0)
        stmt_node = SFGNode(
            node_type=SFG_NODE_KIND.STMT,
            def_stmt_id=10,
            name="call_stmt",
            stmt=stmt_row,
            context=1,
        )
        sym_nodes = [
            SFGNode(
                node_type=SFG_NODE_KIND.SYMBOL,
                def_stmt_id=i,
                index=i,
                node_id=100 + i,
                name=f"v{i}",
                context=1,
            )
            for i in range(1, 5)
        ]
        state_node = SFGNode(
            node_type=SFG_NODE_KIND.STATE,
            def_stmt_id=20,
            index=20,
            node_id=200,
            context=1,
            access_path=[AccessPoint(kind=1, key="field_a", state_id=200)],
        )

        sfg = StateFlowGraph(42)
        for pos, sym in enumerate(sym_nodes):
            edge = None if pos == 3 else SFGEdge(
                edge_type=SFG_EDGE_KIND.SYMBOL_IS_USED,
                stmt_id=10,
                round=1,
                pos=pos,
                name=f"arg{pos}",
            )
            sfg.add_edge(sym, stmt_node, edge)
        sfg.add_edge(
            stmt_node,
            state_node,
            SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=10, round=1, pos=0, name=""),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = os.path.join(tmpdir, "state_flow_graph")
            loader = StateFlowGraphLoader(
                SimpleNamespace(workspace=tmpdir, debug=False, quiet=True),
                schema.state_flow_graph_schema_p2,
                bundle_path,
                4,
                2,
                cache_on_export=False,
            )

            rows = loader.flatten_item_when_saving(42, sfg.graph)
            self.assertEqual(len(rows), sfg.graph.number_of_nodes() + sfg.graph.number_of_edges())
            node_rows = [r for r in rows if r[1] >= 0]
            edge_rows = [r for r in rows if r[1] < 0]
            self.assertEqual(len(node_rows), 6)
            self.assertEqual(len(edge_rows), 5)
            self.assertEqual(len(rows[0]), len(schema.state_flow_graph_schema_p2))

            loader.save(42, sfg.graph)
            loader.export()
            loader.item_cache.clean()
            loader.bundle_cache.clean()
            if loader.decoded_cache is not None:
                loader.decoded_cache.clean()

            reloaded = loader.get_item_by_id(42)
            self.assertEqual(reloaded.number_of_nodes(), sfg.graph.number_of_nodes())
            self.assertEqual(reloaded.number_of_edges(), sfg.graph.number_of_edges())
            for u, v, data in sfg.graph.edges(data=True):
                self.assertTrue(reloaded.has_edge(u, v))
                self.assertEqual(reloaded.get_edge_data(u, v)["weight"], data["weight"])
            reloaded_stmt = next(n for n in reloaded.nodes() if n.node_type == SFG_NODE_KIND.STMT)
            self.assertEqual(reloaded_stmt.stmt.operation, "call_stmt")
            reloaded_state = next(n for n in reloaded.nodes() if n.node_type == SFG_NODE_KIND.STATE)
            self.assertEqual(len(reloaded_state.access_path), 1)
            self.assertEqual(reloaded_state.access_path[0].key, "field_a")
            self.assertEqual(reloaded_state.access_path[0].state_id, 200)

            legacy_rows = [
                {
                    "method_id": 42,
                    "source_node": loader._serialize_node(u),
                    "edge": loader._serialize_edge(w),
                    "dest_node": loader._serialize_node(v),
                }
                for u, v, w in sfg.graph.edges(data="weight", default=None)
            ]
            legacy_dm = DataModel(legacy_rows, columns=["method_id", "source_node", "edge", "dest_node"])
            legacy_graph = loader.unflatten_item_dataframe_when_loading(42, legacy_dm)
            self.assertEqual(legacy_graph.number_of_nodes(), sfg.graph.number_of_nodes())
            self.assertEqual(legacy_graph.number_of_edges(), sfg.graph.number_of_edges())
            for u, v, data in sfg.graph.edges(data=True):
                self.assertEqual(legacy_graph.get_edge_data(u, v)["weight"], data["weight"])

    def test_sfg_encode_str_matches_json_dumps_byte_for_byte(self):
        sfg_loader = StateFlowGraphLoader.__new__(StateFlowGraphLoader)
        for cp in range(256):
            s = chr(cp)
            self.assertEqual(sfg_loader._encode_str(s), json.dumps(s))
        for sample in ("", "simple_var", "a\"b\\c\nd\x7f", "中文变量_αβγ"):
            self.assertEqual(sfg_loader._encode_str(sample), json.dumps(sample))

    def test_active_unflatten_loaders_match_dataframe_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            opts = SimpleNamespace()
            s2s = SymbolNameToScopeIDsLoader(opts, [], os.path.join(tmpdir, "s2s"), 8, 2)
            s2s.save(1, {"foo": {10, 11}})
            self.assertEqual(s2s.get_item_by_id(1), {"foo": {10, 11}})

            s2i = ScopeIDToSymbolInfoLoader(opts, [], os.path.join(tmpdir, "s2i"), 8, 2)
            s2i.save(1, {10: {"foo": 100, "bar": 101}})
            self.assertEqual(s2i.get_item_by_id(1), {10: {"foo": 100, "bar": 101}})

            used = MethodSymbolToUsedLoader(opts, [], os.path.join(tmpdir, "used"), 8, 2)
            used.save(7, {55: {1, 2}})
            self.assertEqual(used.get_item_by_id(7), {55: {1, 2}})

    def test_stmt_status_loader_compact_triplets_and_legacy_dict_compat(self):
        sym0 = SymbolDefNode(index=1, symbol_id=10, stmt_id=2)
        state0 = StateDefNode(index=3, state_id=20, stmt_id=4)
        st = StmtStatus(
            stmt_id=5,
            defined_symbol=6,
            used_symbols=[7],
            in_symbol_bits={sym0},
            out_symbol_bits={sym0},
            defined_states={3},
            in_state_bits={state0},
            out_state_bits={state0},
            field_name="f",
        )
        loader = StmtStatusLoader(
            SimpleNamespace(), [], "/tmp/unused_compact", 4, 2, cache_on_export=False
        )
        rows = loader.flatten_item_when_saving(42, {5: st})
        self.assertEqual(rows[0]["in_symbol_bits"], "[[1,10,2]]")
        self.assertEqual(rows[0]["in_state_bits"], "[[3,20,4]]")
        self.assertEqual(rows[0]["in_state_bits"], st.to_dict(42)["in_state_bits"])

        restored_compact = loader.unflatten_item_dataframe_when_loading(42, DataModel(rows))
        self.assertEqual(restored_compact[5].in_symbol_bits, {sym0})
        self.assertEqual(restored_compact[5].in_state_bits, {state0})

        legacy_row = dict(rows[0])
        legacy_row["in_symbol_bits"] = '[{"index": 1, "symbol_id": 10, "stmt_id": 2}]'
        legacy_row["out_symbol_bits"] = '[{"index": 1, "symbol_id": 10, "stmt_id": 2}]'
        legacy_row["in_state_bits"] = '[{"index": 3, "state_id": 20, "stmt_id": 4}]'
        legacy_row["out_state_bits"] = '[{"index": 3, "state_id": 20, "stmt_id": 4}]'
        self.assertLess(len(rows[0]["in_state_bits"]), len(legacy_row["in_state_bits"]))
        restored_legacy = loader.unflatten_item_dataframe_when_loading(42, DataModel([legacy_row]))
        self.assertEqual(restored_legacy[5].in_symbol_bits, {sym0})
        self.assertEqual(restored_legacy[5].in_state_bits, {state0})

    def test_symbol_state_space_loader_columnar_export_matches_roundtrip(self):
        from lian.common_structs import AccessPoint
        from lian.config.constants import ACCESS_POINT_KIND

        with tempfile.TemporaryDirectory(prefix="lian_col_export_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            base_path = os.path.join(tmp_dir, "s2space_p2")
            loader = SymbolStateSpaceLoader(
                options, [], base_path, 4, 2, cache_on_export=False, cache_on_save=False
            )
            sp = SymbolStateSpace()
            s_idx = sp.add(
                State(
                    stmt_id=1,
                    state_id=501,
                    data_type=LIAN_INTERNAL.OBJECT,
                    value="obj",
                    fields={"a": {0}},
                    array=[{0}],
                    tangping_flag=True,
                    tangping_elements={0},
                    access_path=[AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="k", state_id=501)],
                )
            )
            sp.add(Symbol(stmt_id=2, symbol_id=22, source_unit_id=7, name="y", states={s_idx}))

            loader.save(11, sp)
            loader.export()
            loader.bundle_cache.clean()
            loader.item_cache.clean()

            reloaded = loader.get_item_by_id(11)
            self.assertEqual(len(reloaded), 2)
            st = reloaded[0]
            sym = reloaded[1]
            self.assertIsInstance(st, State)
            self.assertEqual(st.state_id, 501)
            self.assertEqual(st.fields, {"a": {0}})
            self.assertEqual(st.array, [{0}])

            # Also verify _find_subsuming_state_index tolerates list-typed array slots after Feather reload
            from lian.common_structs import ComputeFrame, CallGraph
            from lian.events.event_manager import EventManager
            from lian.core.resolver import Resolver

            f_space = SymbolStateSpace()
            l0 = f_space.add(State(stmt_id=1, state_id=601, value="a"))
            l1 = f_space.add(State(stmt_id=1, state_id=602, value="b"))
            a_idx = f_space.add(State(stmt_id=2, state_id=600, array=[[l0]]))
            b_idx = f_space.add(State(stmt_id=3, state_id=600, array=[{l0, l1}]))
            frame = ComputeFrame(method_id=1, space=f_space)
            loader_dummy = SimpleNamespace()
            em = EventManager(SimpleNamespace(lang=["java"], event_handlers=[], default_settings="", additional_settings=""))
            ss = StmtStates(
                analysis_phase_id=ANALYSIS_PHASE_ID.PRELIM_SEMANTICS,
                event_manager=em,
                loader=loader_dummy,
                resolver=Resolver(SimpleNamespace(), em, loader_dummy),
                compute_frame=frame,
                call_graph=CallGraph(),
            )
            self.assertEqual(ss._find_subsuming_state_index([a_idx, b_idx]), b_idx)
            self.assertTrue(st.tangping_flag)
            self.assertEqual(st.tangping_elements, {0})
            self.assertEqual(len(st.access_path), 1)
            self.assertEqual(st.access_path[0].key, "k")
            self.assertIsInstance(sym, Symbol)
            self.assertEqual(sym.symbol_id, 22)
            self.assertEqual(sym.source_unit_id, 7)
            self.assertEqual(sym.states, {s_idx})

    def test_external_key_state_columnar_and_direct_arrow_fallback(self):
        import os
        import tempfile
        from lian.config.constants import SYMBOL_OR_STATE
        from lian.util.data_model import DataModel
        from lian.util.loader import Loader

        with tempfile.TemporaryDirectory() as tmp:
            opts = SimpleNamespace(workspace=os.path.join(tmp, "lian_workspace"))
            for d in ("frontend", "semantic_p1", "semantic_p2", "semantic_p3"):
                os.makedirs(os.path.join(opts.workspace, d), exist_ok=True)
            loader = Loader(opts)
            sp = SymbolStateSpace()
            st = State(stmt_id=10, state_id=901, value="ext", symbol_or_state=SYMBOL_OR_STATE.EXTERNAL_KEY_STATE)
            idx = sp.add(st)
            self.assertIsNotNone(sp[idx])
            loader.save_symbol_state_space_p2(42, sp)
            sp_ldr = loader._symbol_state_space_p2_loader
            self.assertIsNotNone(sp_ldr._build_active_bundle_columns(missing=None))
            loader.export()
            reloaded = loader.get_symbol_state_space_p2(42)
            self.assertEqual(len(reloaded), 1)
            self.assertEqual(reloaded[0].state_id, 901)

            # Sparse GIR round-trip via direct Arrow write
            sparse_rows = [
                {"stmt_id": 1, "operation": "assign_stmt", "target": "a", "operand": "1"},
                {"stmt_id": 2, "operation": "call_stmt", "name": "foo"},
            ]
            p_good = os.path.join(tmp, "sparse.feather")
            self.assertTrue(DataModel.save_rows_direct(sparse_rows, p_good))
            loaded = DataModel().load(p_good)
            self.assertEqual(len(loaded), 2)

            # Mixed-type column falls back cleanly from save_rows_direct to DataModel.save
            mixed_rows = [
                {"stmt_id": 1, "val": "abc"},
                {"stmt_id": 2, "val": 123},
            ]
            p_mixed = os.path.join(tmp, "mixed.feather")
            self.assertFalse(DataModel.save_rows_direct(mixed_rows, p_mixed))
            self.assertIsNotNone(DataModel(mixed_rows).save(p_mixed))

    def test_stmt_status_delta_encoding_and_p3_debug_equivalence(self):
        import contextlib
        import io
        import sys
        from lian.main import Lian
        from lian.util.data_model import DataModel
        from lian.util.loader.semantic_loaders import StmtStatusLoader

        # Part A: StmtStatusLoader delta encoding round-trip (active rows + Feather export/reload)
        with tempfile.TemporaryDirectory() as tmp:
            bundle_prefix = os.path.join(tmp, "stmt_status_p2")
            loader = StmtStatusLoader(
                SimpleNamespace(debug=False), [], bundle_prefix, 4, 2, cache_on_export=False
            )
            statuses = {}
            cur_sym = set()
            cur_st = set()
            for idx in range(1, 101):
                in_sym = set(cur_sym)
                in_st = set(cur_st)
                out_sym = set(in_sym)
                if len(out_sym) >= 20:
                    out_sym.remove(next(iter(sorted(out_sym, key=lambda n: n.index))))
                out_sym.add(SymbolDefNode(index=idx, symbol_id=100 + idx, stmt_id=idx))
                out_st = set(in_st)
                if len(out_st) >= 20:
                    out_st.remove(next(iter(sorted(out_st, key=lambda n: n.index))))
                out_st.add(StateDefNode(index=500 + idx, state_id=200 + idx, stmt_id=idx))
                statuses[idx] = StmtStatus(
                    stmt_id=idx,
                    defined_symbol=idx,
                    used_symbols=[idx - 1] if idx > 1 else [],
                    in_symbol_bits=in_sym,
                    out_symbol_bits=out_sym,
                    in_state_bits=in_st,
                    out_state_bits=out_st,
                )
                cur_sym = out_sym
                cur_st = out_st

            rows = loader.flatten_item_when_saving(7, statuses)
            encoded_bytes = loader.estimate_flattened_bytes(rows)
            raw_bytes = sum(
                len(json.dumps(s.to_dict(7)["in_symbol_bits"]))
                + len(json.dumps(s.to_dict(7)["out_symbol_bits"]))
                + len(json.dumps(s.to_dict(7)["in_state_bits"]))
                + len(json.dumps(s.to_dict(7)["out_state_bits"]))
                for s in statuses.values()
            )
            self.assertLess(encoded_bytes * 10, raw_bytes)

            restored_active = loader.unflatten_item_dataframe_when_loading(7, rows)
            dm = DataModel(rows)
            feather_path = bundle_prefix + ".feather"
            self.assertTrue(DataModel.save_rows_direct(rows, feather_path))
            reloaded_dm = DataModel().load(feather_path)
            restored_disk = loader.unflatten_item_dataframe_when_loading(7, reloaded_dm)
            for restored in (restored_active, restored_disk):
                self.assertEqual(set(restored.keys()), set(statuses.keys()))
                for sid, expected in statuses.items():
                    self.assertEqual(restored[sid].in_symbol_bits, expected.in_symbol_bits)
                    self.assertEqual(restored[sid].out_symbol_bits, expected.out_symbol_bits)
                    self.assertEqual(restored[sid].in_state_bits, expected.in_state_bits)
                    self.assertEqual(restored[sid].out_state_bits, expected.out_state_bits)

        # Part B: End-to-end P2+P3 SFG equivalence in -q vs -d modes
        programs = [
            (
                "def helper(v):\n"
                "    return v\n"
                "def pick(c):\n"
                "    x = helper('a')\n"
                "    if c:\n"
                "        x = helper('b')\n"
                "    y = x\n"
                "    return y\n"
                "pick(True)\n"
            ),
            (
                "class Box:\n"
                "    def __init__(self, v):\n"
                "        self.v = v\n"
                "def f(b, c):\n"
                "    if c:\n"
                "        b.v = 'tainted'\n"
                "    return b.v\n"
                "def entry(c):\n"
                "    b = Box('safe')\n"
                "    return f(b, c)\n"
                "entry(True)\n"
            ),
        ]

        def _run(src_code, debug_flag):
            from lian.common_structs import state_space

            with tempfile.TemporaryDirectory() as tmp:
                repo_dir = os.path.join(tmp, "repo")
                os.makedirs(repo_dir, exist_ok=True)
                with open(os.path.join(repo_dir, "app.py"), "w") as f:
                    f.write(src_code)
                ws_dir = os.path.join(tmp, "ws")
                old_argv = sys.argv
                old_debug = config.DEBUG_FLAG
                state_space.global_state_id = config.START_INDEX
                try:
                    config.DEBUG_FLAG = bool(debug_flag)
                    sys.argv = [
                        "lian", "semantic", "-l", "python", "--enable-p2",
                        "-f", "-d" if debug_flag else "-q", repo_dir, "-w", ws_dir,
                    ]
                    with contextlib.redirect_stdout(io.StringIO()):
                        lian = Lian().parse_cmds().init_submodules()
                        lian.lang_analysis()
                        lian.semantic_analysis()
                    eps = lian.loader.get_entry_points()
                    return sum(
                        lian.loader.get_global_sfg_by_entry_point(ep).number_of_edges()
                        for ep in eps
                        if lian.loader.get_global_sfg_by_entry_point(ep) is not None
                    )
                finally:
                    config.DEBUG_FLAG = old_debug
                    sys.argv = old_argv

        for src_code in programs:
            q_edges = _run(src_code, False)
            d_edges = _run(src_code, True)
            self.assertGreater(q_edges, 0)
            self.assertEqual(q_edges, d_edges)

    def test_symbol_state_space_feather_roundtrip_and_empty_bundle_skip(self):
        # 3. SymbolStateSpaceLoader Feather round-trip preserves State.array as list[set[int]] and data_type_ids
        with tempfile.TemporaryDirectory() as tmpdir:
            s2_path = os.path.join(tmpdir, "s2space")
            s2_loader = SymbolStateSpaceLoader(SimpleNamespace(), [], s2_path, 100, 10)
            space = SymbolStateSpace()
            st = State(
                stmt_id=5,
                state_id=10,
                data_type="obj",
                data_type_ids=frozenset({7, 13}),
                array=[{1, 2}, {3}],
                fields={9: {4}},
            )
            space.add(st)
            s2_loader.save(1, space)
            s2_loader.export()
            s2_loader.export_indexing()

            s2_reload = SymbolStateSpaceLoader(SimpleNamespace(), [], s2_path, 100, 10)
            s2_reload.restore_indexing()
            restored_space = s2_reload.get_item_by_id(1)
            restored_st = restored_space[0]
            self.assertEqual(restored_st.array, [{1, 2}, {3}])
            self.assertTrue(all(isinstance(slot, set) for slot in restored_st.array))
            self.assertEqual(restored_st.data_type_ids, frozenset({7, 13}))

            # 4. GeneralLoader does not persist bundle_id == -1 for empty items
            empty_path = os.path.join(tmpdir, "empty_s2")
            store = MetadataStore(os.path.join(tmpdir, "metadata.db"))
            empty_loader = SymbolStateSpaceLoader(SimpleNamespace(), [], empty_path, 100, 10, metadata_store=store)
            empty_loader.save(99, SymbolStateSpace())
            empty_loader.export()
            empty_loader.export_indexing()
            with store.read_session() as conn:
                rows = conn.execute(
                    "SELECT bundle_id FROM loader_bundle_index WHERE loader_name = ?",
                    (empty_loader.loader_name,),
                ).fetchall()
            self.assertEqual(rows, [])

            store.close()

    def test_stmt_id_to_scope_id_lazy_miss_and_unit_id_to_stmt_id_save_after_restore(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = MetadataStore(os.path.join(tmpdir, 'metadata.db'))
            # 5. StmtIDToScopeIDLoader lazy miss does not pollute stmt_id_to_scope_id
            scope_loader = StmtIDToScopeIDLoader(os.path.join(tmpdir, "s2s"), metadata_store=store)
            scope_loader.save({10: 1})
            scope_loader.export()
            scope_lazy = StmtIDToScopeIDLoader(os.path.join(tmpdir, "s2s"), metadata_store=store)
            scope_lazy.mark_lazy_restore()
            self.assertEqual(scope_lazy.get(99999), -1)
            self.assertNotIn(99999, scope_lazy.stmt_id_to_scope_id)
            scope_lazy.save({11: 2})
            scope_lazy.export()
            with store.read_session() as conn:
                all_rows = dict(conn.execute("SELECT stmt_id, scope_id FROM stmt_to_scope").fetchall())
            self.assertNotIn(99999, all_rows)
            self.assertEqual(all_rows[10], 1)
            self.assertEqual(all_rows[11], 2)

            # 6. UnitIDToStmtIDLoader.save() after restore() preserves restored intervals
            u2s = UnitIDToStmtIDLoader(os.path.join(tmpdir, "u2s"), metadata_store=store)
            u2s.save(1, [100, 101, 102])
            u2s.export()
            u2s_reload = UnitIDToStmtIDLoader(os.path.join(tmpdir, "u2s"), metadata_store=store)
            u2s_reload.restore()
            u2s_reload.save(2, [200, 201])
            self.assertEqual(u2s_reload.get(101), 1)
            self.assertEqual(u2s_reload.get(200), 2)
            store.close()

    def test_bit_vector_manager_loader_restores_counter(self):
        # 7. BitVectorManagerLoader DataModel restore sets counter = max(bit_pos) + 1
        bv_dm = DataModel([
            {"method_id": 1, "bit_pos": 1, "index": 0, "state_id": 10, "symbol_id": 0, "stmt_id": 5},
            {"method_id": 1, "bit_pos": 5, "index": 1, "state_id": 11, "symbol_id": 0, "stmt_id": 6},
        ])
        bvm = BitVectorManagerLoader.__new__(BitVectorManagerLoader).unflatten_item_dataframe_when_loading(1, bv_dm)
        self.assertEqual(bvm.counter, 6)

    def test_method_symbol_to_defined_loader_handles_list_elements(self):
        # 8. MethodSymbolToDefinedLoader handles list elements
        mdef_dm = DataModel([{"method_id": 1, "symbol_id": 20, "defined": [[1, 100]]}])
        mdef = MethodSymbolToDefinedLoader.__new__(MethodSymbolToDefinedLoader).unflatten_item_dataframe_when_loading(1, mdef_dm)
        self.assertIn(SymbolDefNode(index=1, symbol_id=20, stmt_id=100), mdef[20])

    def test_release_p1_and_p2_write_only_caches_clears_gir_and_header_caches(self):
        import sys
        from unittest.mock import patch
        from lian.main import Lian
        from lian.util.readable_gir import _DEFAULT_READABLE_GIR, clear_gir_str_cache
        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")
            os.makedirs(proj)
            with open(os.path.join(proj, "app.py"), "w", encoding="utf-8") as f:
                f.write("def main():\n    return 1\nmain()\n")
            with patch.object(sys, "argv", ["lian", "semantic", "-l", "python", "--nomock", "-q", "-f", "-w", ws_root, proj]):
                Lian().run()
            real_ws = os.path.join(ws_root, "lian_workspace")
            ld = Loader(SimpleNamespace(workspace=real_ws, debug=False, quiet=True, lang_extensions=[".py"]))
            ld.restore(lazy=True)
            ld.method_header_cache.put(1, "h")
            ld._method_decl_parameters_cache.put(1, "p")
            ld._gir_loader.bundle_cache.put(1, "b")
            _DEFAULT_READABLE_GIR._gir_str_cache.put(1, (None, "s"))
            ld.release_p1_and_p2_write_only_caches()
            self.assertEqual(len(ld.method_header_cache.cache), 0)
            self.assertEqual(len(ld._method_decl_parameters_cache.cache), 0)
            self.assertEqual(len(ld._gir_loader.bundle_cache.cache), 0)
            self.assertEqual(len(_DEFAULT_READABLE_GIR._gir_str_cache.cache), 0)
            clear_gir_str_cache()
            ld.close()

    def test_sfg_row_stmt_serialization_and_gir_str_cache_and_invalidation(self):
        from lian.common_structs import SFGNode
        from lian.config.constants import SFG_NODE_KIND
        from lian.util.loader import StateFlowGraphLoader

        dm = DataModel(
            [
                {
                    "operation": "assign_stmt",
                    "stmt_id": 10,
                    "start_row": np.float64(9.0),
                    "target": 'x"中',
                    "operand": "y",
                    "operator": "",
                    "operand2": None,
                },
                {
                    "operation": "assign_stmt",
                    "stmt_id": 11,
                    "start_row": 5,
                    "target": "a",
                    "operand": "b",
                    "operator": "+",
                    "operand2": "1",
                },
            ]
        )
        sfg_loader = StateFlowGraphLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        for idx in (0, 1):
            row = dm.access(idx)
            node = SFGNode(node_type=SFG_NODE_KIND.STMT, def_stmt_id=row.stmt_id, name="", stmt=row)
            self.assertIsNotNone(row._gir_str)
            self.assertEqual(node.operation, row._gir_str)
            self.assertEqual(
                sfg_loader._serialize_node(node),
                json.dumps(node.to_tuple(), default=sfg_loader._json_default),
            )
        row0 = dm.access(0)
        row0.target = "mutated_target"
        self.assertIsNone(row0._gir_str)

    def test_loader_cache_on_save_isolation_and_feather_fallback(self):
        from lian.util.loader import Loader
        from lian.common_structs import SymbolDefNode

        with tempfile.TemporaryDirectory(prefix="lian_cache_on_save_") as tmp_dir:
            options = SimpleNamespace(workspace=os.path.join(tmp_dir, "ws"))
            for sub in (config.FRONTEND_DIR, config.SEMANTIC_P1_DIR, config.SEMANTIC_P2_DIR, config.SEMANTIC_P3_DIR):
                os.makedirs(os.path.join(options.workspace, sub), exist_ok=True)
            loader = Loader(options)

            sym = SymbolDefNode(index=0, symbol_id=10, stmt_id=1)
            loader.save_method_defined_symbols_p2(101, {10: {sym}})
            # Served from warm decoded_cache on save, copy_on_hit prevents caller mutation aliasing.
            d1 = loader.get_method_defined_symbols_p2(101)
            d1[10].add(SymbolDefNode(index=1, symbol_id=10, stmt_id=2))
            d2 = loader.get_method_defined_symbols_p2(101)
            self.assertEqual(d2[10], {sym})

            loader.release_p1_and_p2_write_only_caches()
            # Drop P2 decoded cache to force reload from Feather bundle.
            loader._defined_symbols_p2_loader.decoded_cache.clean()
            d3 = loader.get_method_defined_symbols_p2(101)
            self.assertEqual(d3[10], {sym})

    def test_stmt_status_and_sfg_loader_fast_serialization_roundtrip(self):
        sym0 = SymbolDefNode(index=1, symbol_id=10, stmt_id=2)
        state0 = StateDefNode(index=3, state_id=20, stmt_id=4)
        st1 = StmtStatus(
            stmt_id=5,
            defined_symbol=6,
            used_symbols=[7, 8],
            implicitly_defined_symbols=[9],
            implicitly_used_symbols=[],
            in_symbol_bits={sym0},
            out_symbol_bits={sym0},
            defined_states={3},
            in_state_bits={state0},
            out_state_bits={state0},
            field_name="foo",
        )
        st2 = StmtStatus(
            stmt_id=6,
            defined_symbol=-1,
            used_symbols=[],
            in_symbol_bits=st1.out_symbol_bits,
            out_symbol_bits=st1.out_symbol_bits,
            in_state_bits=st1.out_state_bits,
            out_state_bits=st1.out_state_bits,
            field_name="",
        )
        loader = StmtStatusLoader(
            SimpleNamespace(), [], "/tmp/unused_stmt_status", 4, 2, cache_on_export=False
        )
        rows = loader.flatten_item_when_saving(42, {5: st1, 6: st2})
        self.assertEqual(len(rows), 2)
        for status_obj, row in zip((st1, st2), rows):
            ref = status_obj.to_dict(42)
            for k in (
                "used_symbols",
                "implicitly_defined_symbols",
                "implicitly_used_symbols",
                "in_symbol_bits",
                "out_symbol_bits",
                "defined_states",
                "in_state_bits",
                "out_state_bits",
            ):
                self.assertEqual(json.loads(row[k]), json.loads(ref[k]))
            self.assertEqual(row["field"], ref["field"])

        restored = loader.unflatten_item_dataframe_when_loading(42, DataModel(rows))
        self.assertEqual(restored[5].in_symbol_bits, {sym0})
        self.assertEqual(restored[6].in_state_bits, {state0})
        self.assertIsNot(restored[5].in_state_bits, restored[6].in_state_bits)

        sfg_loader = StateFlowGraphLoader(
            SimpleNamespace(), [], "/tmp/unused_sfg", 4, 2, cache_on_export=False
        )
        g = nx.DiGraph()
        n1 = SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=2, node_id=3, name="a")
        n2 = SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=4, node_id=5)
        edge = SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1)
        g.add_edge(n1, n2, weight=edge)
        sfg_rows = sfg_loader.flatten_item_when_saving(42, g)
        self.assertEqual(len(sfg_rows), 3)
        self.assertEqual(sum(1 for r in sfg_rows if r[1] >= 0), 2)
        self.assertEqual(sum(1 for r in sfg_rows if r[1] < 0), 1)
        g2 = sfg_loader.unflatten_item_dataframe_when_loading(42, DataModel(sfg_rows))
        self.assertEqual(len(g2.edges), 1)

    def test_release_p1_and_p2_caches_persists_before_cleaning(self):
        with tempfile.TemporaryDirectory(prefix="lian_release_cache_") as tmp_dir:
            options = SimpleNamespace(workspace=os.path.join(tmp_dir, "lian_workspace"))
            os.makedirs(os.path.join(options.workspace, config.FRONTEND_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P1_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P2_DIR), exist_ok=True)
            os.makedirs(os.path.join(options.workspace, config.SEMANTIC_P3_DIR), exist_ok=True)
            loader = Loader(options)

            sym = SymbolDefNode(index=0, symbol_id=10, stmt_id=1)
            loader.save_stmt_status_p1(101, {1: StmtStatus(stmt_id=1, in_symbol_bits={sym})})
            sp1 = SymbolStateSpace()
            sp1.add(State(stmt_id=1, value="p1"))
            loader.save_symbol_state_space_p1(101, sp1)
            loader.save_stmt_status_p2(101, {1: StmtStatus(stmt_id=1, in_symbol_bits={sym})})

            loader.release_p1_and_p2_write_only_caches()
            self.assertEqual(len(loader._stmt_status_p1_loader.active_bundle), 0)
            self.assertEqual(len(loader._stmt_status_p2_loader.active_bundle), 0)
            # Subsequent read still succeeds from exported feather bundle
            reloaded = loader.get_stmt_status_p2(101)
            self.assertEqual(reloaded[1].in_symbol_bits, {sym})
            loader.export()

    def test_stmt_status_loader_flushes_on_max_bytes_exceeded(self):
        with tempfile.TemporaryDirectory(prefix="lian_byte_flush_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            base_path = os.path.join(tmp_dir, "stmt_status_p2")
            loader = StmtStatusLoader(
                options, [], base_path, 4, 2, cache_on_export=False, max_rows=50000, max_bytes=1024
            )
            big_bits = {SymbolDefNode(index=i, symbol_id=100 + i, stmt_id=1) for i in range(120)}
            status_map = {
                1: StmtStatus(stmt_id=1, in_symbol_bits=big_bits, out_symbol_bits=big_bits)
            }
            # Only 1 row (<< max_rows=50000), but > 1024 serialized bytes -> auto-flush bundle0!
            loader.save(1, status_map)
            self.assertEqual(len(loader.active_bundle), 0)
            self.assertEqual(loader.active_bundle_bytes, 0)
            self.assertTrue(os.path.exists(f"{base_path}.bundle0"))
            reloaded = loader.get_item_by_id(1)
            self.assertEqual(len(reloaded[1].in_symbol_bits), 120)
            self.assertEqual(len(reloaded[1].out_symbol_bits), 120)

    def test_symbol_state_space_loader_max_bytes_flush(self):
        with tempfile.TemporaryDirectory(prefix="lian_s2_byte_flush_") as tmp_dir:
            options = SimpleNamespace(workspace=tmp_dir)
            base_path = os.path.join(tmp_dir, "s2space_p2")
            loader = SymbolStateSpaceLoader(
                options, [], base_path, 4, 2, cache_on_export=False, max_rows=100000, max_bytes=1024
            )
            space = SymbolStateSpace()
            big_val = "x" * 1500
            space.add(State(stmt_id=1, state_id=101, value=big_val))
            # Only 1 row (<< max_rows=100000), but > 1024 estimated bytes -> auto-flush bundle0
            loader.save(1, space)
            self.assertEqual(len(loader.active_bundle), 0)
            self.assertEqual(loader.active_bundle_bytes, 0)
            self.assertTrue(os.path.exists(f"{base_path}.bundle0"))
            reloaded = loader.get_item_by_id(1)
            self.assertEqual(reloaded[0].value, big_val)

    def test_empty_json_containers_skip_json_loads_and_roundtrip_identically(self):
        from unittest.mock import patch
        from lian.util.loader import StmtStatusLoader, SymbolStateSpaceLoader

        empty_state = State(stmt_id=1, state_id=10, value="v")
        non_empty_state = State(
            stmt_id=2,
            state_id=11,
            value="obj",
            fields={"f": {0}},
            array=[{1}],
            tangping_elements={2},
            tangping_flag=True,
            access_path=[AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="x", state_id=11)],
        )
        sym = Symbol(stmt_id=3, symbol_id=5, name="s", states=set())
        space = SymbolStateSpace()
        space.add(empty_state)
        space.add(non_empty_state)
        space.add(sym)

        ss_loader = SymbolStateSpaceLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        raw_rows = ss_loader.flatten_item_when_saving(1, space)
        empty_only_dm = DataModel([raw_rows[0], raw_rows[2]])

        orig_loads = json.loads
        with patch("lian.util.loader.json.loads", side_effect=orig_loads) as mock_loads:
            decoded_empty = ss_loader.unflatten_item_dataframe_when_loading(1, empty_only_dm)
            self.assertEqual(mock_loads.call_count, 0)
        self.assertEqual(decoded_empty[0], empty_state)
        self.assertEqual(decoded_empty[1].states, set())

        full_dm = DataModel(raw_rows)
        decoded_full = ss_loader.unflatten_item_dataframe_when_loading(1, full_dm)
        self.assertEqual(decoded_full[1].fields, {"f": {0}})
        self.assertEqual(decoded_full[1].array, [{1}])
        self.assertEqual(decoded_full[1].tangping_elements, {2})
        self.assertEqual(decoded_full[1].access_path, non_empty_state.access_path)

        st_loader = StmtStatusLoader(
            SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100
        )
        st_rows = st_loader.flatten_item_when_saving(1, {10: StmtStatus(stmt_id=10, defined_symbol=0)})
        with patch("lian.util.loader.json.loads", side_effect=orig_loads) as mock_loads:
            decoded_status = st_loader.unflatten_item_dataframe_when_loading(1, DataModel(st_rows))
            self.assertEqual(mock_loads.call_count, 0)
        self.assertEqual(decoded_status[10].used_symbols, [])
        self.assertEqual(decoded_status[10].in_state_bits, set())

    def test_loader_caches_unit_source_code_and_column_iter_matches_iterable(self):
        from unittest.mock import patch
        from lian.util.loader import Loader, StmtStatusLoader, SymbolStateSpaceLoader

        with tempfile.TemporaryDirectory() as tmp:
            src_file = Path(tmp) / "sample.py"
            src_file.write_text("line0\nline1\n", encoding="utf-8")

            loader = Loader.__new__(Loader)
            loader._unit_source_code_cache = util.LRUCache(capacity=16)
            loader.convert_stmt_id_to_unit_id = lambda sid: 7
            loader.convert_module_id_to_module_info = lambda uid: SimpleNamespace(original_path=str(src_file))

            orig_open = open
            open_count = 0

            def counted_open(*args, **kwargs):
                nonlocal open_count
                if str(args[0]) == str(src_file):
                    open_count += 1
                return orig_open(*args, **kwargs)

            with patch("builtins.open", side_effect=counted_open):
                lines1 = loader.get_unit_source_code_by_stmt_id(101)
                lines2 = loader.get_unit_source_code_by_stmt_id(102)
            self.assertEqual(open_count, 1)
            self.assertEqual(lines1, ["line0", "line1"])
            self.assertIs(lines1, lines2)

        # Verify DataModel and SimpleNamespace iterable produce identical StmtStatus & SymbolStateSpace.
        ss_loader = SymbolStateSpaceLoader(SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100)
        space = SymbolStateSpace()
        space.add(Symbol(stmt_id=1, symbol_id=5, name="x", states={1}))
        space.add(State(stmt_id=2, state_id=11, value="v", fields={"f": {0}}))
        rows = ss_loader.flatten_item_when_saving(1, space)
        from_dm = ss_loader.unflatten_item_dataframe_when_loading(1, DataModel(rows))
        from_ns = ss_loader.unflatten_item_dataframe_when_loading(1, [SimpleNamespace(**r) for r in rows])
        self.assertEqual(len(from_dm), len(from_ns))
        self.assertEqual(from_dm[0].states, from_ns[0].states)
        self.assertEqual(from_dm[1], from_ns[1])

        st_loader = StmtStatusLoader(SimpleNamespace(quiet=True), {}, [], 8, 8, cache_on_export=True, max_rows=100)
        st_rows = st_loader.flatten_item_when_saving(1, {10: StmtStatus(stmt_id=10, defined_symbol=0, used_symbols=[0])})
        st_dm = st_loader.unflatten_item_dataframe_when_loading(1, DataModel(st_rows))
        st_ns = st_loader.unflatten_item_dataframe_when_loading(1, [SimpleNamespace(**r) for r in st_rows])
        self.assertEqual(st_dm[10].used_symbols, st_ns[10].used_symbols)


class TestBatch1StorageAuditFixes(unittest.TestCase):
    def test_summary_loaders_lazy_read_then_export_preserves_unread_rows(self):
        from lian.common_structs import MethodDefUseSummary, MethodInternalCallee, MethodSummaryTemplate
        from lian.util.loader.semantic_loaders import (
            MethodDefUseSummaryLoader,
            MethodInternalCalleesLoader,
            MethodSummaryLoader,
        )

        with tempfile.TemporaryDirectory() as tmp:
            store = MetadataStore(os.path.join(tmp, "metadata.db"))

            du = MethodDefUseSummaryLoader(os.path.join(tmp, "du"), metadata_store=store)
            du.save(10, MethodDefUseSummary(10, {(1, 2)}, {3}, {4}, {5}, {6}, 7))
            du.save(20, MethodDefUseSummary(20, {(8, 9)}, {10}, {11}, {12}, {13}, 14))
            du.export()

            du2 = MethodDefUseSummaryLoader(os.path.join(tmp, "du"), metadata_store=store)
            du2.mark_lazy_restore()
            self.assertIsNotNone(du2.get(10))
            du2.export()
            du3 = MethodDefUseSummaryLoader(os.path.join(tmp, "du"), metadata_store=store)
            du3.restore()
            self.assertEqual(set(du3.method_summary_records.keys()), {10, 20})

            ms = MethodSummaryLoader(
                os.path.join(tmp, "ms"),
                metadata_store=store,
                kind=config.METHOD_SUMMARY_TEMPLATE_PATH,
            )
            ms.save(10, MethodSummaryTemplate(10, {}, {}, {}, {}, {}, set(), {}, {}))
            ms.save(20, MethodSummaryTemplate(20, {}, {}, {}, {}, {}, set(), {}, {}))
            ms.export()

            ms2 = MethodSummaryLoader(
                os.path.join(tmp, "ms"),
                metadata_store=store,
                kind=config.METHOD_SUMMARY_TEMPLATE_PATH,
            )
            ms2.mark_lazy_restore()
            self.assertIsNotNone(ms2.get(10))
            ms2.export()
            ms3 = MethodSummaryLoader(
                os.path.join(tmp, "ms"),
                metadata_store=store,
                kind=config.METHOD_SUMMARY_TEMPLATE_PATH,
            )
            ms3.restore()
            self.assertEqual(set(ms3.method_summary_records.keys()), {10, 20})

            mic = MethodInternalCalleesLoader(os.path.join(tmp, "mic"), metadata_store=store)
            mic.save(10, {MethodInternalCallee(10, 1, 100, 5, 0)})
            mic.save(20, {MethodInternalCallee(20, 1, 200, 6, 0)})
            mic.export()

            mic2 = MethodInternalCalleesLoader(os.path.join(tmp, "mic"), metadata_store=store)
            mic2.mark_lazy_restore()
            self.assertIsNotNone(mic2.get(10))
            mic2.export()
            mic3 = MethodInternalCalleesLoader(os.path.join(tmp, "mic"), metadata_store=store)
            mic3.restore()
            self.assertEqual(set(mic3.method_internal_callees_records.keys()), {10, 20})
            store.close()

    def test_general_loader_merge_worker_shard_preserves_lazy_sqlite_index(self):
        class DummyLoader(GeneralLoader):
            def flatten_item_when_saving(self, _id, item_content):
                return [{"method_id": _id, "val": item_content}]

            def query_flattened_item_when_loading(self, _id, bundle_data):
                return bundle_data.query_index_column_value("method_id", _id)

        with tempfile.TemporaryDirectory() as tmp:
            store = MetadataStore(os.path.join(tmp, "metadata.db"))
            summary_path = os.path.join(tmp, "dummy")
            gl = DummyLoader(
                options=SimpleNamespace(),
                item_schema=["method_id", "val"],
                bundle_path_summary=summary_path,
                item_cache_capacity=4,
                bundle_cache_capacity=4,
                metadata_store=store,
                loader_name="dummy_idx",
            )
            gl.save(100, "a")
            gl.save(101, "b")
            gl.export()
            gl.export_indexing()

            gl2 = DummyLoader(
                options=SimpleNamespace(),
                item_schema=["method_id", "val"],
                bundle_path_summary=summary_path,
                item_cache_capacity=4,
                bundle_cache_capacity=4,
                metadata_store=store,
                loader_name="dummy_idx",
            )
            gl2.mark_lazy_restore_indexing()
            gl2.merge_worker_shard({200: 1}, 2)
            gl2.export_indexing()

            gl3 = DummyLoader(
                options=SimpleNamespace(),
                item_schema=["method_id", "val"],
                bundle_path_summary=summary_path,
                item_cache_capacity=4,
                bundle_cache_capacity=4,
                metadata_store=store,
                loader_name="dummy_idx",
            )
            gl3.restore_indexing()
            self.assertEqual(set(gl3.item_id_to_bundle_id.keys()), {100, 101, 200})
            store.close()

    def test_one_to_many_and_class_methods_restore_no_duplication_and_none_str_key(self):
        from lian.common_structs import MethodInClass
        from lian.util.loader.base import OneToManyMapLoader
        from lian.util.loader.basic_loaders import ClassIDToMethodsLoader

        with tempfile.TemporaryDirectory() as tmp:
            store = MetadataStore(os.path.join(tmp, "metadata.db"))
            m = OneToManyMapLoader(
                os.path.join(tmp, "u2m"),
                schema.unit_id_to_method_id_schema,
                metadata_store=store,
                map_name="u2m",
            )
            m.save(1, [10, 20])
            m.export()

            m2 = OneToManyMapLoader(
                os.path.join(tmp, "u2m"),
                schema.unit_id_to_method_id_schema,
                metadata_store=store,
                map_name="u2m",
            )
            m2.mark_lazy_restore()
            self.assertEqual(m2.convert_one_to_many(1), [10, 20])
            m2.restore()
            self.assertEqual(m2.convert_one_to_many(1), [10, 20])

            sm = OneToManyMapLoader(
                os.path.join(tmp, "name2id"),
                schema.method_id_to_method_name_schema,
                metadata_store=store,
                map_name="name2id",
                key_is_str=True,
            )
            sm.save("None", [99])
            sm.export()

            sm2 = OneToManyMapLoader(
                os.path.join(tmp, "name2id"),
                schema.method_id_to_method_name_schema,
                metadata_store=store,
                map_name="name2id",
                key_is_str=True,
            )
            sm2.mark_lazy_restore()
            self.assertEqual(sm2.convert_one_to_many(None), [])
            self.assertEqual(sm2.convert_one_to_many(123), [])
            self.assertEqual(sm2.convert_one_to_many("None"), [99])

            cm = ClassIDToMethodsLoader(os.path.join(tmp, "cm"), metadata_store=store)
            cm.save(5, [MethodInClass(1, 5, "foo", 50), MethodInClass(1, 5, "bar", 51)])
            cm.export()

            cm2 = ClassIDToMethodsLoader(os.path.join(tmp, "cm"), metadata_store=store)
            cm2.mark_lazy_restore()
            self.assertEqual([x.stmt_id for x in cm2.convert_one_to_many(5)], [50, 51])
            cm2.restore()
            self.assertEqual([x.stmt_id for x in cm2.convert_one_to_many(5)], [50, 51])
            store.close()

    def test_import_and_call_graph_empty_restore_and_lazy_save_preserve_nodes_deps(self):
        from lian.common_structs import CallGraph, SymbolNodeInImportGraph
        from lian.util.loader.graph_loaders import CallGraphLoader, ImportGraphLoader

        with tempfile.TemporaryDirectory() as tmp:
            store = MetadataStore(os.path.join(tmp, "metadata.db"))
            with store.write_session() as sess:
                sess.conn()

            cg_empty = CallGraphLoader(os.path.join(tmp, "cg"), metadata_store=store, phase="p1")
            cg_empty.restore()
            self.assertIsNotNone(cg_empty.call_graph)
            self.assertEqual(cg_empty.get_callee_ids(1), set())

            ig_empty = ImportGraphLoader(os.path.join(tmp, "ig"), metadata_store=store)
            ig_empty.restore()
            self.assertIsNotNone(ig_empty.import_graph)
            self.assertIsNotNone(ig_empty.import_deps)
            self.assertIsNone(ig_empty.get_import_node_with_name(100, "foo"))

            ig = ImportGraphLoader(os.path.join(tmp, "ig"), metadata_store=store)
            g = nx.DiGraph()
            g.add_edge(100, 200, weight=1, real_name="foo", site=10, symbol_type=2)
            node = SymbolNodeInImportGraph(scope_id=1, symbol_type=2, symbol_id=200, symbol_name="foo", unit_id=100)
            deps = nx.DiGraph()
            deps.add_edge(100, 101)
            ig.save(g)
            ig.save_nodes({200: node})
            ig.save_deps(deps)
            ig.export()

            ig2 = ImportGraphLoader(os.path.join(tmp, "ig"), metadata_store=store)
            ig2.mark_lazy_restore()
            g_new = nx.DiGraph()
            g_new.add_edge(100, 200, weight=1, real_name="foo", site=11, symbol_type=2)
            ig2.save(g_new)
            ig2.export()

            ig3 = ImportGraphLoader(os.path.join(tmp, "ig"), metadata_store=store)
            ig3.restore()
            self.assertEqual(len(ig3.import_graph_nodes), 1)
            self.assertEqual(list(ig3.import_deps.edges()), [(100, 101)])

            cg = CallGraphLoader(os.path.join(tmp, "cg"), metadata_store=store, phase="p1")
            c = CallGraph()
            c.add_edge(1, 2, 10)
            cg.save(c)
            cg.export()
            store.close()

    def test_unit_stmt_loader_get_all_after_save_and_strict_int_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = MetadataStore(os.path.join(tmp, "metadata.db"))
            u2s = UnitIDToStmtIDLoader(os.path.join(tmp, "u2s"), metadata_store=store)
            u2s.save(100, [100, 101, 102])
            u2s.export()

            u2s2 = UnitIDToStmtIDLoader(os.path.join(tmp, "u2s"), metadata_store=store)
            u2s2.restore()
            self.assertEqual(u2s2.get("not_an_int"), -1)
            self.assertEqual(u2s2.get(100.5), -1)
            self.assertEqual(u2s2.get(100.0), 100)
            self.assertEqual(u2s2.get(np.int64(101)), 100)
            u2s2.save(101, [200, 201])
            self.assertEqual(set(u2s2.get_all_stmt_ids()), {100, 101, 102, 200, 201})
            store.close()

    def test_metadata_store_clean_val_empty_str_and_missing_kv_and_conn_leak_guard(self):
        from unittest.mock import MagicMock, patch
        from lian.util.loader.basic_loaders import ModuleSymbolsLoader, UniqueSymbolIDAssignerLoader
        from lian.util.loader.metadata_store import clean_val, to_int

        self.assertEqual(clean_val(""), "")
        self.assertEqual(to_int("", default=-7), -7)

        with tempfile.TemporaryDirectory() as tmp:
            store = MetadataStore(os.path.join(tmp, "metadata.db"))
            ms = ModuleSymbolsLoader(SimpleNamespace(), os.path.join(tmp, "ms"), metadata_store=store)
            ms.save(
                DataModel(
                    [{
                        "module_id": 100,
                        "unit_id": 100,
                        "symbol_name": "m",
                        "unit_ext": "",
                        "lang": "c",
                        "parent_module_id": -1,
                        "symbol_type": 1,
                        "original_path": "",
                        "unit_path": "/tmp/m.i",
                        "exported_name": "",
                        "hash": "",
                        "is_extern": False,
                    }]
                )
            )
            ms.export()

            ms2 = ModuleSymbolsLoader(SimpleNamespace(), os.path.join(tmp, "ms"), metadata_store=store)
            ms2.restore()
            info = ms2.convert_module_id_to_module_info(100)
            self.assertEqual(info.original_path, "")
            self.assertEqual(info.unit_ext, "")
            self.assertEqual(info.hash, "")

            uniq = UniqueSymbolIDAssignerLoader(os.path.join(tmp, "missing_uniq"), metadata_store=store)
            uniq.mark_lazy_restore()
            uniq.restore()
            self.assertFalse(uniq._lazy_db)
            store.close()

        with tempfile.TemporaryDirectory() as tmp:
            fake_conn = MagicMock()
            fake_conn.execute.side_effect = RuntimeError("pragma boom")
            store = MetadataStore(os.path.join(tmp, "metadata.db"))
            with patch("lian.util.loader.metadata_store.sqlite3.connect", return_value=fake_conn):
                with self.assertRaises(RuntimeError):
                    store._open_write_conn()
            fake_conn.close.assert_called()

            fake_qconn = MagicMock()
            fake_qconn.execute.side_effect = RuntimeError("query pragma boom")
            store.exists = lambda: True
            with patch("lian.util.loader.metadata_store.sqlite3.connect", return_value=fake_qconn):
                with self.assertRaises(RuntimeError):
                    store.query_conn()
            fake_qconn.close.assert_called_once()

    def test_sfg_loader_fast_numpy_roundtrip(self):
        import networkx as nx
        import pandas as pd
        from lian.common_structs import AccessPoint, SFGEdge, SFGNode
        from lian.config.constants import ACCESS_POINT_KIND, SFG_EDGE_KIND, SFG_NODE_KIND
        from lian.util.data_model import DataModel, Row
        from lian.util.loader.graph_loaders import StateFlowGraphLoader

        loader = StateFlowGraphLoader(
            options=SimpleNamespace(workspace=""),
            item_schema=["method_id", "node_idx", "node_data", "src_idx", "dst_idx", "edge"],
            bundle_path_summary="",
            item_cache_capacity=4,
            bundle_cache_capacity=4,
        )
        g = nx.DiGraph()
        schema = {"stmt_id": 0, "start_row": 1, "operation": 2}
        stmt1 = Row((101, 4, "noop"), schema, 0)
        stmt2 = Row((102, 5, "noop"), schema, 1)
        n1 = SFGNode(
            node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=101, index=0, node_id=10,
            name="x", stmt=stmt1,
            access_path=[AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="a", state_id=7)],
        )
        n2 = SFGNode(
            node_type=SFG_NODE_KIND.STATE, def_stmt_id=102, index=1, node_id=20,
            name="y", stmt=stmt2,
            access_path=[AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="a", state_id=7)],
        )
        edge = SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_FLOW, stmt_id=102, round=1, pos=0, name="arg")
        g.add_edge(n1, n2, weight=edge)

        rows = loader.flatten_item_when_saving(99, g)
        dm = DataModel(pd.DataFrame(rows))
        loaded = loader.unflatten_item_dataframe_when_loading(99, dm)
        self.assertEqual(loaded.number_of_nodes(), 2)
        self.assertEqual(loaded.number_of_edges(), 1)
        (src, dst, data), = loaded.edges(data=True)
        self.assertEqual(src.name, "x")
        self.assertEqual(dst.name, "y")
        self.assertEqual(src.stmt.stmt_id, 101)
        self.assertEqual(dst.stmt.start_row, 5)
        self.assertIsInstance(src.access_path[0], AccessPoint)
        self.assertEqual(src.access_path[0].key, "a")
        self.assertIs(src.access_path[0], dst.access_path[0])
        self.assertEqual(data["weight"], edge)

    def test_import_graph_loader_real_name_index_and_invalidation(self):
        from lian.common_structs import SymbolNodeInImportGraph
        from lian.util.loader.graph_loaders import ImportGraphLoader

        loader = ImportGraphLoader("/tmp/nonexistent_ig_index_test")
        loader._lazy_db = False
        loader._fully_restored = True
        g = nx.DiGraph()
        g.add_edge(1, 10, real_name="foo", weight=1, site=100)
        g.add_edge(1, 11, real_name="bar", weight=2, site=101)
        nodes = {
            10: SymbolNodeInImportGraph(scope_id=0, symbol_type=1, symbol_id=10, symbol_name="foo", unit_id=2),
            11: SymbolNodeInImportGraph(scope_id=0, symbol_type=1, symbol_id=11, symbol_name="bar", unit_id=2),
            12: SymbolNodeInImportGraph(scope_id=0, symbol_type=1, symbol_id=12, symbol_name="baz", unit_id=3),
        }
        loader.save(g)
        loader.save_nodes(nodes)

        self.assertEqual(loader.get_import_node_with_name(1, "foo").symbol_id, 10)
        self.assertIsNone(loader.get_import_node_with_name(1, "missing"))
        pairs = loader.get_edges_and_nodes_with_edge_attrs(1, {"real_name": "bar", "weight": 2})
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0].node[0].symbol_id, 11)
        self.assertEqual(loader.get_edges_and_nodes_with_edge_attrs(1, {"real_name": "bar", "weight": 99}), [])

        # In-place add_edge updates edge_count and invalidates the lazy index automatically.
        g.add_edge(1, 12, real_name="baz", weight=1, site=102)
        self.assertEqual(loader.get_import_node_with_name(1, "baz").symbol_id, 12)

        # Replacing graph via save() invalidates index as well.
        g2 = nx.DiGraph()
        g2.add_edge(1, 12, real_name="baz2", weight=1, site=200)
        loader.save(g2)
        self.assertIsNone(loader.get_import_node_with_name(1, "foo"))
        self.assertEqual(loader.get_import_node_with_name(1, "baz2").symbol_id, 12)

    def test_symbol_state_space_loader_compact_rows_round_trip(self):
        from lian.common_structs import AccessPoint, State, Symbol, SymbolStateSpace
        from lian.util.loader import SymbolStateSpaceLoader

        with tempfile.TemporaryDirectory(prefix="lian_compact_sp_") as tmp_dir:
            sp_path = os.path.join(tmp_dir, "sp")
            loader = SymbolStateSpaceLoader(
                SimpleNamespace(quiet=True), [], sp_path, 8, 4, cache_on_export=False, max_rows=1000
            )
            space = SymbolStateSpace()
            sym = Symbol(stmt_id=10, symbol_id=1, source_unit_id=2, name="x", default_data_type="int", states={1})
            st = State(
                stmt_id=11,
                state_id=501,
                value="hello",
                data_type="str",
                data_type_ids=frozenset({3, 7}),
                fields={"f": {0}},
                array=[{1}],
                tangping_flag=True,
                tangping_elements={2},
                source_symbol_id=1,
                source_state_id=500,
                access_path=[AccessPoint(kind=1, key="x", state_id=501)],
            )
            space.add(sym)
            space.add(st)

            loader.save(42, space)
            # Active bundle should store compact tuples (not dicts) and decode cleanly.
            raw_tuple = loader.active_bundle[42].flattened_item
            self.assertIsInstance(raw_tuple[0], tuple)
            decoded_active = loader.get_item_by_id(42)
            self.assertEqual(decoded_active[0].states, {1})
            self.assertEqual(decoded_active[1].fields, {"f": {0}})
            self.assertEqual(decoded_active[1].array, [{1}])
            self.assertEqual(decoded_active[1].tangping_elements, {2})
            self.assertEqual(decoded_active[1].data_type_ids, frozenset({3, 7}))
            self.assertEqual(decoded_active[1].access_path, st.access_path)

            # get_raw_item_by_id must materialize DataModel cleanly from compact tuples.
            dm = loader.get_raw_item_by_id(42)
            self.assertEqual(len(dm), 2)

            # Export Feather and reload in a fresh loader.
            loader.export()
            reloaded = SymbolStateSpaceLoader(
                SimpleNamespace(quiet=True), [], sp_path, 8, 4, cache_on_export=False, max_rows=1000
            )
            reloaded.item_id_to_bundle_id = dict(loader.item_id_to_bundle_id)
            decoded_disk = reloaded.get_item_by_id(42)
            self.assertEqual(decoded_disk[0].states, {1})
            self.assertEqual(decoded_disk[1].fields, {"f": {0}})
            self.assertEqual(decoded_disk[1].array, [{1}])
            self.assertEqual(decoded_disk[1].tangping_elements, {2})
            self.assertEqual(decoded_disk[1].data_type_ids, frozenset({3, 7}))
            self.assertEqual(decoded_disk[1].access_path, st.access_path)


class TestFastDiGraphAndSymbolGraphLoader(unittest.TestCase):
    def test_fast_digraph_contract_and_copy_isolation(self):
        from lian.common_structs import FastDiGraph, StateFlowGraph, SymbolGraph, ControlFlowGraph

        fg = FastDiGraph()
        self.assertTrue(util.is_empty(fg))
        self.assertEqual(len(fg), 0)
        self.assertEqual(fg.number_of_edges(), 0)

        fg.add_edge(1, 2, weight=5)
        fg.add_edge(2, 3)
        self.assertFalse(util.is_empty(fg))
        self.assertEqual(len(fg), 3)
        self.assertEqual(fg.number_of_edges(), 2)
        self.assertTrue(fg.has_node(3))
        self.assertIn(1, fg)
        self.assertTrue(fg.has_edge(1, 2))
        self.assertFalse(fg.has_edge(2, 1))
        self.assertEqual(set(fg.nodes()), {1, 2, 3})
        self.assertEqual(list(fg.successors(1)), [2])
        self.assertEqual(util.graph_successors(fg, 1), [2])
        self.assertEqual(util.graph_successors(fg, 99), [])

        self.assertEqual(set(fg.edges()), {(1, 2), (2, 3)})
        self.assertEqual(set(fg.edges(data="weight", default=0)), {(1, 2, 5), (2, 3, 0)})
        self.assertEqual(
            {(u, v, tuple(sorted(d.items()))) for u, v, d in fg.edges(data=True)},
            {(1, 2, (("weight", 5),)), (2, 3, ())},
        )
        self.assertEqual(set(fg.edges(data="other", default=9)), {(1, 2, 9), (2, 3, 9)})

        copied = fg.copy()
        copied.add_edge(3, 4, weight=7)
        self.assertFalse(fg.has_edge(3, 4))
        self.assertFalse(fg.has_node(4))

        nxg = fg.to_nx()
        self.assertIsInstance(nxg, nx.DiGraph)
        self.assertEqual(set(nxg.nodes()), set(fg.nodes()))
        self.assertEqual(set(nxg.edges(data="weight", default=0)), set(fg.edges(data="weight", default=0)))

        # Verify SymbolGraph uses FastDiGraph, StateFlowGraph stays nx.DiGraph, CFG uses nx.DiGraph.
        sg = SymbolGraph(1)
        self.assertIsInstance(sg.graph, FastDiGraph)
        sg.add_edge(-1, 5, 1)
        self.assertFalse(sg.graph.has_node(-1))
        sg.add_edge(10, SymbolDefNode(index=0, symbol_id=20, stmt_id=10), 2)
        self.assertEqual(sg.graph.number_of_edges(), 1)

        sfg = StateFlowGraph(1)
        self.assertIsInstance(sfg.graph, nx.DiGraph)
        cfg = ControlFlowGraph(1)
        self.assertIsInstance(cfg.graph, nx.DiGraph)
        self.assertNotIsInstance(cfg.graph, nx.MultiDiGraph)

    def test_symbol_graph_loader_roundtrip_fast_and_nx(self):
        from lian.common_structs import FastDiGraph
        from lian.config import schema
        from lian.util.loader import SymbolGraphLoader

        node_a = SymbolDefNode(index=0, symbol_id=10, stmt_id=5)
        node_b = SymbolDefNode(index=1, symbol_id=11, stmt_id=6)
        with tempfile.TemporaryDirectory(prefix="lian_sg_fast_") as tmp_dir:
            sg_loader = SymbolGraphLoader(
                SimpleNamespace(quiet=True),
                schema.symbol_graph_schema_p2,
                os.path.join(tmp_dir, "sg"),
                8,
                4,
                max_rows=1000,
                copy_on_hit=True,
            )
            fg = FastDiGraph()
            fg.add_edge(5, node_a, weight=1)
            fg.add_edge(node_a, 6, weight=2)
            sg_loader.save(1, fg)
            self.assertIsInstance(sg_loader.active_bundle[1].flattened_item[0], tuple)
            self.assertEqual(len(sg_loader.active_bundle[1].flattened_item[0]), 9)
            active_fg = sg_loader.get_item_by_id(1)
            self.assertIsInstance(active_fg, FastDiGraph)
            self.assertEqual(set(active_fg.edges(data="weight", default=0)), {(5, node_a, 1), (node_a, 6, 2)})

            nxg = nx.DiGraph()
            nxg.add_edge(7, node_b, weight=3)
            sg_loader.save(2, nxg)
            dm = sg_loader.get_raw_item_by_id(2)
            self.assertEqual(len(dm), 1)

            sg_loader.export()
            reloaded = SymbolGraphLoader(
                SimpleNamespace(quiet=True),
                schema.symbol_graph_schema_p2,
                os.path.join(tmp_dir, "sg"),
                8,
                4,
                max_rows=1000,
                copy_on_hit=True,
            )
            reloaded.item_id_to_bundle_id = dict(sg_loader.item_id_to_bundle_id)
            disk_1 = reloaded.get_item_by_id(1)
            disk_2 = reloaded.get_item_by_id(2)
            self.assertIsInstance(disk_1, FastDiGraph)
            self.assertEqual(set(disk_1.edges(data="weight", default=0)), {(5, node_a, 1), (node_a, 6, 2)})
            self.assertEqual(set(disk_2.edges(data="weight", default=0)), {(7, node_b, 3)})

    def test_cfg_analysis_produces_digraph_edges(self):
        from lian.basics.control_flow import ControlFlowAnalysis
        from lian.util.data_model import DataModel
        from lian.util.gir_block import GIRBlockViewer

        body = DataModel([
            {"stmt_id": 10, "operation": "assign_stmt", "target": "a", "operand": "1"},
            {"stmt_id": 11, "operation": "assign_stmt", "target": "b", "operand": "a"},
        ])
        empty_dm = DataModel([])
        saved = {}
        loader = SimpleNamespace(
            get_method_cfg=lambda _mid: None,
            save_method_cfg=lambda mid, g: saved.__setitem__(mid, g),
        )
        cfg = ControlFlowAnalysis(loader, 1, GIRBlockViewer(empty_dm), GIRBlockViewer(body)).analyze()
        self.assertIsInstance(cfg, nx.DiGraph)
        self.assertNotIsInstance(cfg, nx.MultiDiGraph)
        self.assertEqual(set(cfg.edges()), {(10, 11), (11, -1)})


class TestBatch2SerializationTarjanAndUtil(unittest.TestCase):
    def test_tarjan_scc_ranks_matches_networkx_condensation(self):
        from lian.core.prelim_semantics.reachability import _tarjan_scc_ranks

        def _nx_ref(g):
            sccs = list(nx.strongly_connected_components(g))
            cond = nx.condensation(g, sccs)
            mapping = cond.graph["mapping"]
            scc_rank = {idx: r for r, idx in enumerate(nx.topological_sort(cond))}
            node_rank = {n: scc_rank[mapping[n]] for n in g}
            node_trivial = {n: (len(sccs[mapping[n]]) == 1 and not g.has_edge(n, n)) for n in g}
            return node_rank, node_trivial

        graphs = []
        # Diamond
        g1 = nx.DiGraph()
        g1.add_edges_from([(1, 2), (1, 3), (2, 4), (3, 4)])
        graphs.append(g1)
        # Self-loop + loop
        g2 = nx.DiGraph()
        g2.add_edges_from([(1, 2), (2, 3), (3, 2), (3, 4), (4, 4), (4, 5)])
        graphs.append(g2)
        # Nested cycles + disconnected component
        g3 = nx.DiGraph()
        g3.add_edges_from([(1, 2), (2, 3), (3, 1), (3, 4), (4, 5), (5, 4), (5, 6), (10, 11), (11, 10)])
        g3.add_node(99)
        graphs.append(g3)

        for g in graphs:
            got_rank, got_trivial = _tarjan_scc_ranks(g)
            ref_rank, ref_trivial = _nx_ref(g)
            self.assertEqual(set(got_rank.keys()), set(ref_rank.keys()))
            self.assertEqual(got_trivial, ref_trivial)
            for u, v in g.edges():
                if got_rank[u] != got_rank[v]:
                    self.assertLess(got_rank[u], got_rank[v])
                    self.assertLess(ref_rank[u], ref_rank[v])
                else:
                    self.assertEqual(ref_rank[u], ref_rank[v])

    def test_stmt_status_and_s2space_uniform_tuple_roundtrip(self):
        from lian.util.loader import StmtStatusLoader, SymbolStateSpaceLoader

        with tempfile.TemporaryDirectory(prefix="lian_b2_ser_") as tmp_dir:
            # StmtStatusLoader with delta bit sets (>=8 bits) and empty sets
            ss_path = os.path.join(tmp_dir, "ss")
            ss_loader = StmtStatusLoader(
                SimpleNamespace(quiet=True), [], ss_path, 8, 4, cache_on_export=False, max_rows=1000
            )
            sym_nodes = [SymbolDefNode(index=i, symbol_id=100 + i, stmt_id=i + 1) for i in range(10)]
            st_nodes = [StateDefNode(index=i, state_id=200 + i, stmt_id=i + 1) for i in range(10)]
            base_sym = set(sym_nodes[:9])
            next_sym = set(sym_nodes[1:])
            base_st = set(st_nodes[:9])
            next_st = set(st_nodes[1:])
            ss_map = {
                1: StmtStatus(
                    stmt_id=1, defined_symbol=0, used_symbols=[1, 2],
                    implicitly_defined_symbols=[3], implicitly_used_symbols=[],
                    in_symbol_bits=base_sym, out_symbol_bits=base_sym,
                    defined_states={10, 11}, in_state_bits=base_st, out_state_bits=next_st,
                    field_name="fld",
                ),
                2: StmtStatus(
                    stmt_id=2, defined_symbol=-1, used_symbols=[],
                    in_symbol_bits=next_sym, out_symbol_bits=set(),
                    defined_states=set(), in_state_bits=set(), out_state_bits=next_st,
                    field_name="",
                ),
            }
            ss_loader.save(7, ss_map)
            raw_ss = ss_loader.active_bundle[7].flattened_item
            self.assertIsInstance(raw_ss[0], tuple)
            self.assertEqual(len(raw_ss[0]), 12)
            active_ss = ss_loader.get_item_by_id(7)
            dm_ss = ss_loader.get_raw_item_by_id(7)
            self.assertEqual(len(dm_ss), 2)
            ss_loader.export()

            ss_reloaded = StmtStatusLoader(
                SimpleNamespace(quiet=True), [], ss_path, 8, 4, cache_on_export=False, max_rows=1000
            )
            ss_reloaded.item_id_to_bundle_id = dict(ss_loader.item_id_to_bundle_id)
            disk_ss = ss_reloaded.get_item_by_id(7)
            for k in (1, 2):
                self.assertEqual(active_ss[k], ss_map[k])
                self.assertEqual(disk_ss[k], ss_map[k])

            # SymbolStateSpaceLoader uniform 21-tuple check
            sp_path = os.path.join(tmp_dir, "sp")
            sp_loader = SymbolStateSpaceLoader(
                SimpleNamespace(quiet=True), [], sp_path, 8, 4, cache_on_export=False, max_rows=1000
            )
            sp = SymbolStateSpace()
            sp.add(Symbol(stmt_id=1, symbol_id=50, source_unit_id=2, name="a", default_data_type="int", states={1}))
            sp.add(State(
                stmt_id=2, state_id=60, value="v", data_type="str",
                data_type_ids=frozenset({4, 5}),
                fields={"k": {1}}, array=[{1}], tangping_flag=True, tangping_elements={2},
                source_symbol_id=50, source_state_id=59,
                access_path=[AccessPoint(kind=1, key="p", state_id=61)],
            ))
            sp_loader.save(9, sp)
            raw_sp = sp_loader.active_bundle[9].flattened_item
            self.assertEqual(len(raw_sp[0]), 21)
            self.assertEqual(len(raw_sp[1]), 21)
            self.assertEqual(raw_sp[0][8], -1)
            active_sp = sp_loader.get_item_by_id(9)
            self.assertEqual(active_sp[0].states, {1})
            self.assertEqual(active_sp[1].access_path, sp[1].access_path)
            sp_loader.export()
            sp_reloaded = SymbolStateSpaceLoader(
                SimpleNamespace(quiet=True), [], sp_path, 8, 4, cache_on_export=False, max_rows=1000
            )
            sp_reloaded.item_id_to_bundle_id = dict(sp_loader.item_id_to_bundle_id)
            disk_sp = sp_reloaded.get_item_by_id(9)
            self.assertEqual(disk_sp[0].states, {1})
            self.assertEqual(disk_sp[1].data_type_ids, frozenset({4, 5}))
            self.assertEqual(disk_sp[1].access_path, sp[1].access_path)

    def test_util_is_empty_and_add_to_dict_edge_cases(self):
        import numpy as np
        import pandas as pd

        for empty_val in (None, float("nan"), pd.NA, pd.NaT, np.nan, "", [], {}, set(), (), frozenset(), pd.DataFrame(), np.array([])):
            self.assertTrue(util.is_empty(empty_val), f"expected empty: {empty_val!r}")
        for non_empty_val in (0, False, True, -1, 1.5, np.int64(0), np.bool_(False), "x", [0], {0: 0}, {0}, (0,), np.array([1])):
            self.assertFalse(util.is_empty(non_empty_val), f"expected non-empty: {non_empty_val!r}")

        d = {"none_bucket": None}
        util.add_to_dict_with_default_set(d, "a", 1)
        util.add_to_dict_with_default_set(d, "a", [2, 3])
        util.add_to_dict_with_default_set(d, "a", {3, 4})
        util.add_to_dict_with_default_set(d, "none_bucket", 5)
        self.assertEqual(d["a"], {1, 2, 3, 4})
        self.assertEqual(d["none_bucket"], {5})


class TestBatch3P2Optimizations(unittest.TestCase):
    def test_state_copy_slots_isolation_and_auto_id(self):
        from lian.config.constants import SYMBOL_OR_STATE

        orig = State(
            stmt_id=10, state_id=42, symbol_or_state=SYMBOL_OR_STATE.STATE,
            state_type=3, data_type="obj", data_type_ids=frozenset({1, 2}),
            value="v", fields={"f": {7}}, array=[{8}],
            tangping_elements={9}, tangping_flag=True,
            source_symbol_id=11, source_state_id=41,
            access_path=[AccessPoint(kind=1, key="k", state_id=42)],
        )
        cp = orig.copy(stmt_id=20)
        self.assertEqual(cp.stmt_id, 20)
        self.assertEqual(cp.state_id, 42)
        self.assertEqual(cp.source_state_id, 41)
        self.assertEqual(cp.data_type_ids, frozenset({1, 2}))
        self.assertEqual(cp.fields, {"f": {7}})
        self.assertEqual(cp.array, [{8}])
        self.assertEqual(cp.tangping_elements, {9})
        self.assertEqual(cp.tangping_flag, True)
        self.assertEqual(cp.access_path, orig.access_path)
        cp.fields["f"].add(99)
        cp.array[0].add(88)
        cp.tangping_elements.add(77)
        cp.access_path.append(AccessPoint(kind=1, key="k2", state_id=43))
        self.assertEqual(orig.fields, {"f": {7}})
        self.assertEqual(orig.array, [{8}])
        self.assertEqual(orig.tangping_elements, {9})
        self.assertEqual(len(orig.access_path), 1)

        # Unallocated state_id == -1 must allocate a fresh id on copy.
        raw_st = object.__new__(State)
        raw_st.stmt_id = 1
        raw_st.state_id = -1
        raw_st.symbol_or_state = SYMBOL_OR_STATE.STATE
        raw_st.state_type = 0
        raw_st.data_type = ""
        raw_st.data_type_ids = frozenset()
        raw_st.value = ""
        raw_st.fields = {}
        raw_st.array = []
        raw_st.tangping_elements = set()
        raw_st.tangping_flag = False
        raw_st.source_symbol_id = -1
        raw_st.source_state_id = -1
        raw_st.access_path = []
        raw_cp = raw_st.copy()
        self.assertGreater(raw_cp.state_id, 0)
        self.assertEqual(raw_cp.source_state_id, raw_cp.state_id)

    def test_extract_related_elements_single_pass_remap(self):
        sp = SymbolStateSpace()
        unused = State(stmt_id=1, state_id=100, value="drop")
        leaf = State(stmt_id=2, state_id=101, value="leaf")
        root = State(
            stmt_id=3, state_id=102, value="root",
            fields={"f": {1}}, array=[{1}], tangping_elements={1}, tangping_flag=True,
        )
        sym = Symbol(stmt_id=4, symbol_id=50, name="s", states={2})
        sp.add(unused)  # 0
        sp.add(leaf)    # 1
        sp.add(root)    # 2
        sp.add(sym)     # 3

        sub = sp.extract_related_elements_to_new_space([3])
        self.assertEqual(len(sub), 3)
        self.assertEqual(sub.old_index_to_new_index, {1: 0, 2: 1, 3: 2})
        self.assertEqual(sub.new_index_to_old_index, {0: 1, 1: 2, 2: 3})
        self.assertEqual(sub.state_index_to_id, {0: 101, 1: 102})
        self.assertEqual(sub[2].states, {1})
        self.assertEqual(sub[1].fields, {"f": {0}})
        self.assertEqual(sub[1].array, [{0}])
        self.assertEqual(sub[1].tangping_elements, {0})
        # Source must stay unmutated.
        self.assertEqual(sp[2].fields, {"f": {1}})
        self.assertEqual(sp[3].states, {2})

    def test_state_to_compact_row_empty_fast_path_matches_to_dict(self):
        st = State(stmt_id=5, state_id=55, value="abc", data_type="str", state_type=1, source_symbol_id=9, source_state_id=54)
        row = st.to_compact_row(3, 77)
        d = st.to_dict(3, 77)
        self.assertEqual(len(row), 21)
        self.assertEqual(row[0], d["index"])
        self.assertEqual(row[1], d["symbol_or_state"])
        self.assertEqual(row[2], d["stmt_id"])
        self.assertEqual(row[8], d["state_id"])
        self.assertEqual(row[9], d["data_type"])
        self.assertEqual(row[10], d["data_type_ids"])
        self.assertEqual(row[11], d["value"])
        self.assertEqual(row[12], d["fields"])
        self.assertEqual(row[13], d["array"])
        self.assertEqual(row[14], d["method_id"])
        self.assertEqual(row[15], d["state_type"])
        self.assertEqual(row[16], d["tangping_flag"])
        self.assertEqual(row[17], d["tangping_elements"])
        self.assertEqual(row[18], d["source_symbol_id"])
        self.assertEqual(row[19], d["source_state_id"])
        self.assertEqual(row[20], d["access_path"])


if __name__ == "__main__":
    unittest.main()
