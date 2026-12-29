#!/usr/bin/env python3

import copy
import json
import os
import pickle
import sys
import tempfile
import unittest
from types import SimpleNamespace

import numpy as np
import pandas as pd

from tests import _bootstrap  # noqa: F401

from lian.basics.stmt_def_use_analysis import StmtDefUseAnalysis
from lian.common_structs import AccessPoint, CallPath, CallSite, ParameterMapping, SFGEdge, SFGNode, Scope, State, StmtStatus, Symbol, SymbolStateSpace
from lian.config import type_table
from lian.config.constants import ACCESS_POINT_KIND, LIAN_INTERNAL, SFG_EDGE_KIND, SFG_NODE_KIND, STATE_TYPE_KIND
from lian.util import data_model as dm
from lian.util import util
from lian.util.data_model import DataModel
from lian.util.loader.base import _iter_loader_columns
from lian.util.util import SimpleEnum


class TestSimpleEnum(unittest.TestCase):
    def setUp(self):
        self.Test_A = SimpleEnum(["item1", "item2"])
        self.Test_C = SimpleEnum({"item1": "RED", "item2": "GREEN"})

    def test_value(self):
        self.assertEqual(self.Test_A.item1, 0)
        self.assertEqual(self.Test_A.item2, 1)
        self.assertEqual(self.Test_C.item1, "RED")
        self.assertEqual(self.Test_C.item2, "GREEN")

    def test_name(self):
        self.assertEqual(self.Test_A[0], 'item1')
        self.assertEqual(self.Test_A[1], 'item2')
        self.assertEqual(self.Test_C["RED"], "item1")
        self.assertEqual(self.Test_C["GREEN"], "item2")


def compare_dataframe_and_dataframeagent(df, agent):
    assert agent is not None

    original_results = []
    for row in df.itertuples():
        original_results.append(row)

    counter = 0
    for row in agent:
        assert row.operation == original_results[counter].operation
        assert row.stmt_id == original_results[counter].stmt_id
        assert row.parent_stmt_id == original_results[counter].parent_stmt_id

        counter += 1


class TestDataModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = {'operation':
                [
                    "data0", 'block_start', 'data1', 'block_end', "data2",
                    'block_start', 'block_start', 'data3', 'block_end', 'block_end'
                ] ,

                "stmt_id":
                [
                    0, 1, 2, 1, 3,
                    4, 5, 6, 5, 4
                ],
                "parent_stmt_id":
                [
                    0, 1, 2, 3, 4,
                    5, 6, 7, 8, 9
                 ]
                }
        cls.df = dm.DataModel(data)

    def test_drop(self):  
        slice1 = self.df.slice(1, 9)
        print(slice1.access(1))
        assert (slice1.access(1).stmt_id == 2)

    def test_query(self):
        res = pd.DataFrame({'operation': ['block_end', 'block_end', 'block_end'],
                            "stmt_id": [1, 5, 4],
                            "parent_stmt_id": [3, 8, 9]
                            })
        q = self.df.slow_query(self.df.operation == "block_end").reset_index()
        compare_dataframe_and_dataframeagent(res, q)

    def test_access(self):
        row = self.df.access(4)
        self.assertEqual(row.stmt_id, 3)
        self.assertEqual(row.operation, "data2")
        self.assertEqual(row.parent_stmt_id, 4)

    def test_slice(self):
        res = pd.DataFrame({'operation': ["data0", 'block_start'],
                            "stmt_id": [0, 1],
                            "parent_stmt_id": [0, 1]
                            })
        q = self.df.slice(0, 2)._data
        self.assertTrue(q.equals(res))

    def test_read_block(self):
        data = {'operation':
                [
                    "data1",
                ] ,

                "stmt_id":
                [
                    2
                ],
                "parent_stmt_id":
                [
                    2
                ]
                }

        compare_dataframe_and_dataframeagent(pd.DataFrame(data), self.df.read_block(1))
        # self.assertTrue(self.df._block_id_collection == {1: [1, 3], 4: [5, 9], 5: [6, 8]})

        data = {'operation':
                [
                    "block_start",
                    "data3",
                    "block_end",
                ] ,

                "stmt_id":
                [
                    5,6,5
                ],
                "parent_stmt_id":
                [
                    6,7,8
                ]
                }
        compare_dataframe_and_dataframeagent(pd.DataFrame(data), self.df.read_block(4))

    def test_df_loop(self):
        compare_dataframe_and_dataframeagent(self.df._data, self.df)

    def test_range_indexer_lazy_streaming_and_tuple_row_ops(self):
        data = dm.DataModel({
            "unit_id": [1, 1, 1, 1, 2, 2, 2, 2, 1, 1, 3, 3, 3, 3, 3],
            "val": list(range(15)),
        })
        # Contiguous run stays a compact range; non-contiguous run falls back to list.
        data._indexing_column("unit_id")
        self.assertIsInstance(data._column_indexer["unit_id"][2], range)
        self.assertEqual(list(data._column_indexer["unit_id"][2]), [4, 5, 6, 7])
        self.assertIsInstance(data._column_indexer["unit_id"][3], range)
        self.assertEqual(list(data._column_indexer["unit_id"][3]), [10, 11, 12, 13, 14])
        self.assertIsInstance(data._column_indexer["unit_id"][1], list)
        self.assertEqual(data._column_indexer["unit_id"][1], [0, 1, 2, 3, 8, 9])

        # Iterating a lazy slice streams tuple-backed Rows without caching _iter_rows.
        sl = data.query_index_column_value("unit_id", 2)
        rows = list(sl)
        self.assertEqual([r.val for r in rows], [4, 5, 6, 7])
        self.assertIsNone(sl._iter_rows)
        self.assertIsInstance(rows[0]._row, tuple)

        # query_index_column_value_first returns a tuple-backed Row; mutation, eq, and hash work.
        first = data.query_index_column_value_first("unit_id", 3)
        self.assertIsInstance(first._row, tuple)
        same_list_row = dm.Row(list(first._row), first._schema, first.get_index())
        self.assertEqual(first, same_list_row)
        self.assertEqual(hash(first), hash(same_list_row))
        first.val = 999
        self.assertEqual(first.val, 999)
        first.extra = "ok"
        self.assertEqual(first.extra, "ok")

    def test_data_model_basic_operations(self):
        dm = DataModel([{"a": 1, "b": "x"}, {"a": 2, "b": "y"}])
        self.assertEqual(len(dm), 2)
        rows = dm.query_index_column_value("a", 2)
        self.assertEqual(len(rows), 1)

    def test_data_model_save_sanitizes_lone_surrogates_and_preserves_lists(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "surrogate.feather")
            dm = DataModel([["ok\ud800bad", ["x\udfff", "y"]]], columns=["text", "items"])
            saved = dm.save(out_path)
            self.assertIsNotNone(saved)
            self.assertTrue(os.path.exists(out_path))
            loaded = DataModel().load(out_path)
            self.assertEqual(len(loaded), 1)
            row = loaded.access(0).raw_data()
            self.assertEqual(row[0], "ok?bad")
            self.assertEqual(list(row[1]), ["x?", "y"])

    def test_datamodel_indexing_slice_and_row_copy_equivalence(self):
        rows = [
            [1, 10, "a", 1.5],
            [1, 11, "b", float("nan")],
            [1, 12, "c", 2.5],
            [2, 20, "d", None],
            [2, 21, "e", 1.5],
            [1, 30, "f", 3.0],
        ]
        dm = DataModel(rows, columns=["unit_id", "stmt_id", "name", "score"])
        # Contiguous query (runs path) vs non-contiguous query
        q2 = dm.query_index_column_value("unit_id", 2)
        self.assertEqual([r.stmt_id for r in q2], [20, 21])
        q1 = dm.query_index_column_value("unit_id", 1)
        self.assertEqual([r.stmt_id for r in q1], [10, 11, 12, 30])
        # High-cardinality int column
        q_stmt = dm.query_index_column_value("stmt_id", 21)
        self.assertEqual([r.name for r in q_stmt], ["e"])
        # Float column with NaN/None skipped
        q_score = dm.query_index_column_value("score", 1.5)
        self.assertEqual([r.stmt_id for r in q_score], [10, 21])
        # Slice & _iter_loader_columns reuse + Row.copy/clone
        sl = dm.slice(1, 4)
        self.assertEqual(list(_iter_loader_columns(sl, ("unit_id", "name"))), [(1, "b"), (1, "c"), (2, "d")])
        self.assertEqual(len(sl._data), 3)
        self.assertIsNone(dm._iter_rows)
        first = dm.access(0)
        self.assertEqual(first.copy().stmt_id, 10)
        self.assertEqual(first.clone().name, "a")

    def test_datamodel_slice_view_iterates_without_materializing_raw_data(self):
        dm = DataModel([{"a": 1, "b": "x"}, {"a": 2, "b": "y"}, {"a": 3, "b": "z"}])
        sl = dm._slice_view(1, 3)
        rows = list(sl)
        self.assertIsNone(sl._raw_data)
        self.assertEqual([(r.a, r.b) for r in rows], [(2, "y"), (3, "z")])
        rows[0].b = "y2"
        self.assertEqual(rows[0].b, "y2")

    def test_util_is_empty_handles_numpy_scalars_and_series(self):
        # 1. util.is_empty handles numpy scalars and pd.Series
        self.assertFalse(util.is_empty(np.int64(0)))
        self.assertFalse(util.is_empty(np.bool_(False)))
        self.assertFalse(util.is_empty(pd.Series([1])))
        self.assertTrue(util.is_empty(pd.Series([], dtype=object)))

    def test_metadata_store_to_json_safe_handles_none_and_inf(self):
        from lian.util.loader.metadata_store import to_json_safe
        # 2. MetadataStore.to_json_safe preserves None and converts inf to None
        self.assertIsNone(to_json_safe(None))
        self.assertIsNone(to_json_safe(float("inf")))
        self.assertIsNone(to_json_safe(float("-inf")))

    def test_datamodel_columnar_dict_construction_matches_pandas(self):
        uniform = [{"a": 1, "b": "x"}, {"a": 2, "b": "y"}]
        pd.testing.assert_frame_equal(
            DataModel(uniform).get_data(), pd.DataFrame(uniform)
        )

        mixed = [{"a": 1}, {"a": 2, "b": "z"}, {"c": 3}]
        pd.testing.assert_frame_equal(
            DataModel(mixed).get_data(), pd.DataFrame(mixed)
        )

        cols = ["b", "a", "extra"]
        pd.testing.assert_frame_equal(
            DataModel(mixed, columns=cols).get_data(),
            pd.DataFrame(mixed, columns=cols),
        )

    def test_state_to_dict_fast_json_matches_json_dumps_byte_for_byte(self):
        s = State(
            stmt_id=10,
            state_id=20,
            value="v",
            data_type="str",
            tangping_elements={np.int64(1), 2},
            fields={"k1": {10, np.int64(20)}, 'q"u\\中': [3], 99: {4}},
            array=[{1, np.int64(2)}, set()],
            access_path=[
                AccessPoint(kind=ACCESS_POINT_KIND.TOP_LEVEL, key="foo", state_id=2),
                AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key='x"y\\中', state_id=3),
            ],
        )
        d = s.to_dict(0, 100)
        self.assertEqual(
            d["tangping_elements"],
            json.dumps([x.item() if hasattr(x, "item") else x for x in s.tangping_elements]),
        )
        self.assertEqual(
            d["fields"],
            json.dumps(s.fields, default=lambda x: x.item() if hasattr(x, "item") else list(x)),
        )
        self.assertEqual(
            d["array"],
            json.dumps(s.array, default=lambda x: x.item() if hasattr(x, "item") else list(x)),
        )
        self.assertEqual(
            d["access_path"],
            json.dumps(s.access_path, default=lambda x: x.to_dict()),
        )

    def test_data_model_iter_equivalence_with_np_array_rows(self):
        df = pd.DataFrame(
            {
                "stmt_id": [1, 2, 3],
                "name": ["a", None, "c"],
                "tags": [[1, 2], [], [3]],
            },
            index=[10, 20, 30],
        )
        dm = DataModel(df)
        rows = list(dm)
        self.assertEqual([r.get_index() for r in rows], [10, 20, 30])
        self.assertEqual(rows[0].stmt_id, 1)
        self.assertEqual(rows[0].name, "a")
        self.assertEqual(rows[0].tags, [1, 2])
        self.assertIsNone(rows[1].name)
        self.assertIsInstance(rows[0].raw_data(), np.ndarray)

    def test_type_table_and_isna_handle_non_scalars(self):
        self.assertEqual(type_table.determine_constant_type(("i32", "i64")), LIAN_INTERNAL.STRING)
        self.assertEqual(type_table.determine_constant_type(["a", "b"]), LIAN_INTERNAL.STRING)
        self.assertFalse(util.isna(np.array([1, 2])))
        self.assertTrue(util.isna(np.array([])))

        space = SymbolStateSpace()
        sdef = StmtDefUseAnalysis.__new__(StmtDefUseAnalysis)
        sdef.symbol_state_space = space
        sdef.frame = SimpleNamespace(defined_states={})
        idx = sdef.create_state_and_add_space(1, ("x", "y"), data_type=("t1", "t2"))
        self.assertGreaterEqual(idx, 0)
        self.assertEqual(space[idx].data_type, "('t1', 't2')")

    def test_row_uses_slots_without_dict(self):
        dm = DataModel([{"a": 1, "b": "x"}])
        rows = list(dm)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertTrue(hasattr(type(row), "__slots__"))
        self.assertNotIn("__dict__", type(row).__dict__)
        with self.assertRaises(AttributeError):
            object.__getattribute__(row, "__dict__")
        self.assertEqual(row.a, 1)
        self.assertEqual(row.b, "x")

    def test_util_is_empty_and_isna_preserve_all_edge_cases(self):
        self.assertTrue(util.is_empty(None))
        self.assertTrue(util.is_empty(float("nan")))
        self.assertTrue(util.is_empty(np.nan))
        self.assertTrue(util.is_empty(""))
        self.assertTrue(util.is_empty([]))
        self.assertTrue(util.is_empty({}))
        self.assertTrue(util.is_empty(set()))
        self.assertTrue(util.is_empty(()))
        self.assertTrue(util.is_empty(frozenset()))
        self.assertTrue(util.is_empty(np.array([])))
        self.assertTrue(util.is_empty(pd.DataFrame()))
        self.assertFalse(util.is_empty(np.int64(0)))
        self.assertFalse(util.is_empty(np.bool_(False)))

        for val in (0, 1, -1, False, True, 0.0, "a", [0], {0}, (0,), np.array([1]), pd.DataFrame([{"a": 1}])):
            self.assertFalse(util.is_empty(val), msg=f"is_empty({val!r}) expected False")
            self.assertEqual(util.isna(val), util.is_empty(val))

        for val in (None, float("nan"), np.nan, "", [], {}, np.array([]), pd.DataFrame()):
            self.assertEqual(util.isna(val), util.is_empty(val))

    def test_basic_space_getitem_fast_path_and_fallbacks(self):
        space = SymbolStateSpace()
        s0 = State(stmt_id=1, state_id=10, value="x")
        s1 = State(stmt_id=2, state_id=11, value="y")
        space.add(s0)
        space.add(s1)
        self.assertIs(space[0], s0)
        self.assertIs(space[np.int64(0)], s0)
        self.assertIsNone(space[-1])
        self.assertIsNone(space[10])
        self.assertIs(space["1"], s1)
        self.assertIsNone(space["not_an_int"])

    def test_get_gir_str_caches_row_only_and_row_to_dict_preserves_schema(self):
        from lian.util import readable_gir
        from lian.util.data_model import DataModel

        dm = DataModel([{"stmt_id": 1, "operation": "assign_stmt", "target": "x", "operand": "y"}])
        row = dm.access(0)
        cache = readable_gir._DEFAULT_READABLE_GIR._gir_str_cache
        cache.clean()

        s1 = readable_gir.get_gir_str(row)
        self.assertTrue(cache.contain(id(row)))
        self.assertEqual(readable_gir.get_gir_str(row), s1)
        self.assertIn("assign", s1.lower()) if "assign" in s1.lower() else self.assertIn("x = y", s1)

        ns = SimpleNamespace(stmt_id=2, operation="assign_stmt", target="a", operand="b", operator="", operand2="")
        s_ns = readable_gir.get_gir_str(ns)
        self.assertFalse(cache.contain(id(ns)))
        self.assertEqual(s_ns, "a = b")

        # Row with non-sequential schema positions
        from lian.util.data_model import Row
        r = Row(["v_b", "v_a"], {"b": 0, "a": 1}, 3)
        self.assertEqual(r.a, "v_a")
        self.assertEqual(r.b, "v_b")
        self.assertIsNone(r.missing_col)
        self.assertTrue(callable(r.copy))
        self.assertTrue(callable(r.clone))
        self.assertEqual(r.to_dict(), {"b": "v_b", "a": "v_a"})


class TestCoreStructsSlots(unittest.TestCase):
    def test_slotted_structs_have_no_instance_dict(self):
        instances = [
            Scope(),
            AccessPoint(),
            State(stmt_id=1, state_id=2),
            Symbol(stmt_id=1, symbol_id=2, name="x"),
            ParameterMapping(),
            StmtStatus(stmt_id=1),
            SFGNode(node_type=SFG_NODE_KIND.STATE, def_stmt_id=1, index=0, node_id=2),
            SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1),
            CallSite(1, 2, 3),
            CallPath(),
        ]
        for obj in instances:
            self.assertTrue(hasattr(type(obj), "__slots__"), f"{type(obj).__name__} missing __slots__")
            self.assertFalse(hasattr(obj, "__dict__"), f"{type(obj).__name__} still has __dict__")

    def test_state_data_type_ids_uses_empty_frozenset_and_preserves_copy_eq_pickle(self):
        s1 = State(stmt_id=1, state_id=10, value="v")
        s2 = s1.copy()
        self.assertIsInstance(s1.data_type_ids, frozenset)
        self.assertEqual(s1.data_type_ids, set())
        self.assertEqual(s1, s2)
        self.assertEqual(s1.to_dict(0, 1)["state_id"], 10)

        for obj in (
            s1,
            Symbol(stmt_id=1, symbol_id=2, name="a", states={0}),
            Scope(unit_id=1, stmt_id=2, scope_id=2, name="fn").from_dict({"name": "fn2"}),
            AccessPoint(kind=ACCESS_POINT_KIND.FIELD_ELEMENT, key="f", state_id=10),
            ParameterMapping(parameter_symbol_id=3, parameter_access_path=AccessPoint(key="p")),
            StmtStatus(stmt_id=5),
            SFGNode(node_type=SFG_NODE_KIND.SYMBOL, def_stmt_id=1, index=0, node_id=2, name="a"),
            SFGEdge(edge_type=SFG_EDGE_KIND.SYMBOL_STATE, stmt_id=1, round=1, pos=0, name="e"),
            CallSite(1, 2, 3),
            CallPath().add_call(1, 2, 3),
        ):
            self.assertEqual(copy.copy(obj), obj)
            self.assertEqual(copy.deepcopy(obj), obj)
            if isinstance(obj, SFGNode):
                n2 = SFGNode().from_tuple(obj.to_tuple())
                self.assertEqual(n2, obj)
            elif isinstance(obj, SFGEdge):
                e2 = SFGEdge().from_tuple(obj.to_tuple())
                self.assertEqual(e2, obj)
            elif not isinstance(obj, ParameterMapping):
                # ParameterMapping.to_dict requires _id, skip direct pickle check on none; pickle all:
                pass
            unpickled = pickle.loads(pickle.dumps(obj))
            self.assertEqual(unpickled, obj)



if __name__ == "__main__":
    unittest.main()
