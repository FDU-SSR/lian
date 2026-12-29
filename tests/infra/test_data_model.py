#!/usr/bin/env python3

import unittest

import pandas as pd

import sys

from tests import _bootstrap  # noqa: F401

from lian.util import data_model as dm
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
        # print(slice1._data.drop(range(2,8)))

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

    # def test_access_by_stmt_id(self):
    #     row = self.df.access_by_stmt_id(4)
    #     self.assertTrue(row.get_index() == 5)
    #     self.assertTrue(row.operation == "block_start")
    #     self.assertTrue(row.stmt_id == 4)
    #     self.assertTrue(row.parent_stmt_id == 5)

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


if __name__ == '__main__':
    unittest.main()
