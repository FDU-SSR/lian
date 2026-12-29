#!/usr/bin/env python3

import unittest

from tests import _bootstrap  # noqa: F401
from lian.common_structs import CallPath, CallSite, PathManager


class TestPathManager(unittest.TestCase):
    def test_distinct_branches_coexist(self):
        manager = PathManager()
        path1 = CallPath((
            CallSite(1, 2, 3),
            CallSite(3, 4, 5),
            CallSite(5, 6, 7),
            CallSite(7, 8, 9),
            CallSite(9, 10, 11),
        ))
        path2 = CallPath((
            CallSite(1, 2, 3),
            CallSite(3, 4, 5),
            CallSite(5, 12, 13),
        ))
        path3 = CallPath((
            CallSite(1, 2, 3),
            CallSite(3, 14, 15),
        ))

        self.assertTrue(manager.add_path(path1))
        self.assertTrue(manager.add_path(path2))
        self.assertTrue(manager.add_path(path3))
        self.assertEqual(len(manager.paths), 3)
        self.assertIn(path1, manager.paths)
        self.assertIn(path2, manager.paths)
        self.assertIn(path3, manager.paths)

        prefix1 = CallPath((CallSite(1, 2, 3),))
        prefix2 = CallPath((CallSite(1, 2, 3), CallSite(3, 4, 5)))
        self.assertFalse(manager.add_path(prefix1))
        self.assertFalse(manager.add_path(prefix2))
        self.assertEqual(len(manager.paths), 3)

    def test_same_branch_prefix_replacement(self):
        manager = PathManager()
        short_path = CallPath((CallSite(1, 2, 3), CallSite(3, 4, 5)))
        long_path = CallPath((CallSite(1, 2, 3), CallSite(3, 4, 5), CallSite(5, 6, 7)))

        self.assertTrue(manager.add_path(short_path))
        self.assertTrue(manager.add_path(long_path))
        self.assertNotIn(short_path, manager.paths)
        self.assertIn(long_path, manager.paths)
        self.assertEqual(len(manager.paths), 1)

        manager.remove_path(long_path)
        self.assertTrue(manager.add_path(long_path))
        self.assertFalse(manager.add_path(short_path))
        self.assertIn(long_path, manager.paths)
        self.assertNotIn(short_path, manager.paths)
        self.assertEqual(len(manager.paths), 1)

    def test_multilevel_branch_tree(self):
        manager = PathManager()
        branch_a = CallPath((
            CallSite(1, 2, 3),
            CallSite(3, 4, 5),
            CallSite(5, 6, 7),
            CallSite(7, 8, 9),
        ))
        branch_b = CallPath((
            CallSite(1, 2, 3),
            CallSite(3, 4, 5),
            CallSite(5, 12, 13),
        ))
        branch_c = CallPath((CallSite(1, 2, 3), CallSite(3, 14, 15)))

        self.assertTrue(manager.add_path(branch_a))
        self.assertTrue(manager.add_path(branch_b))
        self.assertTrue(manager.add_path(branch_c))
        self.assertEqual(len(manager.paths), 3)

        self.assertFalse(manager.add_path(CallPath((CallSite(1, 2, 3),))))
        self.assertFalse(manager.add_path(CallPath((CallSite(1, 2, 3), CallSite(3, 4, 5)))))
        self.assertFalse(manager.add_path(CallPath((
            CallSite(1, 2, 3),
            CallSite(3, 4, 5),
            CallSite(5, 6, 7),
        ))))
        self.assertEqual(len(manager.paths), 3)

        branch_a_extended = CallPath((
            CallSite(1, 2, 3),
            CallSite(3, 4, 5),
            CallSite(5, 6, 7),
            CallSite(7, 8, 9),
            CallSite(9, 10, 11),
        ))
        self.assertTrue(manager.add_path(branch_a_extended))
        self.assertNotIn(branch_a, manager.paths)
        self.assertIn(branch_a_extended, manager.paths)
        self.assertIn(branch_b, manager.paths)
        self.assertIn(branch_c, manager.paths)
        self.assertEqual(len(manager.paths), 3)

    def test_edge_cases(self):
        manager = PathManager()
        single = CallPath((CallSite(100, 101, 102),))
        single_ext = CallPath((CallSite(100, 101, 102), CallSite(102, 103, 104)))
        negative = CallPath((CallSite(-1, 2, 3),))

        self.assertTrue(manager.add_path(single))
        self.assertTrue(manager.add_path(single_ext))
        self.assertNotIn(single, manager.paths)
        self.assertIn(single_ext, manager.paths)
        self.assertFalse(manager.add_path(single))
        self.assertFalse(manager.add_path(negative))
        self.assertFalse(manager.add_path(single_ext))

    def test_nested_prefix_chain(self):
        manager = PathManager()
        level1 = CallPath((CallSite(1, 2, 3),))
        level2 = CallPath((CallSite(1, 2, 3), CallSite(3, 4, 5)))
        level3 = CallPath((CallSite(1, 2, 3), CallSite(3, 4, 5), CallSite(5, 6, 7)))
        level4 = CallPath((
            CallSite(1, 2, 3),
            CallSite(3, 4, 5),
            CallSite(5, 6, 7),
            CallSite(7, 8, 9),
        ))

        self.assertTrue(manager.add_path(level1))
        self.assertTrue(manager.add_path(level2))
        self.assertNotIn(level1, manager.paths)
        self.assertTrue(manager.add_path(level3))
        self.assertNotIn(level2, manager.paths)
        self.assertTrue(manager.add_path(level4))
        self.assertNotIn(level3, manager.paths)
        self.assertEqual(len(manager.paths), 1)
        self.assertIn(level4, manager.paths)

    def test_realistic_call_paths(self):
        manager = PathManager()
        call_path_1 = CallPath((CallSite(1, 10, 2), CallSite(2, 20, 3), CallSite(3, 30, 4)))
        call_path_2 = CallPath((CallSite(1, 10, 2), CallSite(2, 20, 3), CallSite(3, 35, 5)))
        call_path_3 = CallPath((CallSite(1, 10, 2), CallSite(2, 25, 6)))

        self.assertTrue(manager.add_path(call_path_1))
        self.assertTrue(manager.add_path(call_path_2))
        self.assertTrue(manager.add_path(call_path_3))
        self.assertEqual(len(manager.paths), 3)

        partial = CallPath((CallSite(1, 10, 2), CallSite(2, 20, 3)))
        self.assertFalse(manager.add_path(partial))


if __name__ == "__main__":
    unittest.main()
