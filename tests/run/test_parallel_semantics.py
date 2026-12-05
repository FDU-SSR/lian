#!/usr/bin/env python3

import contextlib
import io
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

import tests.run.init_test as init_test

from lian.common_structs import State, Symbol, SymbolStateSpace
from lian.common_structs.state_space import (
    configure_state_id_stride,
    get_global_state_id,
)
from lian.config import config, schema
from lian.main import Lian
from lian.util.loader.base import GeneralLoader, _iter_loader_columns
from lian.util.loader.basic_loaders import UniqueSymbolIDAssignerLoader
from lian.util.parallel import partition_lpt, run_fork_workers


class _ShardTestLoader(GeneralLoader):
    def query_flattened_item_when_loading(self, item_id, bundle_data):
        return bundle_data.query_index_column_value("unit_id", item_id)

    def flatten_item_when_saving(self, item_id, item_content):
        return [{"unit_id": item_id, "val": v} for v in item_content]

    def unflatten_item_dataframe_when_loading(self, item_id, item_df):
        if isinstance(item_df, list):
            return [row["val"] for row in item_df]
        return [row[0] for row in _iter_loader_columns(item_df, ("val",))]


def _shard_worker(loader, worker_idx, num_workers, unit_ids):
    loader.begin_worker_shard(worker_idx, num_workers)
    for uid in unit_ids:
        loader.save(uid, [uid * 10 + 1, uid * 10 + 2])
    return loader.finish_worker_shard()


def _stride_id_worker(state, worker_idx, num_workers, count):
    start_state_id, id_assigner = state
    configure_state_id_stride(start_state_id + worker_idx, num_workers)
    id_assigner.configure_worker_stride(worker_idx, num_workers)
    state_ids = [State(stmt_id=1).state_id for _ in range(count)]
    neg_ids = [id_assigner.assign_new_unique_negative_id() for _ in range(count)]
    return (
        state_ids,
        get_global_state_id(),
        neg_ids,
        id_assigner.finish_worker_stride(),
    )


class TestParallelSemantics(unittest.TestCase):
    def test_partition_lpt_balances_deterministically(self):
        items = list(range(10))
        weights = {i: (i + 1) * 10 for i in items}
        b1 = partition_lpt(items, weights.__getitem__, 4)
        b2 = partition_lpt(items, weights.__getitem__, 4)
        self.assertEqual(b1, b2)
        flat = sorted(x for bucket in b1 for x in bucket)
        self.assertEqual(flat, items)

    def test_general_loader_worker_sharding_and_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            opts = SimpleNamespace(debug=False)
            bundle_prefix = os.path.join(tmp, "shard_test")
            loader = _ShardTestLoader(
                opts, ["unit_id", "val"], bundle_prefix, 16, 8, max_rows=3
            )
            loader.save(0, [1, 2])
            loader.export()

            worker_batches = [[1, 2, 3, 4], [5, 6, 7, 8], [9, 10, 11], [12, 13, 14]]
            results = run_fork_workers(loader, _shard_worker, worker_batches)
            for written, next_bundle_id in results:
                loader.merge_worker_shard(written, next_bundle_id)

            for uid in range(15):
                expected = [1, 2] if uid == 0 else [uid * 10 + 1, uid * 10 + 2]
                self.assertEqual(loader.get_item_by_id(uid), expected)

            loader.export_indexing()
            restored = _ShardTestLoader(
                opts, ["unit_id", "val"], bundle_prefix, 16, 8, max_rows=3
            )
            restored.restore_indexing()
            for uid in range(15):
                expected = [1, 2] if uid == 0 else [uid * 10 + 1, uid * 10 + 2]
                self.assertEqual(restored.get_item_by_id(uid), expected)

    def test_strided_id_allocators_disjoint_and_monotonic(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_state_id = get_global_state_id()
            try:
                configure_state_id_stride(1000, 1)
                id_assigner = UniqueSymbolIDAssignerLoader(os.path.join(tmp, "uid"))
                base_neg = id_assigner.negative_symbol_id
                results = run_fork_workers(
                    (get_global_state_id(), id_assigner),
                    _stride_id_worker,
                    [7, 7, 7, 7],
                )
                all_state_ids = []
                all_neg_ids = []
                max_next_state = get_global_state_id()
                for s_ids, next_sid, n_ids, min_neg in results:
                    all_state_ids.extend(s_ids)
                    all_neg_ids.extend(n_ids)
                    if next_sid > max_next_state:
                        max_next_state = next_sid
                    id_assigner.merge_worker_negative_id(min_neg)

                configure_state_id_stride(max_next_state, 1)
                self.assertEqual(len(all_state_ids), 28)
                self.assertEqual(len(set(all_state_ids)), 28)
                self.assertEqual(len(all_neg_ids), 28)
                self.assertEqual(len(set(all_neg_ids)), 28)
                self.assertTrue(all(sid >= 1000 for sid in all_state_ids))
                self.assertTrue(all(nid < base_neg for nid in all_neg_ids))

                resumed_sid = State(stmt_id=2).state_id
                self.assertGreater(resumed_sid, max(all_state_ids))
                resumed_nid = id_assigner.assign_new_unique_negative_id()
                self.assertLess(resumed_nid, min(all_neg_ids))
            finally:
                configure_state_id_stride(old_state_id, 1)

    def _run_fixture_project(self, lang, files, cores):
        old_argv = sys.argv
        old_debug = config.DEBUG_FLAG
        configure_state_id_stride(config.START_INDEX, 1)
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = os.path.join(tmp, "repo")
            ws_dir = os.path.join(tmp, "ws")
            for rel_path, content in files.items():
                full_path = os.path.join(repo_dir, rel_path)
                os.makedirs(os.path.dirname(full_path), exist_ok=True)
                with open(full_path, "w") as f:
                    f.write(content)
            try:
                config.DEBUG_FLAG = False
                sys.argv = [
                    "lian", "semantic", "-l", lang, "--enable-p2",
                    "-c", "1", "-f", "-q", repo_dir, "-w", ws_dir,
                ]
                with contextlib.redirect_stdout(io.StringIO()):
                    lian = Lian().parse_cmds().init_submodules()
                    lian.lang_analysis()
                    lian.options.cores = cores
                    lian.semantic_analysis()

                loader = lian.loader
                grouped = loader.get_grouped_methods()
                grouped_snapshot = {
                    field: set(getattr(grouped, field))
                    for field in (
                        "no_callees",
                        "only_direct_callees",
                        "mixed_direct_callees",
                        "only_dynamic_callees",
                        "containing_dynamic_callees",
                        "containing_error_callees",
                    )
                }

                bcg = loader.get_classified_method_call()
                bcg_edges = {
                    (u, v, d.get("weight"))
                    for u, v, d in bcg.graph.edges(data=True)
                }

                imp_graph = loader.get_import_graph()
                imp_nodes = loader._import_graph_loader.symbol_id_to_import_node or {}

                def _norm_node(nid):
                    if isinstance(nid, int) and nid < 0:
                        node = imp_nodes.get(nid)
                        return ("NEG", getattr(node, "unit_id", -1), getattr(node, "symbol_name", ""))
                    return nid

                imp_edges = {
                    (
                        _norm_node(u),
                        _norm_node(v),
                        d.get("weight"),
                        d.get("site"),
                        d.get("real_name"),
                    )
                    for u, v, d in imp_graph.edges(data=True)
                }
                imp_deps = set(loader.get_import_deps().edges())

                all_methods = sorted(loader.get_all_method_ids())
                cfgs = {}
                state_id_owners = {}
                for mid in all_methods:
                    cfg = loader.get_method_cfg(mid)
                    cfgs[mid] = set(cfg.edges(data="weight")) if cfg is not None else set()
                    space = loader.get_symbol_state_space_p1(mid)
                    if space is not None:
                        for item in space:
                            if isinstance(item, State):
                                prev = state_id_owners.get(item.state_id)
                                if prev is not None and prev != mid:
                                    self.fail(
                                        f"Collision on state_id={item.state_id}: method {prev} vs {mid}"
                                    )
                                state_id_owners[item.state_id] = mid

                neg_symbol_owners = {}
                for nid in imp_nodes:
                    if isinstance(nid, int) and nid < 0:
                        self.assertNotIn(nid, neg_symbol_owners)
                        neg_symbol_owners[nid] = imp_nodes[nid].unit_id

                eps = loader.get_entry_points()
                sfg_edges = sum(
                    loader.get_global_sfg_by_entry_point(ep).number_of_edges()
                    for ep in eps
                    if loader.get_global_sfg_by_entry_point(ep) is not None
                )
                call_paths = {tuple(cp.path) for cp in (loader.get_call_paths_p3() or ())}
                return {
                    "grouped": grouped_snapshot,
                    "bcg_edges": bcg_edges,
                    "imp_edges": imp_edges,
                    "imp_deps": imp_deps,
                    "cfgs": cfgs,
                    "sfg_edges": sfg_edges,
                    "call_paths": call_paths,
                    "method_count": len(all_methods),
                }
            finally:
                config.DEBUG_FLAG = old_debug
                sys.argv = old_argv

    def test_p1_parallel_matches_sequential_python_and_js(self):
        py_files = {
            "pkg/__init__.py": "",
            "pkg/helpers.py": (
                "def normalize(val):\n"
                "    return val + '_norm'\n"
            ),
            "pkg/models.py": (
                "class Box:\n"
                "    def __init__(self, v):\n"
                "        self.v = v\n"
                "    def get(self):\n"
                "        return self.v\n"
            ),
            "pkg/service_a.py": (
                "from pkg.models import Box\n"
                "def run_a(x):\n"
                "    from pkg.helpers import normalize\n"
                "    b = Box(normalize(x))\n"
                "    return b.get()\n"
            ),
            "pkg/service_b.py": (
                "def run_b(y):\n"
                "    import missing_mod_one\n"
                "    from pkg.helpers import normalize\n"
                "    return normalize(y)\n"
            ),
            "pkg/service_c.py": (
                "def run_c(z):\n"
                "    import missing_mod_two\n"
                "    return z\n"
            ),
            "main.py": (
                "from pkg.service_a import run_a\n"
                "from pkg.service_b import run_b\n"
                "from pkg.service_c import run_c\n"
                "def entry(u):\n"
                "    a = run_a(u)\n"
                "    b = run_b(a)\n"
                "    return run_c(b)\n"
            ),
        }
        py_seq = self._run_fixture_project("python", py_files, cores=1)
        py_par = self._run_fixture_project("python", py_files, cores=4)
        self.assertGreater(py_seq["method_count"], 4)
        self.assertEqual(py_seq, py_par)

        js_files = {
            "lib/util.js": "function wrap(v) { return { item: v }; }\nmodule.exports = { wrap };\n",
            "lib/a.js": "const { wrap } = require('./util');\nfunction fA(x) { return wrap(x).item; }\nmodule.exports = { fA };\n",
            "lib/b.js": "function fB(x) { return x + '_b'; }\nmodule.exports = { fB };\n",
            "lib/c.js": "function fC(x) { return x + '_c'; }\nmodule.exports = { fC };\n",
            "lib/d.js": "function fD(x) { return x + '_d'; }\nmodule.exports = { fD };\n",
            "index.js": (
                "const { fA } = require('./lib/a');\n"
                "const { fB } = require('./lib/b');\n"
                "const { fC } = require('./lib/c');\n"
                "const { fD } = require('./lib/d');\n"
                "function main(inp) { return fD(fC(fB(fA(inp)))); }\n"
            ),
        }
        js_seq = self._run_fixture_project("javascript", js_files, cores=1)
        js_par = self._run_fixture_project("javascript", js_files, cores=4)
        self.assertGreater(js_seq["method_count"], 4)
        self.assertEqual(js_seq, js_par)


if __name__ == "__main__":
    unittest.main()
