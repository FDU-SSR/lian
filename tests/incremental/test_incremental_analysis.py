#!/usr/bin/env python3

import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests import _bootstrap  # noqa: F401


class TestIncrementalAnalysis(unittest.TestCase):
    def test_incremental_reanalysis_modify_delete_add_and_workspace_segment_guard(self):
        import sys
        from unittest.mock import patch
        from lian.main import Lian
        from lian.util.loader import Loader

        with tempfile.TemporaryDirectory() as tmp:
            # Parent dir contains "lian_workspace" substring to verify segment check
            ws_parent = os.path.join(tmp, "lian_workspace_parent", "ws")
            proj = os.path.join(tmp, "proj")
            os.makedirs(os.path.join(proj, "pkg_a"))
            os.makedirs(os.path.join(proj, "pkg_b"))
            with open(os.path.join(proj, "app.py"), "w", encoding="utf-8") as f:
                f.write("def foo(x):\n    return x + 1\n")
            with open(os.path.join(proj, "pkg_a", "__init__.py"), "w", encoding="utf-8") as f:
                f.write("# same\nVAL = 1\n")
            with open(os.path.join(proj, "pkg_b", "__init__.py"), "w", encoding="utf-8") as f:
                f.write("# same\nVAL = 1\n")

            argv_base = ["lian", "run", "-l", "python", "--nomock", "-q", "-f", "-w", ws_parent, proj + os.sep]
            with patch.object(sys, "argv", argv_base):
                Lian().run()

            real_ws = os.path.join(ws_parent, "lian_workspace")
            self.assertTrue(os.path.isdir(real_ws))

            ld1 = Loader(SimpleNamespace(workspace=real_ws, debug=False, quiet=True, lang_extensions=[".py"]))
            ld1.restore(lazy=True)
            units1 = ld1.get_all_unit_info()
            self.assertEqual(len(units1), 3)
            seen_sids1 = set()
            for u in units1:
                self.assertTrue(getattr(u, "hash", ""), f"missing baseline hash for {u.exported_name}")
                gir = ld1.get_unit_gir(u.module_id)
                sids = set(gir.stmt_id)
                self.assertTrue(seen_sids1.isdisjoint(sids), "stmt_id collision in baseline")
                seen_sids1.update(sids)
            ld1.close()

            # Modify app.py, delete pkg_b/__init__.py, add extra.py
            with open(os.path.join(proj, "app.py"), "w", encoding="utf-8") as f:
                f.write("def foo(x):\n    return x + 2\n")
            os.unlink(os.path.join(proj, "pkg_b", "__init__.py"))
            with open(os.path.join(proj, "extra.py"), "w", encoding="utf-8") as f:
                f.write("def bar():\n    return 99\n")

            argv_inc = ["lian", "run", "-l", "python", "--nomock", "-q", "--incremental", "-w", ws_parent, proj + os.sep]
            with patch.object(sys, "argv", argv_inc):
                Lian().run()

            self.assertFalse(os.path.exists(os.path.join(real_ws, "src", "proj", "pkg_b", "__init__.py")))

            ld2 = Loader(SimpleNamespace(workspace=real_ws, debug=False, quiet=True, lang_extensions=[".py"]))
            ld2.restore(lazy=True)
            units2 = ld2.get_all_unit_info()
            exported_names2 = {u.exported_name for u in units2}
            self.assertEqual(len(units2), 3, exported_names2)
            self.assertFalse(any("pkg_b" in name for name in exported_names2), exported_names2)

            seen_sids2 = set()
            for u in units2:
                gir = ld2.get_unit_gir(u.module_id)
                sids = set(gir.stmt_id)
                self.assertTrue(seen_sids2.isdisjoint(sids), f"stmt_id collision in incremental for {u.exported_name}")
                seen_sids2.update(sids)
                if "pkg_a" in u.exported_name:
                    scopes = ld2.get_unit_scope_hierarchy(u.module_id)
                    for sc in scopes:
                        self.assertEqual(sc.unit_id, u.module_id, f"Scope.unit_id not rewritten for {u.exported_name}")
            ld2.close()

    def test_unit_identity_key_distinguishes_extension_and_language(self):
        from lian.incremental.unit_level_incremental_checker import UnitLevelIncrementalChecker

        c_unit = SimpleNamespace(
            exported_name="pkg/foo",
            original_path="/proj/pkg/foo.c",
            unit_path="/ws/src/pkg/foo.c",
            unit_ext=".c",
            lang="c",
            is_extern=False,
        )
        h_unit = SimpleNamespace(
            exported_name="pkg/foo",
            original_path="/proj/pkg/foo.h",
            unit_path="/ws/src/pkg/foo.h",
            unit_ext=".h",
            lang="c",
            is_extern=False,
        )
        ts_unit = SimpleNamespace(
            exported_name="pkg/foo",
            original_path="/proj/pkg/foo.ts",
            unit_path="/ws/src/pkg/foo.ts",
            unit_ext="",
            lang="typescript",
            is_extern=False,
        )
        js_unit = SimpleNamespace(
            exported_name="pkg/foo",
            original_path="/proj/pkg/foo.js",
            unit_path="/ws/src/pkg/foo.js",
            unit_ext="",
            lang="javascript",
            is_extern=False,
        )
        self.assertNotEqual(
            UnitLevelIncrementalChecker._unit_identity_key(c_unit),
            UnitLevelIncrementalChecker._unit_identity_key(h_unit),
        )
        self.assertNotEqual(
            UnitLevelIncrementalChecker._unit_identity_key(ts_unit),
            UnitLevelIncrementalChecker._unit_identity_key(js_unit),
        )

    def test_incremental_reuses_empty_file_without_reparsing(self):
        from lian.incremental.unit_level_incremental_checker import UnitLevelIncrementalChecker
        from lian.lang.lang_analysis import LangAnalysis
        from lian.main import Lian
        from lian.util.loader import Loader

        with tempfile.TemporaryDirectory() as tmp:
            ws_parent = os.path.join(tmp, "ws")
            proj = os.path.join(tmp, "proj")
            os.makedirs(proj)
            with open(os.path.join(proj, "__init__.py"), "w", encoding="utf-8") as f:
                f.write("")
            with open(os.path.join(proj, "app.py"), "w", encoding="utf-8") as f:
                f.write("def hello(x):\n    return x\n")

            argv_base = ["lian", "run", "-l", "python", "--nomock", "-q", "-f", "-w", ws_parent, proj + os.sep]
            with patch.object(sys, "argv", argv_base):
                Lian().run()

            real_ws = os.path.join(ws_parent, "lian_workspace")
            ld = Loader(SimpleNamespace(workspace=real_ws, debug=False, quiet=True, lang_extensions=[".py"]))
            ld.restore(lazy=True)
            checker = UnitLevelIncrementalChecker(
                SimpleNamespace(workspace=real_ws, debug=False, quiet=True, lang_extensions=[".py"]),
                None,
                ld,
            )
            # Reuse bak loader pointing at real_ws directly to simulate unchanged empty unit
            checker.bak_loader.close()
            checker.bak_loader = ld
            checker._backup_index = {}
            init_unit = None
            for u in ld.get_all_unit_info():
                if u.original_path.endswith("__init__.py"):
                    init_unit = u
                ident, ext, lang, is_ext = checker._unit_identity_key(u)
                checker._backup_index[(ident, ext, lang, is_ext, u.hash)] = int(u.module_id)
            self.assertIsNotNone(init_unit)
            _, prev_gir = checker.previous_lang_analysis_results(init_unit, 100)
            self.assertEqual(prev_gir, [])
            ld.close()

            # Also verify LangAnalysis.run() treats [] as a hit (0 units re-parsed on unchanged rerun)
            parsed = []
            orig_deal = LangAnalysis.run
            import io
            import contextlib
            buf = io.StringIO()
            argv_inc = ["lian", "run", "-l", "python", "--nomock", "--incremental", "-w", ws_parent, proj + os.sep]
            with patch.object(sys, "argv", argv_inc), contextlib.redirect_stdout(buf):
                Lian().run()
            self.assertNotIn("GIR-Parsing:", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
