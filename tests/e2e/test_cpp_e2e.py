#!/usr/bin/env python3

import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests import _bootstrap  # noqa: F401

from lian.main import Lian
from lian.util.loader import Loader
from lian_skill_runtime.api import analyze as skill_analyze
from lian_skill_runtime.api import query as skill_query


class TestCppEndToEnd(unittest.TestCase):
    def _write_file(self, root: str, rel_path: str, content: str) -> str:
        path = os.path.join(root, rel_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def _run_lian(self, argv):
        with patch.object(sys, "argv", argv):
            Lian().run()

    def test_multifile_oop_inheritance_lambda_and_restore(self):
        with tempfile.TemporaryDirectory(prefix="lian_cpp_e2e_") as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")

            self._write_file(
                proj,
                "worker.hpp",
                "#pragma once\n"
                "namespace app {\n"
                "class Base {\n"
                "public:\n"
                '    const char* tag = "safe";\n'
                "    virtual void log(const char* msg) {\n"
                "        printf(msg);\n"
                "    }\n"
                "};\n"
                "class Worker : public Base {\n"
                "    const char* cmd;\n"
                "public:\n"
                "    Worker(const char* c);\n"
                "    void run();\n"
                "    const char* get_cmd() { return this->cmd; }\n"
                "};\n"
                "const char* helper_forward(const char* s);\n"
                "}\n",
            )
            self._write_file(
                proj,
                "worker.cpp",
                '#include "worker.hpp"\n'
                "namespace app {\n"
                "Worker::Worker(const char* c) : cmd(c) {}\n"
                "void Worker::run() {\n"
                "    system(this->cmd);\n"
                "}\n"
                "const char* helper_forward(const char* s) {\n"
                "    return s;\n"
                "}\n"
                "}\n",
            )
            self._write_file(
                proj,
                "main.cpp",
                '#include "worker.hpp"\n'
                "using namespace app;\n"
                "int main() {\n"
                '    const char* raw = getenv("USER_CMD");\n'
                "    const char* fwd = helper_forward(raw);\n"
                "    Worker w(fwd);\n"
                "    w.run();\n"
                "    auto* heap_w = new Worker(raw);\n"
                "    heap_w->log(heap_w->get_cmd());\n"
                "    delete heap_w;\n"
                "    auto fn = [&](const char* x) { system(x); };\n"
                "    fn(raw);\n"
                '    printf("ok %s", raw);\n'
                "    return 0;\n"
                "}\n",
            )

            self._run_lian([
                "lian", "run", "-l", "cpp", "--enable-p2", "--sarif",
                "--nomock", "-q", "-f", "-w", ws_root, proj,
            ])
            real_ws = os.path.join(ws_root, "lian_workspace")

            loader = Loader(SimpleNamespace(
                workspace=real_ws,
                strict_parse_mode=False,
                strict_semantic_mode=False,
                graph=False,
                enable_p2=True,
                lang=["cpp"],
                lang_extensions=[".cpp", ".hpp", ".h"],
            ))
            try:
                loader.restore(lazy=True)
                class_ids = loader.get_all_class_ids()
                by_name = {loader.convert_class_id_to_class_name(cid): cid for cid in class_ids}
                self.assertIn("Base", by_name)
                self.assertIn("Worker", by_name)

                base_methods = loader.get_methods_in_class(by_name["Base"])
                self.assertEqual(len(base_methods), len({m.stmt_id for m in base_methods}))

                worker_method_names = {m.name for m in loader.get_methods_in_class(by_name["Worker"])}
                self.assertTrue({"Worker", "run", "get_cmd", "log"}.issubset(worker_method_names))

                deps = loader.get_import_deps()
                self.assertIsNotNone(deps)
                self.assertGreaterEqual(deps.number_of_edges(), 2)
            finally:
                loader.close()

            with open(os.path.join(real_ws, "taint", "taint_data_flow.json"), encoding="utf-8") as f:
                flows = json.load(f)
            sinks = {(os.path.basename(fl["sink_file_path"]), fl["vuln_type"]) for fl in flows}
            self.assertIn(("worker.cpp", "command_injection"), sinks, f"Missing out-of-line flow: {flows}")
            self.assertIn(("worker.hpp", "format_string"), sinks, f"Missing inherited method flow: {flows}")
            self.assertIn(("main.cpp", "command_injection"), sinks, f"Missing lambda flow: {flows}")
            # Constant format string printf("ok %s", raw) must NOT trigger a false positive.
            self.assertNotIn(("main.cpp", "format_string"), sinks, f"Constant printf false positive: {flows}")

    def test_namespace_qualified_cast_pointer_and_sanitizer(self):
        with tempfile.TemporaryDirectory(prefix="lian_cpp_ns_e2e_") as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")

            self._write_file(
                proj,
                "util.hpp",
                "#pragma once\n"
                "namespace net {\n"
                "const char* pass(const char* s) { return s; }\n"
                "}\n",
            )
            self._write_file(
                proj,
                "app.cpp",
                '#include "util.hpp"\n'
                "#include <cstdlib>\n"
                "#include <string>\n"
                "int main() {\n"
                '    const char* raw = std::getenv("CMD");\n'
                "    const char* via_ns = net::pass(raw);\n"
                "    const char* casted = reinterpret_cast<const char*>(via_ns);\n"
                "    const char** ptr = &casted;\n"
                "    std::system(*ptr);\n"
                "    int num = std::stoi(raw);\n"
                "    std::system(reinterpret_cast<const char*>(num));\n"
                "    return 0;\n"
                "}\n",
            )

            self._run_lian([
                "lian", "run", "-l", "cpp", "--enable-p2", "--sarif",
                "--nomock", "-q", "-f", "-w", ws_root, proj,
            ])
            real_ws = os.path.join(ws_root, "lian_workspace")
            with open(os.path.join(real_ws, "taint", "taint_data_flow.json"), encoding="utf-8") as f:
                flows = json.load(f)
            sink_lines = {int(fl["sink_line"]) for fl in flows}
            self.assertIn(9, sink_lines, f"Expected tainted std::system(*ptr) on line 9: {flows}")
            self.assertNotIn(11, sink_lines, f"Expected std::stoi sanitizer to block line 11: {flows}")

    def test_skill_runtime_queries_cpp_project(self):
        with tempfile.TemporaryDirectory(prefix="lian_cpp_skill_") as tmp:
            proj = os.path.join(tmp, "proj")
            self._write_file(
                proj,
                "demo.cpp",
                "void sink_call(const char* c) { system(c); }\n"
                "int main() {\n"
                '    const char* raw = getenv("INPUT");\n'
                "    sink_call(raw);\n"
                "    return 0;\n"
                "}\n",
            )
            ws_dir = os.path.join(tmp, "skill_ws")
            res = skill_analyze(proj, language="cpp", workspace=ws_dir, force=True, enable_p2=True)
            self.assertIn(res.get("status"), ("analyzed", "cached", "reused", "ok"), f"Skill analyze failed: {res}")

            callees = skill_query(
                "callees", workspace=ws_dir, project=proj, language="cpp", method_name="main"
            )
            callee_names = [c["callee"] for c in callees.get("callees", [])]
            self.assertIn("sink_call", callee_names, f"Missing sink_call in callees: {callees}")

            path_res = skill_query(
                "call-path",
                workspace=ws_dir,
                project=proj,
                language="cpp",
                from_function="main",
                to_function="sink_call",
            )
            self.assertGreaterEqual(path_res.get("total_paths", 0), 1, f"Missing call path: {path_res}")

            tf = skill_query("taint-flows", workspace=ws_dir, project=proj, language="cpp")
            self.assertGreaterEqual(tf.get("total_flows", 0), 1, f"Expected taint flows from skill runtime: {tf}")
            self.assertTrue(tf.get("flows"), f"Expected non-empty flow details from skill runtime: {tf}")

    def test_same_file_namespace_and_anonymous_namespace_call_and_taint(self):
        with tempfile.TemporaryDirectory(prefix="lian_cpp_anon_ns_") as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")
            self._write_file(
                proj,
                "util.cpp",
                "namespace app {\n"
                "namespace {\n"
                "void run_cmd(const char* s) {\n"
                "    system(s);\n"
                "}\n"
                "}\n"
                "}\n"
                "int main() {\n"
                '    const char* raw = getenv("X");\n'
                "    app::run_cmd(raw);\n"
                "    return 0;\n"
                "}\n",
            )
            self._run_lian([
                "lian", "run", "-l", "cpp", "--enable-p2", "--sarif",
                "--nomock", "-q", "-f", "-w", ws_root, proj,
            ])
            real_ws = os.path.join(ws_root, "lian_workspace")
            loader = Loader(SimpleNamespace(
                workspace=real_ws,
                strict_parse_mode=False,
                strict_semantic_mode=False,
                graph=False,
                enable_p2=True,
                lang=["cpp"],
                lang_extensions=[".cpp", ".hpp", ".h"],
            ))
            try:
                loader.restore(lazy=True)
                main_ids = loader.convert_method_name_to_method_ids("main")
                self.assertTrue(main_ids)
                sites = loader.get_call_sites_by_caller_in_p3(main_ids[0])
                callee_names = {loader.convert_method_id_to_method_name(cid) for _, _, cid in sites}
                self.assertIn("run_cmd", callee_names, f"Missing app::run_cmd in P3 call sites: {callee_names}")
            finally:
                loader.close()

            with open(os.path.join(real_ws, "taint", "taint_data_flow.json"), encoding="utf-8") as f:
                flows = json.load(f)
            self.assertTrue(
                any(fl.get("vuln_type") == "command_injection" for fl in flows),
                f"Expected command_injection taint flow: {flows}",
            )

    def test_scope_files_expands_cpp_includes(self):
        from lian.preparation import _expand_scope_files

        with tempfile.TemporaryDirectory(prefix="lian_cpp_scope_") as tmp:
            api_h = self._write_file(tmp, "include/pkg/api.h", "#pragma once\nvoid api();\n")
            api_inl = self._write_file(tmp, "include/pkg/api-inl.h", '#include "pkg/api.h"\nvoid api() {}\n')
            entry = self._write_file(tmp, "src/entry.cpp", '#include <pkg/api-inl.h>\nint main() { api(); }\n')
            lang_exts = {".cpp", ".cc", ".h", ".hpp", ".inl"}
            selected, seeds = _expand_scope_files(tmp, [entry], lang_exts, hops=2, max_files=20)
            selected_set = {os.path.realpath(p) for p in selected}
            self.assertIn(os.path.realpath(entry), {os.path.realpath(p) for p in seeds})
            self.assertIn(os.path.realpath(api_inl), selected_set)
            self.assertIn(os.path.realpath(api_h), selected_set)


if __name__ == "__main__":
    unittest.main()
