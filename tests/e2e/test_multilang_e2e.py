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


class TestMultilangE2E(unittest.TestCase):
    def _write_file(self, root: str, rel_path: str, content: str) -> str:
        path = os.path.join(root, rel_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def _run_lian(self, argv):
        with patch.object(sys, "argv", argv):
            Lian().run()

    def _load_taint_outputs(self, real_ws: str):
        flow_path = os.path.join(real_ws, "taint", "taint_data_flow.json")
        sarif_path = os.path.join(real_ws, "taint", "taint_results.sarif")
        with open(flow_path, encoding="utf-8") as f:
            flows = json.load(f)
        with open(sarif_path, encoding="utf-8") as f:
            sarif = json.load(f)
        return flows, sarif

    def test_python_taint_e2e_precision_and_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")
            rules_dir = os.path.join(tmp, "rules")

            self._write_file(
                proj,
                "helper.py",
                "def wrap(value):\n"
                "    return value\n",
            )
            self._write_file(
                proj,
                "app.py",
                "from helper import wrap\n\n"
                "class Box:\n"
                "    pass\n\n"
                "def main():\n"
                "    data = get_src()\n"
                "    box = Box()\n"
                "    box.secret = wrap(data)\n"
                "    box.clean = 'safe'\n"
                "    sink_vuln(box.secret)\n"
                "    sink_clean(box.clean)\n"
                "    sink_whole(box)\n"
                "    safe = sanitize(data)\n"
                "    sink_sanitized(safe)\n\n"
                "main()\n",
            )
            self._write_file(
                rules_dir,
                "source.yaml",
                "- lang: python\n"
                "  rules:\n"
                "    - operation: call_stmt\n"
                "      name: get_src\n",
            )
            self._write_file(
                rules_dir,
                "sink.yaml",
                "- lang: python\n"
                "  rules:\n"
                "    - operation: call_stmt\n"
                "      name: sink_vuln\n"
                '      target: ["%arg0"]\n'
                "      vuln_type: SQLI\n"
                "    - operation: call_stmt\n"
                "      name: sink_clean\n"
                '      target: ["%arg0"]\n'
                "      vuln_type: FALSE_POS_SIBLING\n"
                "    - operation: call_stmt\n"
                "      name: sink_whole\n"
                '      target: ["%arg0"]\n'
                "      vuln_type: WHOLE_OBJ\n"
                "    - operation: call_stmt\n"
                "      name: sink_sanitized\n"
                '      target: ["%arg0"]\n'
                "      vuln_type: FALSE_POS_SANITIZED\n",
            )
            self._write_file(
                rules_dir,
                "propagation.yaml",
                "- lang: python\n"
                "  rules:\n"
                "    - operation: call_stmt\n"
                "      name: sanitize\n"
                "      unset: true\n",
            )

            self._run_lian([
                "lian", "semantic", "-l", "python", "--enable-p2",
                "--nomock", "-q", "-f", "-w", ws_root, proj,
            ])
            real_ws = os.path.join(ws_root, "lian_workspace")
            self._run_lian([
                "lian", "taint", "-l", "python", "--sarif",
                "-q", "--default-settings", rules_dir, "-w", real_ws,
            ])

            flows, sarif = self._load_taint_outputs(real_ws)
            self.assertEqual(sarif.get("version"), "2.1.0")
            results = sarif["runs"][0]["results"]
            rule_ids = {r["ruleId"] for r in results}
            sink_lines = {fl["sink_line"] for fl in flows}

            self.assertIn("SQLI", rule_ids, f"Expected SQLI flow, got {results}")
            self.assertIn("WHOLE_OBJ", rule_ids, f"Expected WHOLE_OBJ flow, got {results}")
            self.assertNotIn("FALSE_POS_SIBLING", rule_ids, f"Sibling field leaked: {results}")
            self.assertNotIn("FALSE_POS_SANITIZED", rule_ids, f"Sanitizer failed: {results}")
            self.assertEqual(len(flows), 2, f"Expected deduplicated 2 flows, got {flows}")
            self.assertEqual(len(results), 2, f"Expected deduplicated 2 SARIF results, got {results}")
            self.assertEqual(sink_lines, {11, 13}, f"Unexpected sink lines in {flows}")
            self.assertTrue(any("codeFlows" in r for r in results if r["ruleId"] == "SQLI"))

    def test_javascript_taint_e2e_flow_and_clean_reassignment(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")
            rules_dir = os.path.join(tmp, "rules")

            self._write_file(
                proj,
                "app.js",
                "function forward(v) {\n"
                "  return v;\n"
                "}\n"
                "function main() {\n"
                "  const raw = getInput();\n"
                "  const holder = { data: forward(raw) };\n"
                "  const payload = `q=${holder.data}`;\n"
                "  sinkJsVuln(payload);\n"
                "  let x = raw;\n"
                '  x = "safe";\n'
                "  sinkJsSafe(x);\n"
                "}\n"
                "main();\n",
            )
            self._write_file(
                rules_dir,
                "source.yaml",
                "- lang: javascript\n"
                "  rules:\n"
                "    - operation: call_stmt\n"
                "      name: getInput\n",
            )
            self._write_file(
                rules_dir,
                "sink.yaml",
                "- lang: javascript\n"
                "  rules:\n"
                "    - operation: call_stmt\n"
                "      name: sinkJsVuln\n"
                '      target: ["%arg0"]\n'
                "      vuln_type: XSS\n"
                "    - operation: call_stmt\n"
                "      name: sinkJsSafe\n"
                '      target: ["%arg0"]\n'
                "      vuln_type: FALSE_POS_REASSIGN\n",
            )

            self._run_lian([
                "lian", "semantic", "-l", "javascript", "--enable-p2",
                "--nomock", "-q", "-f", "-w", ws_root, proj,
            ])
            real_ws = os.path.join(ws_root, "lian_workspace")
            self._run_lian([
                "lian", "taint", "-l", "javascript", "--sarif",
                "-q", "--default-settings", rules_dir, "-w", real_ws,
            ])

            flows, sarif = self._load_taint_outputs(real_ws)
            self.assertEqual(sarif.get("version"), "2.1.0")
            results = sarif["runs"][0]["results"]
            rule_ids = {r["ruleId"] for r in results}
            sink_lines = {fl["sink_line"] for fl in flows}

            self.assertIn("XSS", rule_ids, f"Expected XSS flow, got {results}")
            self.assertNotIn("FALSE_POS_REASSIGN", rule_ids, f"Reassigned clean value leaked: {results}")
            self.assertEqual(len(flows), 1, f"Expected deduplicated 1 flow, got {flows}")
            self.assertEqual(len(results), 1, f"Expected deduplicated 1 SARIF result, got {results}")
            self.assertEqual(sink_lines, {8}, f"Unexpected sink lines in {flows}")
            expected_app = os.path.realpath(os.path.join(proj, "app.js"))
            for fl in flows:
                self.assertEqual(os.path.realpath(fl["source_file_path"]), expected_app)
                self.assertEqual(os.path.realpath(fl["sink_file_path"]), expected_app)
                for step in fl.get("data_flow") or ():
                    self.assertEqual(os.path.realpath(step["file_path"]), expected_app)
            for res in results:
                for loc in res.get("locations") or ():
                    uri = loc["physicalLocation"]["artifactLocation"]["uri"]
                    self.assertEqual(os.path.realpath(uri), expected_app)

    def test_java_and_c_multifile_analysis_and_lazy_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")

            self._write_file(
                proj,
                "Main.java",
                "public class Main {\n"
                "    static int helper(int x) {\n"
                "        return x + 1;\n"
                "    }\n"
                "    public static void main(String[] args) {\n"
                "        int y = helper(41);\n"
                "    }\n"
                "}\n",
            )
            self._write_file(
                proj,
                "main.c",
                "int c_helper(int x) {\n"
                "    return x + 2;\n"
                "}\n"
                "int main(void) {\n"
                "    int y = c_helper(40);\n"
                "    return y;\n"
                "}\n",
            )

            self._run_lian([
                "lian", "run", "-l", "java,c", "--enable-p2",
                "--nomock", "-q", "-f", "-w", ws_root, proj,
            ])
            real_ws = os.path.join(ws_root, "lian_workspace")

            loader = Loader(SimpleNamespace(
                workspace=real_ws,
                strict_parse_mode=False,
                strict_semantic_mode=False,
                graph=False,
                enable_p2=True,
                lang=["java", "c"],
                lang_extensions=[".java", ".c"],
            ))
            try:
                loader.restore(lazy=True)
                units = loader.get_all_unit_info()
                unit_names = {os.path.basename(u.original_path) for u in units}
                self.assertEqual(unit_names, {"Main.java", "main.c"})

                method_ids = loader.get_all_method_ids()
                self.assertGreaterEqual(len(method_ids), 4)

                cg = loader.get_call_graph_p2()
                self.assertIsNotNone(cg)
                self.assertGreaterEqual(cg.graph.number_of_edges(), 2)

                entries = loader.get_entry_points()
                self.assertTrue(entries)
                for entry in entries:
                    sfg = loader.get_global_sfg_by_entry_point(entry)
                    self.assertIsNotNone(sfg)
            finally:
                loader.close()

    def test_cli_auto_detect_lang_format_json_and_fail_on_finding(self):
        import io
        from contextlib import redirect_stdout
        from lian.main import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")
            rules_dir = os.path.join(tmp, "rules")
            clean_rules_dir = os.path.join(tmp, "clean_rules")

            self._write_file(
                proj,
                "app.py",
                "def main():\n"
                "    data = get_src()\n"
                "    sink_vuln(data)\n\n"
                "main()\n",
            )
            self._write_file(
                rules_dir,
                "source.yaml",
                "- lang: python\n  rules:\n    - operation: call_stmt\n      name: get_src\n",
            )
            self._write_file(
                rules_dir,
                "sink.yaml",
                "- lang: python\n  rules:\n    - operation: call_stmt\n      name: sink_vuln\n"
                '      target: ["%arg0"]\n      vuln_type: CMDI\n',
            )
            self._write_file(clean_rules_dir, "source.yaml", "[]\n")
            self._write_file(clean_rules_dir, "sink.yaml", "[]\n")

            # semantic WITHOUT -l (auto-detects python)
            self._run_lian([
                "lian", "semantic", "--enable-p2", "--nomock", "-q", "-f", "-w", ws_root, proj,
            ])
            real_ws = os.path.join(ws_root, "lian_workspace")

            # taint WITHOUT -l (infers python from workspace) + --format json + --fail-on-finding
            buf = io.StringIO()
            with patch.object(sys, "argv", [
                "lian", "taint", "--format", "json", "--fail-on-finding",
                "--default-settings", rules_dir, "-w", real_ws,
            ]), redirect_stdout(buf):
                with self.assertRaises(SystemExit) as ctx:
                    cli_main()
            self.assertEqual(ctx.exception.code, 2)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0]["vuln_type"], "CMDI")

            # clean run with --fail-on-finding must NOT exit non-zero
            buf_clean = io.StringIO()
            with patch.object(sys, "argv", [
                "lian", "taint", "--format", "json", "--fail-on-finding",
                "--default-settings", clean_rules_dir, "-w", real_ws,
            ]), redirect_stdout(buf_clean):
                cli_main()
            self.assertEqual(json.loads(buf_clean.getvalue()), [])

    def test_builtin_default_settings_detects_python_cmdi_and_layers_extra_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")
            extra_rules = os.path.join(tmp, "extra_rules")

            self._write_file(
                proj,
                "app.py",
                "import os\n\n"
                "def main():\n"
                "    cmd = input()\n"
                "    os.system(cmd)\n"
                "    custom_sink(cmd)\n\n"
                "main()\n",
            )
            self._write_file(
                extra_rules,
                "sink.yaml",
                "- lang: python\n"
                "  rules:\n"
                "    - operation: call_stmt\n"
                "      name: custom_sink\n"
                '      target: ["%arg0"]\n'
                "      vuln_type: custom_vuln\n",
            )

            self._run_lian([
                "lian", "run", "--enable-p2", "--nomock", "--sarif",
                "--rules", extra_rules, "-q", "-f", "-w", ws_root, proj,
            ])
            real_ws = os.path.join(ws_root, "lian_workspace")
            flows, sarif = self._load_taint_outputs(real_ws)
            self.assertEqual(sarif.get("version"), "2.1.0")
            rule_ids = {fl["vuln_type"] for fl in flows}
            self.assertIn("command_injection", rule_ids, f"Built-in os.system rule missed: {flows}")
            self.assertIn("custom_vuln", rule_ids, f"Layered --rules custom_sink missed: {flows}")

    def test_lian_run_format_json_stdout_clean_with_and_without_quiet(self):
        import io
        from contextlib import redirect_stdout
        from lian.main import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            proj = os.path.join(tmp, "proj")
            ws_root = os.path.join(tmp, "ws")
            self._write_file(
                proj,
                "app.py",
                "import os\n\ndef main():\n    cmd = input()\n    os.system(cmd)\n",
            )
            for extra_flags in ([], ["-q"]):
                buf = io.StringIO()
                with patch.object(sys, "argv", [
                    "lian", "run", "--enable-p2", "--nomock", "--format", "json",
                    *extra_flags, "-f", "-w", ws_root, proj,
                ]), redirect_stdout(buf):
                    cli_main()
                parsed = json.loads(buf.getvalue())
                self.assertIsInstance(parsed, list)
                self.assertTrue(any(fl.get("vuln_type") == "command_injection" for fl in parsed), parsed)

    def test_builtin_rules_detect_php_java_and_go_main_entrypoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1. PHP $_GET array_read -> system
            php_proj = os.path.join(tmp, "php_proj")
            php_ws = os.path.join(tmp, "php_ws")
            self._write_file(php_proj, "index.php", "<?php\n$x = $_GET['id'];\nsystem($x);\n")
            self._run_lian(["lian", "run", "--enable-p2", "--nomock", "--sarif", "-q", "-f", "-w", php_ws, php_proj])
            php_flows, _ = self._load_taint_outputs(os.path.join(php_ws, "lian_workspace"))
            self.assertTrue(php_flows, "Built-in PHP $_GET -> system rule missed")

            # 2. Java main -> Runtime.getRuntime().exec
            java_proj = os.path.join(tmp, "java_proj")
            java_ws = os.path.join(tmp, "java_ws")
            self._write_file(
                java_proj,
                "App.java",
                "class App {\n"
                "  public static void main(String[] args) throws Exception {\n"
                "    String cmd = System.getenv(\"CMD\");\n"
                "    Runtime.getRuntime().exec(cmd);\n"
                "  }\n"
                "}\n",
            )
            self._run_lian(["lian", "run", "--enable-p2", "--nomock", "--sarif", "-q", "-f", "-w", java_ws, java_proj])
            java_flows, _ = self._load_taint_outputs(os.path.join(java_ws, "lian_workspace"))
            self.assertTrue(java_flows, "Built-in Java main -> Runtime.getRuntime().exec rule missed")

            # 3. Go main -> os.Getenv -> exec.Command
            go_proj = os.path.join(tmp, "go_proj")
            go_ws = os.path.join(tmp, "go_ws")
            self._write_file(
                go_proj,
                "main.go",
                'package main\n'
                'import ("os"; "os/exec")\n'
                'func main() {\n'
                '  cmd := os.Getenv("CMD")\n'
                '  exec.Command(cmd)\n'
                '}\n',
            )
            self._run_lian(["lian", "run", "--enable-p2", "--nomock", "--sarif", "-q", "-f", "-w", go_ws, go_proj])
            go_flows, _ = self._load_taint_outputs(os.path.join(go_ws, "lian_workspace"))
            self.assertTrue(go_flows, "Built-in Go main -> os.Getenv -> exec.Command rule missed")


if __name__ == "__main__":
    unittest.main()
