"""Unit tests for Lian taint precision, guard analysis, global budget, and route parity upgrades."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from lian.config import config
from lian.main import Lian
from lian.taint.guard_analysis import _method_decorator_guards
from lian.taint.sink_scanner import _classify_sink_stmt
from lian.taint.taint_analysis import TaintAnalysis
from lian_skill_runtime import api


class TestLianCodecordonUpgrades(unittest.TestCase):
    def _run_slice(self, files: dict[str, str], lang: str, target_files: list[str], **kw):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "repo"
            for rel, content in files.items():
                fp = proj / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
            ws = root / "ws"
            res = api.extract_security_slice(
                str(proj),
                lang,
                workspace=ws,
                target_files=target_files,
                auto_entry_on_scope=True,
                taint_entry_params=True,
                enable_context_budget=True,
                timeout=60,
                **kw,
            )
            self.assertEqual(res["status"], "ok", res)
            return res

    def test_decorator_guard_marks_is_security_guard_true(self):
        row = SimpleNamespace(stmt_id=10, attrs="['login_required']")
        loader = SimpleNamespace(
            convert_stmt_id_to_unit_id=lambda _mid: 1,
            get_unit_scope_hierarchy=lambda _uid: [row],
            convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path="/repo/views.py", unit_path="/repo/views.py"),
            get_stmt_gir=lambda _mid: SimpleNamespace(start_row=5),
        )
        guards = _method_decorator_guards(loader, 10, {})
        self.assertEqual(len(guards), 1)
        self.assertEqual(guards[0]["kind"], "decorator_guard")
        self.assertTrue(guards[0]["is_security_guard"])

    def test_auto_entry_param_source_filters_typed_bool_int_without_nameerror(self):
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "app.py"
            fp.write_text("def handle(flag: bool, count: int, name: str):\n    return name\n", encoding="utf-8")
            stmt = SimpleNamespace(data_type="", default_value="", start_row=0)
            node = SimpleNamespace(node_type=3, name="parameter_decl", def_stmt_id=10, stmt=stmt)
            # Build minimal mock TaintAnalysis without full Lian init
            ta = TaintAnalysis.__new__(TaintAnalysis)
            ta.options = SimpleNamespace(taint_entry_params=True)
            ta.current_entry_point = 1
            ta.loader = SimpleNamespace(
                convert_stmt_id_to_method_id=lambda _s: 1,
                convert_stmt_id_to_unit_id=lambda _s: 1,
                convert_module_id_to_module_info=lambda _u: SimpleNamespace(original_path=str(fp), unit_path=str(fp)),
            )
            from lian.config.constants import SFG_NODE_KIND
            node.node_type = SFG_NODE_KIND.STMT
            ta.get_stmt_define_symbol_and_states_node = lambda n: (SimpleNamespace(name="flag"), [])
            self.assertFalse(ta._is_auto_entry_param_source(node))
            ta.get_stmt_define_symbol_and_states_node = lambda n: (SimpleNamespace(name="count"), [])
            self.assertFalse(ta._is_auto_entry_param_source(node))
            ta.get_stmt_define_symbol_and_states_node = lambda n: (SimpleNamespace(name="name"), [])
            self.assertTrue(ta._is_auto_entry_param_source(node))

    def test_js_regexp_exec_produces_zero_cmdi_flows_and_sinks(self):
        res = self._run_slice(
            {
                "app.js": (
                    "function parse(input) {\n"
                    "  const re = /^[a-z]+$/;\n"
                    "  const m = re.exec(input);\n"
                    "  const m2 = /foo(\\d+)/.exec(input);\n"
                    "  return [m, m2];\n"
                    "}\n"
                )
            },
            "javascript",
            ["app.js"],
        )
        data = res.get("data") or res
        cmdi_flows = [f for f in data.get("taint_flows", []) if f.get("vuln_type") == "command_injection"]
        cmdi_sinks = [s for s in data.get("unguarded_sinks", []) if s.get("vuln_type") == "command_injection"]
        self.assertEqual(cmdi_flows, [])
        self.assertEqual(cmdi_sinks, [])

    def test_go_parameterized_sql_safe_vs_concat_fires_and_syscall_exec(self):
        res = self._run_slice(
            {
                "main.go": (
                    "package main\n"
                    "import (\"context\"; \"database/sql\"; \"syscall\")\n"
                    "func safeQuery(ctx context.Context, db *sql.DB, name string) {\n"
                    "  db.ExecContext(ctx, \"INSERT INTO users(name) VALUES (?)\", name)\n"
                    "}\n"
                    "func badQuery(db *sql.DB, name string) {\n"
                    "  q := \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n"
                    "  db.Query(q)\n"
                    "}\n"
                    "func runBin(bin string) {\n"
                    "  syscall.Exec(bin, nil, nil)\n"
                    "}\n"
                )
            },
            "go",
            ["main.go"],
        )
        data = res.get("data") or res
        sinks = data.get("unguarded_sinks", [])
        safe_hits = [s for s in sinks if s.get("method") == "safeQuery" and s.get("vuln_type") == "sql_injection"]
        bad_hits = [s for s in sinks if s.get("method") == "badQuery" and s.get("vuln_type") == "sql_injection"]
        sys_sql_hits = [s for s in sinks if "syscall.Exec" in str(s.get("call")) and s.get("vuln_type") == "sql_injection"]
        self.assertEqual(safe_hits, [], f"Parameterized SQL should be filtered: {safe_hits}")
        self.assertTrue(bad_hits, f"Dynamic SQL should still fire: {sinks}")
        self.assertEqual(sys_sql_hits, [], f"syscall.Exec must not be sql_injection: {sys_sql_hits}")

    def test_go_openfile_o_nofollow_recognized_as_guarded(self):
        res = self._run_slice(
            {
                "logger.go": (
                    "package main\n"
                    "import (\"os\"; \"syscall\")\n"
                    "func writeLogSafe(msg string) error {\n"
                    "  f, err := os.OpenFile(\"logs.txt\", os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)\n"
                    "  if err != nil { return err }\n"
                    "  defer f.Close()\n"
                    "  _, err = f.WriteString(msg)\n"
                    "  return err\n"
                    "}\n"
                )
            },
            "go",
            ["logger.go"],
        )
        data = res.get("data") or res
        open_sinks = [s for s in data.get("unguarded_sinks", []) if "OpenFile" in str(s.get("call"))]
        self.assertTrue(open_sinks, f"Expected OpenFile sink in slice, got {data.get('unguarded_sinks')}")
        for s in open_sinks:
            self.assertFalse(s.get("unguarded"), f"O_NOFOLLOW OpenFile should be guarded: {s}")

    def test_function_level_sibling_route_parity_catches_missing_auth(self):
        res = self._run_slice(
            {
                "views.py": (
                    "def login_required(fn):\n"
                    "    return fn\n\n"
                    "@login_required\n"
                    "def route_a(request):\n"
                    "    return 'a'\n\n"
                    "@login_required\n"
                    "def route_b(request):\n"
                    "    return 'b'\n\n"
                    "@login_required\n"
                    "def route_c(request):\n"
                    "    return 'c'\n\n"
                    "def route_unprotected(request):\n"
                    "    return 'open'\n"
                )
            },
            "python",
            ["views.py"],
        )
        data = res.get("data") or res
        sibs = data.get("sibling_parity", [])
        hit = [s for s in sibs if s.get("target_class") == "<func:route_unprotected>"]
        self.assertTrue(hit, f"Expected function-level route parity gap for route_unprotected, got {sibs}")

    def test_security_slice_does_not_truncate_at_15_sinks(self):
        lines = ["import os"]
        for i in range(20):
            lines.append(f"def fn_{i}(x):")
            lines.append(f"    return os.system(x)")
        res = self._run_slice({"many.py": "\n".join(lines) + "\n"}, "python", ["many.py"])
        data = res.get("data") or res
        self.assertGreater(len(data.get("unguarded_sinks", [])), 15)

    def test_go_exec_command_shell_c_still_fires_while_fixed_binary_suppressed(self):
        res = self._run_slice(
            {
                "cmd.go": (
                    "package main\n"
                    "import (\"os/exec\")\n"
                    "func badShell(userCmd string) {\n"
                    "  exec.Command(\"sh\", \"-c\", userCmd)\n"
                    "}\n"
                    "func safeBin(userPath string) {\n"
                    "  exec.Command(\"pdftotext\", userPath, \"-\")\n"
                    "}\n"
                )
            },
            "go",
            ["cmd.go"],
        )
        data = res.get("data") or res
        cmdi_flows = [f for f in data.get("taint_flows", []) if f.get("vuln_type") == "command_injection"]
        cmdi_sinks = [s for s in data.get("unguarded_sinks", []) if s.get("vuln_type") == "command_injection"]
        bad_sinks = [s for s in cmdi_sinks if s.get("method") == "badShell"]
        safe_flows = [f for f in cmdi_flows if "pdftotext" in str(f.get("sink_code", ""))]
        self.assertTrue(bad_sinks, f"exec.Command('sh', '-c', ...) must fire: {cmdi_sinks}")
        self.assertEqual(safe_flows, [], f"Fixed binary exec.Command must not produce CMDi flow: {safe_flows}")

    def test_global_budget_exhausted_stops_gracefully(self):
        import time
        from lian.core.global_semantics import P3GlobalSemanticAnalysis
        old_limit = config.MAX_GLOBAL_ANALYSIS_SECONDS
        try:
            config.MAX_GLOBAL_ANALYSIS_SECONDS = 1
            gs = P3GlobalSemanticAnalysis.__new__(P3GlobalSemanticAnalysis)
            gs._global_start_time = time.monotonic()
            gs._global_budget_reported = False
            self.assertFalse(gs._global_budget_exhausted())
            gs._global_start_time = time.monotonic() - 5.0
            self.assertTrue(gs._global_budget_exhausted())
            self.assertTrue(gs._global_budget_reported)
        finally:
            config.MAX_GLOBAL_ANALYSIS_SECONDS = old_limit

    def test_login_required_does_not_guard_sqli_flow_or_sink(self):
        res = self._run_slice(
            {
                "views.py": (
                    "import sqlite3\n\n"
                    "def login_required(fn):\n"
                    "    return fn\n\n"
                    "@login_required\n"
                    "def find_user(username):\n"
                    "    conn = sqlite3.connect(':memory:')\n"
                    "    cursor = conn.cursor()\n"
                    "    query = \"SELECT * FROM users WHERE name = '\" + username + \"'\"\n"
                    "    return cursor.execute(query)\n"
                )
            },
            "python",
            ["views.py"],
        )
        data = res.get("data") or res
        sqli_flows = [f for f in data.get("taint_flows", []) if f.get("vuln_type") == "sql_injection"]
        sqli_sinks = [s for s in data.get("unguarded_sinks", []) if s.get("vuln_type") == "sql_injection"]
        self.assertTrue(sqli_flows, f"Expected SQLi taint flow, got {data.get('taint_flows')}")
        self.assertTrue(sqli_sinks, f"Expected SQLi sink, got {data.get('unguarded_sinks')}")
        self.assertTrue(all(f.get("unguarded") is True for f in sqli_flows), sqli_flows)
        self.assertTrue(all(s.get("unguarded") is True for s in sqli_sinks), sqli_sinks)

    def test_realpath_without_boundary_check_keeps_path_traversal_unguarded(self):
        res = self._run_slice(
            {
                "files.py": (
                    "import os\n\n"
                    "def read_user_file(user_path):\n"
                    "    resolved = os.path.realpath(user_path)\n"
                    "    return open(resolved).read()\n"
                )
            },
            "python",
            ["files.py"],
        )
        data = res.get("data") or res
        pt_flows = [f for f in data.get("taint_flows", []) if f.get("vuln_type") == "path_traversal"]
        pt_sinks = [s for s in data.get("unguarded_sinks", []) if s.get("vuln_type") == "path_traversal"]
        self.assertTrue(pt_flows, f"Expected path_traversal flow through realpath, got {data.get('taint_flows')}")
        self.assertTrue(pt_sinks, f"Expected path_traversal sink, got {data.get('unguarded_sinks')}")
        self.assertTrue(all(f.get("unguarded") is True for f in pt_flows), pt_flows)
        self.assertTrue(all(s.get("unguarded") is True for s in pt_sinks), pt_sinks)

    def test_self_private_check_helper_with_commonpath_guards_unbound_path_flow(self):
        from lian.config.constants import LIAN_SYMBOL_KIND
        from lian.taint.guard_analysis import enrich_flow_with_guards

        res = self._run_slice(
            {
                "handler.py": (
                    "import os\n\n"
                    "class ContentHandler:\n"
                    "    def _check_content_path(self, path):\n"
                    "        base = '/srv/data'\n"
                    "        real = os.path.realpath(path)\n"
                    "        if os.path.commonpath([base, real]) != base:\n"
                    "            raise ValueError('outside root')\n"
                    "        return real\n\n"
                    "    def read_content(self, user_path):\n"
                    "        self._check_content_path(user_path)\n"
                    "        return open(user_path).read()\n"
                )
            },
            "python",
            ["handler.py"],
        )
        data = res.get("data") or res
        pt_flows = [f for f in data.get("taint_flows", []) if f.get("vuln_type") == "path_traversal"]
        pt_sinks = [s for s in data.get("unguarded_sinks", []) if s.get("vuln_type") == "path_traversal"]
        self.assertTrue(pt_flows, f"Expected path_traversal flow, got {data.get('taint_flows')}")
        self.assertTrue(all(f.get("unguarded") is False for f in pt_flows), pt_flows)
        self.assertTrue(all(s.get("unguarded") is False for s in pt_sinks), pt_sinks)

        # Also verify explicitly when P3 call sites are completely empty (unbound self.)
        import networkx as nx
        cfg = nx.DiGraph()
        cfg.add_edge(10, 11)
        stmts = {
            10: SimpleNamespace(operation="object_call_stmt", receiver="%this", name="_check_content_path", target="%v1", positional_args=["user_path"], named_args=None, start_row=10),
            11: SimpleNamespace(operation="call_stmt", receiver="", name="open", target="%v2", positional_args=["user_path"], named_args=None, start_row=11),
            20: SimpleNamespace(operation="object_call_stmt", receiver="os.path", name="commonpath", target="%v3", positional_args=["[base, real]"], named_args=None, start_row=5),
        }
        sh = [
            SimpleNamespace(scope_kind=LIAN_SYMBOL_KIND.CLASS_KIND, stmt_id=1, scope_id=-1, name="ContentHandler", attrs=""),
            SimpleNamespace(scope_kind=LIAN_SYMBOL_KIND.METHOD_KIND, stmt_id=100, scope_id=1, name="read_content", attrs=""),
            SimpleNamespace(scope_kind=LIAN_SYMBOL_KIND.METHOD_KIND, stmt_id=200, scope_id=1, name="_check_content_path", attrs=""),
        ]
        loader = SimpleNamespace(
            convert_stmt_id_to_method_id=lambda sid: 200 if sid == 20 else 100,
            convert_stmt_id_to_unit_id=lambda _sid: 1,
            convert_unit_id_to_method_ids=lambda _uid: [100, 200],
            convert_method_id_to_method_name=lambda mid: "read_content" if mid == 100 else "_check_content_path",
            convert_method_id_to_stmt_ids=lambda mid: [20] if mid == 200 else [10, 11],
            convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path="/repo/handler.py", unit_path="/repo/handler.py"),
            get_unit_scope_hierarchy=lambda _uid: sh,
            get_call_sites_by_caller_in_p3=lambda _mid: (),
            get_method_cfg=lambda _mid: cfg,
            get_stmt_gir=lambda sid: stmts.get(sid),
        )
        enriched = enrich_flow_with_guards(
            loader,
            {"vuln_type": "path_traversal", "sink_stmt_id": 11, "data_flow": [{"stmt_id": 11}]},
        )
        self.assertFalse(enriched["unguarded"], enriched)

    def test_extract_security_slice_defaults(self):
        import inspect
        from lian_skill_runtime.agent.queries import QueryService

        sig = inspect.signature(api.extract_security_slice)
        self.assertEqual(sig.parameters["max_taint_flows"].default, 100)
        self.assertEqual(sig.parameters["max_sibling_diffs"].default, 40)
        qsig = inspect.signature(QueryService.security_slice)
        self.assertEqual(qsig.parameters["max_taint_flows"].default, 100)
        self.assertEqual(qsig.parameters["max_sibling_diffs"].default, 40)

    def test_path_resolve_with_is_relative_to_and_relative_to_guards_vs_resolve_alone(self):
        from lian.taint.guard_analysis import extract_cfg_guards_for_stmt

        res = self._run_slice(
            {
                "paths.py": (
                    "from pathlib import Path\n\n"
                    "def unguarded_resolve_only(user_path):\n"
                    "    p = (Path('/srv/data') / user_path).resolve()\n"
                    "    return open(p).read()\n\n"
                    "def guarded_not_is_relative_to(user_path):\n"
                    "    base = Path('/srv/data').resolve()\n"
                    "    p = (base / user_path).resolve()\n"
                    "    if not p.is_relative_to(base):\n"
                    "        raise ValueError('bad')\n"
                    "    return open(p).read()\n\n"
                    "def guarded_if_is_relative_to_short_var(user_path):\n"
                    "    base = Path('/srv/data').resolve()\n"
                    "    p = (base / user_path).resolve()\n"
                    "    if p.is_relative_to(base):\n"
                    "        return open(p).read()\n"
                    "    raise ValueError('bad')\n\n"
                    "def guarded_relative_to(user_path):\n"
                    "    base = Path('/srv/data').resolve()\n"
                    "    p = (base / user_path).resolve()\n"
                    "    p.relative_to(base)\n"
                    "    return open(p).read()\n"
                )
            },
            "python",
            ["paths.py"],
        )
        data = res.get("data") or res
        sinks_by_method = {}
        for s in data.get("unguarded_sinks", []):
            if s.get("vuln_type") == "path_traversal":
                sinks_by_method.setdefault(s.get("method"), []).append(s)
        self.assertTrue(sinks_by_method.get("unguarded_resolve_only"), sinks_by_method)
        self.assertTrue(all(s.get("unguarded") is True for s in sinks_by_method["unguarded_resolve_only"]))
        for m in ("guarded_not_is_relative_to", "guarded_if_is_relative_to_short_var", "guarded_relative_to"):
            self.assertTrue(sinks_by_method.get(m), f"Missing sink for {m}: {sinks_by_method}")
            self.assertTrue(
                all(s.get("unguarded") is False for s in sinks_by_method[m]),
                f"{m} should be guarded: {sinks_by_method[m]}",
            )

        flows = [f for f in data.get("taint_flows", []) if f.get("vuln_type") == "path_traversal"]
        resolve_only_flows = [f for f in flows if ":5" in str(f.get("sink"))]
        self.assertTrue(resolve_only_flows, f"Expected Path.resolve()-only taint flow, got {flows}")
        self.assertTrue(all(f.get("unguarded") is True for f in resolve_only_flows), resolve_only_flows)
        guarded_flows = [f for f in flows if ":5" not in str(f.get("sink"))]
        self.assertTrue(guarded_flows, f"Expected guarded path_traversal taint flows, got {flows}")
        self.assertTrue(all(f.get("unguarded") is False for f in guarded_flows), guarded_flows)

        # Direct unit check for short identifier relevance on `if p.is_relative_to(base):` -> `open(p)`
        import networkx as nx
        cfg = nx.DiGraph()
        cfg.add_edge(10, 11, weight=1)
        cfg.add_edge(10, 12, weight=2)
        stmts = {
            10: SimpleNamespace(operation="if_stmt", condition="p.is_relative_to(base)", start_row=1),
            11: SimpleNamespace(operation="call_stmt", name="open", target="%v1", positional_args=["p"], named_args=None, start_row=2),
            12: SimpleNamespace(operation="return_stmt", name="", start_row=3),
        }
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "short_var.py"
            fp.write_text("def f(p, base):\n    if p.is_relative_to(base):\n        return open(p)\n    return None\n", encoding="utf-8")
            loader = SimpleNamespace(
                convert_stmt_id_to_method_id=lambda _sid: 1,
                convert_stmt_id_to_unit_id=lambda _sid: 1,
                convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path=str(fp), unit_path=str(fp)),
                get_method_cfg=lambda _mid: cfg,
                get_stmt_gir=lambda sid: stmts.get(sid),
            )
            guards = extract_cfg_guards_for_stmt(loader, 11, vuln_type="path_traversal")
            self.assertTrue(any(g["kind"] == "cfg_branch_guard" and g["is_security_guard"] for g in guards), guards)

    def test_round2_p0_guard_sql_shell_parity_recursion_and_options(self):
        from lian.taint.guard_analysis import (
            _guard_applies_to_vuln,
            _is_guard_call_stmt,
            extract_cfg_guards_for_stmt,
        )
        from lian.taint.sink_scanner import _is_const_sql_call, match_safe_flag
        from lian.taint.taint_analysis import TaintRuleApplier
        from lian_skill_runtime.agent.workspace import normalize_options

        # 1. Generic YAML unset names (int/number/base/rel) must NOT be dominating CFG guards
        self.assertFalse(_is_guard_call_stmt(SimpleNamespace(operation="call_stmt", name="int", receiver=""), "n = int(page)"))
        self.assertFalse(_is_guard_call_stmt(SimpleNamespace(operation="call_stmt", name="base", receiver="obj"), "obj.base()"))
        self.assertFalse(_is_guard_call_stmt(SimpleNamespace(operation="call_stmt", name="rel", receiver="filepath"), "filepath.rel(a, b)"))

        # 2. Inline is_authenticated branch must only apply to access_control, NOT SQLi/RCE
        import networkx as nx
        cfg = nx.DiGraph()
        cfg.add_edge(1, 2, weight=1)
        cfg.add_edge(1, 3, weight=2)
        stmts = {
            1: SimpleNamespace(operation="if_stmt", condition="request.user.is_authenticated", start_row=1),
            2: SimpleNamespace(operation="object_call_stmt", receiver="cursor", name="execute", positional_args=["q"], named_args=None, start_row=2),
            3: SimpleNamespace(operation="return_stmt", name="", start_row=3),
        }
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "auth_sqli.py"
            fp.write_text("def f(request, cursor, q):\n    if request.user.is_authenticated:\n        cursor.execute(q)\n", encoding="utf-8")
            loader = SimpleNamespace(
                convert_stmt_id_to_method_id=lambda _sid: 1,
                convert_stmt_id_to_unit_id=lambda _sid: 1,
                convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path=str(fp), unit_path=str(fp)),
                get_method_cfg=lambda _mid: cfg,
                get_stmt_gir=lambda sid: stmts.get(sid),
            )
            sqli_guards = extract_cfg_guards_for_stmt(loader, 2, vuln_type="sql_injection")
            ac_guards = extract_cfg_guards_for_stmt(loader, 2, vuln_type="access_control")
            self.assertFalse(any(_guard_applies_to_vuln(g, "sql_injection") for g in sqli_guards), sqli_guards)
            self.assertTrue(any(_guard_applies_to_vuln(g, "access_control") for g in ac_guards), ac_guards)
            self.assertFalse(_guard_applies_to_vuln({"is_security_guard": True, "guard_scope": "access_control"}, "sql_injection"))

        # 3. No-space SQL concat, PHP $id, Ruby #{id} must be treated as dynamic
        self.assertTrue(TaintRuleApplier._looks_dynamic_arg_expr('"SELECT * FROM u WHERE a="+user+" AND b=\'1\'"'))
        self.assertTrue(TaintRuleApplier._looks_dynamic_arg_expr('"$pdo->query: SELECT * FROM users WHERE id = $id"'))
        self.assertTrue(TaintRuleApplier._looks_dynamic_arg_expr('"SELECT * FROM users WHERE id = #{id}"'))
        self.assertFalse(TaintRuleApplier._looks_dynamic_arg_expr('"SELECT * FROM users WHERE id = ?"'))
        self.assertFalse(_is_const_sql_call('$pdo->query("SELECT * FROM users WHERE id = $id")'))
        self.assertFalse(_is_const_sql_call('conn.execute("SELECT * FROM users WHERE id = #{id}")'))
        self.assertTrue(_is_const_sql_call('cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))'))

        # 4. Multiline shell=True & interpreter -c/-e must NOT pass shell=False shortcut
        self.assertEqual(match_safe_flag('subprocess.run(["ls", user],', ["shell=False"]), "")
        self.assertEqual(match_safe_flag('subprocess.run(["python3", "-c", user], shell=False)', ["shell=False"]), "")
        self.assertEqual(match_safe_flag('subprocess.run(["sh", "-ec", user], shell=False)', ["shell=False"]), "")
        self.assertEqual(match_safe_flag('subprocess.run(["ls", user], shell=False)', ["shell=False"]), "shell=False")

        # 5. Sibling parity matches Flask/FastAPI parameterized route decorator (`app.route:methods=...`)
        res_route = self._run_slice(
            {
                "routes.py": (
                    "def login_required(fn):\n    return fn\n\n"
                    "@app.route('/a', methods=['POST'])\n"
                    "@login_required\n"
                    "def route_a(item_id):\n    return item_id\n\n"
                    "@app.route('/b', methods=['POST'])\n"
                    "@login_required\n"
                    "def route_b(item_id):\n    return item_id\n\n"
                    "@app.route('/c', methods=['POST'])\n"
                    "@login_required\n"
                    "def route_c(item_id):\n    return item_id\n\n"
                    "@app.route('/d', methods=['POST'])\n"
                    "def route_d(item_id):\n    return item_id\n"
                )
            },
            "python",
            ["routes.py"],
        )
        data_r = res_route.get("data") or res_route
        missing_d = [
            s for s in data_r.get("sibling_parity", [])
            if "route_d" in str(s.get("target_class")) and "login_required" in str(s.get("missing_common_attrs"))
        ]
        self.assertTrue(missing_d, f"Expected route_d missing login_required: {data_r.get('sibling_parity')}")

        # 6. `self.parser.parse_args()` must NOT trigger false self-recursion
        res_rec = self._run_slice(
            {
                "cli.py": (
                    "class Wrapper:\n"
                    "    def __init__(self, parser):\n"
                    "        self.parser = parser\n"
                    "    def parse_args(self, argv):\n"
                    "        return self.parser.parse_args(argv)\n"
                )
            },
            "python",
            ["cli.py"],
        )
        data_rec = res_rec.get("data") or res_rec
        self.assertEqual(data_rec.get("recursion_cycles"), [], data_rec.get("recursion_cycles"))

        # 7. normalize_options & DEFAULT_OPTIONS preserve max_global_seconds and enable_extern_mocks
        from lian_skill_runtime.agent.workspace import DEFAULT_OPTIONS, _scope_run_suffix
        self.assertEqual(normalize_options({"max_global_seconds": 30})["max_global_seconds"], 30)
        self.assertIn("max_global_seconds", DEFAULT_OPTIONS)
        self.assertIn('"gs": 30', _scope_run_suffix({"scope_files": ["a.py"], "max_global_seconds": 30}))
        self.assertFalse(DEFAULT_OPTIONS["enable_extern_mocks"])

    def test_round3_nomock_delegate_recursion_write_session_execute_and_decorators(self):
        import threading
        import sqlite3
        from lian.taint.guard_analysis import _split_method_attrs
        from lian.taint.sink_scanner import _is_const_sql_call, match_safe_flag
        from lian.util.loader.metadata_store import MetadataStore
        from lian.basics.entry_points import EntryPointGenerator
        from lian_skill_runtime import api as lian_api
        from lian_skill_runtime.agent.sibling_parity import _split_attrs

        # 1. Default --nomock keeps HarmonyOS abc.py & pybuiltin.py out of Python analysis & ws.root
        res_clean = self._run_slice(
            {"app.py": "def run(items, x):\n    items.append(x)\n    return items\n"},
            "python",
            ["app.py"],
        )
        data_c = res_clean.get("data") or res_clean
        self.assertFalse(data_c["summary"]["coverage"]["extern_mocks_active"])
        self.assertNotIn("abc.py", str(data_c.get("analyzed_files")))
        self.assertNotIn("pybuiltin.py", str(data_c.get("analyzed_files")))

        # 2. Delegate call `client.parse_args(argv)` and `p = self.parser; p.parse_args(argv)` are NOT self-recursion
        res_del = self._run_slice(
            {
                "deleg.py": (
                    "class Wrapper:\n"
                    "    def __init__(self, parser):\n"
                    "        self.parser = parser\n"
                    "    def parse_args(self, client, argv):\n"
                    "        p = self.parser\n"
                    "        p.parse_args(argv)\n"
                    "        return client.parse_args(argv)\n"
                )
            },
            "python",
            ["deleg.py"],
        )
        self.assertEqual((res_del.get("data") or res_del).get("recursion_cycles"), [])

        # 3. `SELECT ... WHERE x = '%s' % user` and `python3 -I -c` must NOT be suppressed
        self.assertFalse(_is_const_sql_call("""cursor.execute("SELECT * FROM t WHERE x = '%s'" % user)"""))
        self.assertEqual(match_safe_flag('subprocess.run(["python3", "-I", "-c", user], shell=False)', ["shell=False"]), "")

        # 4. Non-DB `.execute(user)` in a non-DB module must NOT produce sql_injection taint flow
        res_nondb = self._run_slice(
            {
                "runner.py": (
                    "class JobRunner:\n"
                    "    def execute(self, cmd):\n"
                    "        return cmd\n\n"
                    "def run_job(runner, user_input):\n"
                    "    return runner.execute(user_input)\n"
                )
            },
            "python",
            ["runner.py"],
        )
        nondb_sqli = [
            f for f in (res_nondb.get("data") or res_nondb).get("taint_flows", [])
            if f.get("vuln_type") == "sql_injection"
        ]
        self.assertEqual(nondb_sqli, [], nondb_sqli)

        # 5. Multi-arg decorator preserves `dependencies=[Depends(...)]` & `_split_attrs` keeps it intact
        self.assertEqual(
            _split_method_attrs(["permission_classes:IsAdmin|IsOwner", "login_required"]),
            ["permission_classes:IsAdmin|IsOwner", "login_required"],
        )
        self.assertEqual(
            _split_attrs('["permission_classes:IsAdmin|IsOwner", "login_required"]'),
            {"permission_classes:IsAdmin|IsOwner", "login_required"},
        )
        self.assertEqual(EntryPointGenerator._strip_dot_slash("./.config/app.py"), ".config/app.py")

        # 6. MetadataStore.write_session rejects re-entry from a non-owner thread safely via _write_lock
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "meta.db")
            store = MetadataStore(db_path)
            events: list[str] = []
            def _worker(tag: str):
                with store.write_session() as ws:
                    conn = ws.conn()
                    conn.execute("CREATE TABLE IF NOT EXISTS t (v TEXT)")
                    conn.execute("INSERT INTO t (v) VALUES (?)", (tag,))
                    events.append(tag)
            t1 = threading.Thread(target=_worker, args=("a",))
            t2 = threading.Thread(target=_worker, args=("b",))
            t1.start(); t2.start(); t1.join(); t2.join()
            self.assertEqual(sorted(events), ["a", "b"])
            with sqlite3.connect(db_path) as check_conn:
                rows = sorted(r[0] for r in check_conn.execute("SELECT v FROM t").fetchall())
            self.assertEqual(rows, ["a", "b"])

        # 7. Class-level decorator inheritance in reach_boundary
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            ws = Path(tmp) / "ws"
            (proj / "views.py").write_text(
                "def login_required(cls):\n    return cls\n\n"
                "@login_required\n"
                "class UserView:\n"
                "    def get(self, req):\n"
                "        return req\n",
                encoding="utf-8",
            )
            res = lian_api.extract_security_slice(
                str(proj), "python", workspace=ws, target_files=["views.py"], max_global_seconds=30, timeout=60
            )
            self.assertEqual(res.get("status"), "ok", res)
            qs = lian_api.QuerySession(ws, run_id=res["analysis"]["run_id"], language="python")
            try:
                rb = qs.query("reach-boundary", symbol="UserView.get", file="views.py")
            finally:
                qs.close()
            self.assertEqual(rb.get("status"), "ok", rb)
            self.assertIn("login_required", (rb.get("data") or rb)["target"]["decorators"])

        # 8. Auth-only helper `ensure_admin()` does NOT suppress SQLi
        from lian.taint.guard_analysis import _guard_applies_to_vuln
        self.assertFalse(_guard_applies_to_vuln({"is_security_guard": True, "guard_scope": "access_control"}, "sql_injection"))
        self.assertTrue(_guard_applies_to_vuln({"is_security_guard": True, "guard_scope": "access_control"}, "access_control"))

        # 9. `api.extract_security_slice` with explicit `entry_methods` keeps auto entries (monotonic)
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            proj.mkdir()
            ws = Path(tmp) / "ws"
            (proj / "app.py").write_text(
                "def alpha(x):\n    return x\n"
                "def beta(x):\n    return x\n"
                "def gamma(x):\n    return x\n",
                encoding="utf-8",
            )
            r = lian_api.extract_security_slice(
                str(proj), "python", workspace=ws, target_files=["app.py"],
                entry_methods=["app.py:alpha"], auto_entry_on_scope=True, max_auto_entries=2, timeout=60,
            )
            self.assertEqual(r.get("status"), "ok", r)
            ep_names = {e["name"] for e in (r.get("data") or r).get("entry_points", [])}
            self.assertIn("alpha", ep_names)
            self.assertGreaterEqual(len(ep_names), 2)

    def test_module1_entry_ranking_confidence_redos_rules_and_parity(self):
        # 1. Entry ranking keeps sink-bearing & route handlers over larger benign helpers
        res_rank = self._run_slice(
            {
                "app.py": (
                    "import os\n\n"
                    + "\n".join(
                        f"def helper_{i}(a, b, c):\n"
                        f"    x = a + b + c\n"
                        f"    y = x * 2\n"
                        f"    z = y - 1\n"
                        f"    return z + {i}\n"
                        for i in range(6)
                    )
                    + "\ndef run_cmd(cmd):\n"
                    "    return os.system(cmd)\n\n"
                    "def view(request):\n"
                    "    return request.args.get('q')\n"
                )
            },
            "python",
            ["app.py"],
            max_auto_entries=2,
        )
        data_rank = res_rank.get("data") or res_rank
        kept = {e["name"] for e in data_rank.get("entry_points", [])}
        self.assertEqual(kept, {"run_cmd", "view"}, f"Expected sink & route entries kept, got {kept}")

        # 2. Provenance confidence tiers: cert_file -> low, web source -> high, generic param -> medium
        res_conf = self._run_slice(
            {
                "certs.py": (
                    "def verify_cert(cert_file):\n"
                    "    return open(cert_file).read()\n\n"
                    "def read_user_file(user_path):\n"
                    "    return open(user_path).read()\n\n"
                    "def download(request):\n"
                    "    return open(request.args.get('p')).read()\n\n"
                    "def download_env():\n"
                    "    import os\n"
                    "    return open(os.getenv('TARGET_FILE')).read()\n\n"
                    "class CertHelper:\n"
                    "    def create_cert(self, info, request=False):\n"
                    "        return open(info).read()\n"
                )
            },
            "python",
            ["certs.py"],
        )
        dc = res_conf.get("data") or res_conf
        by_method_sinks = {}
        for s in dc.get("unguarded_sinks", []):
            by_method_sinks.setdefault(s["method"], []).append(s)
        self.assertTrue(by_method_sinks.get("verify_cert"))
        self.assertEqual(by_method_sinks["verify_cert"][0]["confidence"], "low", by_method_sinks["verify_cert"])
        self.assertTrue(by_method_sinks.get("read_user_file"))
        self.assertEqual(by_method_sinks["read_user_file"][0]["confidence"], "medium", by_method_sinks["read_user_file"])
        self.assertTrue(by_method_sinks.get("download"))
        self.assertEqual(by_method_sinks["download"][0]["confidence"], "high", by_method_sinks["download"])

        flows_c = dc.get("taint_flows", [])
        cert_flows = [f for f in flows_c if "cert_file" in f.get("source_code", "")]
        dl_flows = [f for f in flows_c if "request.args.get" in f.get("sink_code", "")]
        env_flows = [f for f in flows_c if "os.getenv" in f.get("source_code", "")]
        self.assertTrue(cert_flows, flows_c)
        self.assertTrue(all(f.get("confidence") == "low" and f.get("source_kind") == "entry_param" for f in cert_flows), cert_flows)
        self.assertTrue(dl_flows, flows_c)
        self.assertTrue(all(f.get("confidence") == "high" for f in dl_flows), dl_flows)
        self.assertTrue(env_flows, flows_c)
        self.assertTrue(all(f.get("confidence") == "high" and f.get("source_kind") == "explicit_source" for f in env_flows), env_flows)
        cert_flag_flows = [f for f in flows_c if "create_cert" in f.get("source_code", "")]
        self.assertTrue(cert_flag_flows, flows_c)
        self.assertTrue(all(f.get("confidence") != "high" for f in cert_flag_flows), cert_flag_flows)

        # 3. Cross-language ReDoS literal analysis (module-level, multiline, JS vs Go RE2 safe)
        res_re = self._run_slice(
            {
                "patterns.py": (
                    "import re\n"
                    'BAD_RE = re.compile(r"(a+)+")\n'
                    "BAD_RE2 = re.compile(\n"
                    '    r"(\\s*\\w+)+"\n'
                    ")\n"
                    'GOOD_RE = re.compile(r"\\S")\n'
                    'GOOD_RE2 = re.compile(r"^[a-z0-9_]+$")\n'
                    'LINEAR_SEP = re.compile(r"([a-z]+(?:-[a-z]+)*)")\n'
                    "def match_dyn(user_pat, text):\n"
                    "    return re.search(user_pat, text)\n"
                )
            },
            "python",
            ["patterns.py"],
        )
        re_sinks = (res_re.get("data") or res_re).get("unguarded_sinks", [])
        re_redos = [s for s in re_sinks if s.get("vuln_type") == "resource_exhaustion"]
        redos_lits = [s for s in re_redos if s.get("reason") == "redos_literal"]
        self.assertEqual(len(redos_lits), 2, f"Expected exactly 2 ReDoS literals, got {re_redos}")
        self.assertTrue(all(s.get("confidence") == "high" for s in redos_lits), redos_lits)
        self.assertTrue(any(s.get("method") == "match_dyn" and s.get("call") == "re.search" for s in re_redos), re_redos)
        self.assertFalse(any("GOOD_RE" in s.get("code", "") or "LINEAR_SEP" in s.get("code", "") for s in re_redos), re_redos)

        res_js_re = self._run_slice(
            {"rx.js": 'function f(s) { return new RegExp("(a|aa)+").test(s); }\n'},
            "javascript",
            ["rx.js"],
        )
        js_redos = [s for s in (res_js_re.get("data") or res_js_re).get("unguarded_sinks", []) if s.get("reason") == "redos_literal"]
        self.assertTrue(js_redos, (res_js_re.get("data") or res_js_re).get("unguarded_sinks", []))

        res_go_re = self._run_slice(
            {"rx.go": 'package main\nimport "regexp"\nfunc f() *regexp.Regexp { return regexp.MustCompile("(a+)+") }\n'},
            "go",
            ["rx.go"],
        )
        go_redos = [s for s in (res_go_re.get("data") or res_go_re).get("unguarded_sinks", []) if s.get("vuln_type") == "resource_exhaustion"]
        self.assertEqual(go_redos, [], go_redos)

        # 4. New YAML rules: rmtree, Path.write_text, decompress max_length, lxml resolve_entities=False
        res_rules = self._run_slice(
            {
                "ops.py": (
                    "import shutil\n"
                    "from pathlib import Path\n"
                    "from lxml import etree\n\n"
                    "def wipe(user_dir):\n"
                    "    shutil.rmtree(user_dir)\n\n"
                    "def save(user_path, data):\n"
                    "    Path(user_path).write_text(data)\n\n"
                    "def unpack_bad(dec, data):\n"
                    "    return dec.decompress(data)\n\n"
                    "def unpack_ok(dec, data):\n"
                    "    return dec.decompress(data, max_length=1024)\n\n"
                    "def xml_bad(data):\n"
                    "    return etree.XML(data)\n\n"
                    "def xml_ok(data):\n"
                    "    parser = etree.XMLParser(resolve_entities=False)\n"
                    "    return etree.XML(data, parser=parser) # resolve_entities=False\n"
                )
            },
            "python",
            ["ops.py"],
        )
        rs = (res_rules.get("data") or res_rules).get("unguarded_sinks", [])
        self.assertTrue(any(s["method"] == "wipe" and s["unguarded"] for s in rs), rs)
        self.assertTrue(any(s["method"] == "save" and "write_text" in s["call"] for s in rs), rs)
        self.assertTrue(any(s["method"] == "unpack_bad" and s["unguarded"] for s in rs), rs)
        self.assertTrue(any(s["method"] == "unpack_ok" and not s["unguarded"] for s in rs), rs)
        self.assertTrue(any(s["method"] == "xml_bad" and s["unguarded"] for s in rs), rs)
        self.assertTrue(any(s["method"] == "xml_ok" and not s["unguarded"] for s in rs), rs)

        # 5. Sibling parity drops form-layout noise while catching missing set_headers on response_serve
        res_sib = self._run_slice(
            {
                "forms.py": (
                    "class BaseForm: pass\n"
                    "class FormA(BaseForm):\n"
                    "    validators = []\n"
                    "    max_length = 10\n"
                    "    min_length = 1\n"
                    "class FormB(BaseForm):\n"
                    "    validators = []\n"
                    "    max_length = 10\n"
                    "    min_length = 1\n"
                    "class FormC(BaseForm):\n"
                    "    pass\n"
                ),
                "views/peer1.py": "def serve(p):\n    set_headers(p)\n    return send_file(p)\n",
                "views/peer2.py": "def serve(p):\n    set_headers(p)\n    return send_file(p)\n",
                "views/target.py": "def serve(p):\n    return send_file(p)\n",
            },
            "python",
            ["forms.py", "views/target.py"],
            include_sibling_files=10,
        )
        sibs = (res_sib.get("data") or res_sib).get("sibling_parity", [])
        form_sec = [d for d in sibs if d.get("target_class") == "FormC" and d.get("has_security_trait")]
        self.assertEqual(form_sec, [], f"Form layout words must not trigger [SEC]: {form_sec}")
        resp_gap = [
            d for d in sibs
            if d.get("target_class") == "<response_serve>" and "set_headers" in d.get("missing_common_calls", [])
        ]
        self.assertTrue(resp_gap, f"Expected response_serve missing set_headers: {sibs}")

    def test_snapshot_node_budget_and_p3_single_core_dirty_fields(self):
        from lian.common_structs import State
        from lian.events.default_event_handlers.this_field_write import _build_state_snapshots

        # Build a branching 4-ary tree of depth 4 (would be 1+4+16+64+256=341 nodes without cap)
        space = []
        def _make_node(depth):
            st = State(state_id=len(space), value=f"n{len(space)}")
            idx = len(space)
            space.append(st)
            if depth > 0:
                for b in range(4):
                    st.fields[f"f{b}"] = {_make_node(depth - 1)}
            return idx

        root_idx = _make_node(4)
        snaps = _build_state_snapshots([root_idx], space, max_depth=4, max_nodes=30, max_fields=32)

        def _count_nodes(obj):
            if not obj:
                return 0
            total = 1
            for children in (obj.get("fields") or {}).values():
                for ch in children:
                    total += _count_nodes(ch)
            return total

        self.assertEqual(len(snaps), 1)
        self.assertLessEqual(_count_nodes(snaps[0]), 30)

        # Verify modular split exports work cleanly with zero circular imports
        from lian.taint.redos_analysis import _has_catastrophic_backtracking
        from lian.taint.sink_scanner import extract_unguarded_sinks, sink_short_names_for_lang
        self.assertTrue(_has_catastrophic_backtracking("(a+)+"))
        self.assertTrue(callable(extract_unguarded_sinks))
        self.assertTrue(len(sink_short_names_for_lang("python")) > 0)

    def test_phase_a_precision_route_parity_entry_priority_and_trace_dataflow(self):
        from pathlib import Path
        import tempfile
        from lian_skill_runtime import api

        # 1. Precision: const SQL (INSERT OR REPLACE), const redirect (Py/JS), decompress 2nd pos arg,
        #    Web handler base class promotion, and same-file constant regex resolution
        res_prec = self._run_slice(
            {
                "app.py": (
                    "import re, zlib, cherrypy\n"
                    "class RequestHandler:\n"
                    "    pass\n"
                    "class MyAssetHandler(RequestHandler):\n"
                    "    PATTERN_USER = r'^[a-z0-9_]+$'\n"
                    "    def get(self, path, db, key, data, limit, target_url, username, inflater):\n"
                    "        db.execute('INSERT OR REPLACE INTO counters VALUES (?, ?)', (key, 1))\n"
                    "        inflater.decompress(data, limit + 1)\n"
                    "        zlib.decompress(data)\n"
                    "        zlib.decompress(data, -15)\n"
                    "        re.fullmatch(self.PATTERN_USER, username)\n"
                    "        cherrypy.HTTPRedirect('/')\n"
                    "        cherrypy.HTTPRedirect(target_url)\n"
                    "        return open(path).read()\n"
                ),
            },
            "python",
            ["app.py"],
        )
        dp = res_prec.get("data") or res_prec
        sinks = dp.get("unguarded_sinks", [])
        # INSERT OR REPLACE parameterized SQL -> skipped
        self.assertFalse(any(s.get("vuln_type") == "sql_injection" for s in sinks), sinks)
        # Const redirect '/' -> skipped; dynamic target_url -> kept and promoted to high (RequestHandler base)
        redir = [s for s in sinks if s.get("vuln_type") == "open_redirect"]
        self.assertEqual(len(redir), 1, redir)
        self.assertIn("target_url", redir[0].get("code", ""))
        self.assertEqual(redir[0].get("confidence"), "high", redir)
        # inflater.decompress(data, limit + 1) -> guarded; module-level zlib.decompress(data) & zlib.decompress(data, -15 wbits) -> unguarded
        decomp = [s for s in sinks if "decompress" in str(s.get("call", ""))]
        self.assertEqual(len(decomp), 3, decomp)
        guarded_d = [s for s in decomp if "limit + 1" in s.get("code", "")]
        unguarded_d = [s for s in decomp if "limit + 1" not in s.get("code", "")]
        self.assertTrue(guarded_d and not guarded_d[0]["unguarded"], guarded_d)
        self.assertTrue(all(s["unguarded"] for s in unguarded_d), unguarded_d)
        # Safe class-constant regex -> skipped
        self.assertFalse(any(s.get("vuln_type") == "resource_exhaustion" and "re.fullmatch" in s.get("call", "") for s in sinks), sinks)
        # Web handler base class -> open(path) promoted to high confidence + exact 1-to-1 line number (no import drift)
        opens = [s for s in sinks if s.get("call") == "open"]
        self.assertTrue(opens and opens[0].get("confidence") == "high", opens)
        self.assertEqual(opens[0].get("line"), 14, opens)

        # JS const redirect skipped vs dynamic kept
        res_js = self._run_slice(
            {"r.js": "function h(res, u) { res.redirect('/home'); res.redirect(u); }\n"},
            "javascript",
            ["r.js"],
        )
        js_redir = [s for s in (res_js.get("data") or res_js).get("unguarded_sinks", []) if s.get("vuln_type") == "open_redirect"]
        self.assertEqual(len(js_redir), 1, js_redir)
        self.assertIn("res.redirect(u)", js_redir[0].get("code", ""))

        # Concatenated ReDoS constant folding -> high-confidence redos_literal
        res_re = self._run_slice(
            {
                "rx.py": (
                    "import re\n"
                    "ATOM = 'a+'\n"
                    "BAD = re.compile('(' + ATOM + ')+')\n"
                )
            },
            "python",
            ["rx.py"],
        )
        re_redos = [s for s in (res_re.get("data") or res_re).get("unguarded_sinks", []) if s.get("reason") == "redos_literal"]
        self.assertTrue(re_redos and re_redos[0].get("confidence") == "high", re_redos)

        # 2. Class-based route method parity + class-level decorator inheritance
        res_cp = self._run_slice(
            {
                "ctrl.py": (
                    "class RouteBase:\n"
                    "    pass\n"
                    "@auth_required\n"
                    "class SafeCtrl(RouteBase):\n"
                    "    @expose\n"
                    "    def show(self): return 1\n"
                    "class MixedCtrl(RouteBase):\n"
                    "    @expose\n"
                    "    @ratelimit\n"
                    "    def a(self): return 1\n"
                    "    @expose\n"
                    "    @ratelimit\n"
                    "    def b(self): return 2\n"
                    "    @expose\n"
                    "    def c(self): return 3\n"
                )
            },
            "python",
            ["ctrl.py"],
        )
        sibs = (res_cp.get("data") or res_cp).get("sibling_parity", [])
        miss_rl = [
            d for d in sibs
            if d.get("target_class") == "<route:MixedCtrl.c>" and any("ratelimit" in a for a in d.get("missing_common_attrs", []))
        ]
        self.assertTrue(miss_rl, f"Expected MixedCtrl.c missing @ratelimit: {sibs}")
        false_safe = [
            d for d in sibs
            if d.get("target_class") == "<route:SafeCtrl.show>" and any("auth_required" in a for a in d.get("missing_common_attrs", []))
        ]
        self.assertEqual(false_safe, [], f"Class-level @auth_required must be inherited: {false_safe}")

        # 3. trace-dataflow & enriched reach-boundary
        with tempfile.TemporaryDirectory(prefix="lian_phase_a_q_") as tmp:
            proj = Path(tmp) / "proj"
            ws = Path(tmp) / "ws"
            proj.mkdir()
            (proj / "views.py").write_text(
                "class RequestHandler:\n"
                "    pass\n"
                "class ItemHandler(RequestHandler):\n"
                "    def get(self, raw):\n"
                "        val = raw\n"
                "        return open(val).read()\n",
                encoding="utf-8",
            )
            an = api.analyze(
                str(proj), "python", workspace=ws,
                scope_files=["views.py"], auto_entry_on_scope=True, max_auto_entries=20, timeout=60,
            )
            run_id = (an.get("data") or an)["run_id"]
            rb = api.query("reach-boundary", workspace=ws, run_id=run_id, symbol="ItemHandler.get", file="views.py")
            rbd = rb.get("data") or rb
            self.assertEqual(rbd["target"]["class"], "ItemHandler")
            self.assertIn("RequestHandler", rbd["target"]["base_classes"])
            self.assertIn("sibling_parity", rbd)
            td = api.query(
                "trace-dataflow", workspace=ws, run_id=run_id,
                file="views.py", line=5, symbol="val", direction="both",
            )
            tdd = td.get("data") or td
            self.assertEqual(tdd["forward"]["status"], "observed", tdd)
            self.assertTrue(any(u.get("line") == 6 for u in tdd["forward"].get("uses", [])), tdd["forward"])
            td_bwd = api.query(
                "trace-dataflow", workspace=ws, run_id=run_id,
                file="views.py", line=6, symbol="val", direction="backward",
            )
            tdd_bwd = td_bwd.get("data") or td_bwd
            self.assertEqual(tdd_bwd["backward"]["status"], "observed", tdd_bwd)
            self.assertTrue(any(s.get("symbol") == "raw" for s in tdd_bwd["backward"].get("sources", [])), tdd_bwd["backward"])

        # 4. prune_auto_entries prioritizes scope_files ahead of non-scope helpers when max_auto_entries is tight
        with tempfile.TemporaryDirectory(prefix="lian_phase_a_ep_") as tmp:
            proj = Path(tmp) / "proj"
            ws = Path(tmp) / "ws"
            proj.mkdir()
            (proj / "helper.py").write_text(
                "def h1(a): return a\n"
                "def h2(a): return a\n"
                "def h3(a): return a\n"
                "def h4(a): return a\n",
                encoding="utf-8",
            )
            (proj / "target.py").write_text(
                "class Handler:\n"
                "    def get(self, x):\n"
                "        return open(x).read()\n",
                encoding="utf-8",
            )
            an = api.analyze(
                str(proj), "python", workspace=ws,
                scope_files=["target.py"], auto_entry_on_scope=True, max_auto_entries=2, timeout=60,
            )
            run_id = (an.get("data") or an)["run_id"]
            sl = api.query("security-slice", workspace=ws, run_id=run_id, target_files=["target.py"])
            sld = sl.get("data") or sl
            self.assertTrue(
                any(ep.get("file") == "target.py" and ep.get("name") == "get" for ep in sld.get("entry_points", [])),
                f"Expected target.py handler to be kept as entry ahead of helper.py: {sld.get('entry_points')}",
            )

    def test_wave1_vv_bases_guard_scope_raw_span_sql_regex_and_both_trace(self):
        from lian.taint.guard_analysis import _is_guard_call_stmt, extract_cfg_guards_for_stmt
        from lian.taint.redos_analysis import _has_catastrophic_backtracking, extract_unit_str_constants
        from lian.taint.sink_scanner import _is_const_sql_call, is_safe_internal_redirect, match_safe_flag

        # 1. %vv* dotted external base class recovered from header + transitive web handler recognition + high conf
        res_vv = self._run_slice(
            {
                "handler.py": (
                    "import tornado.web\n"
                    "class BaseAssetHandler(tornado.web.RequestHandler):\n"
                    "    pass\n"
                    "class MyAssetHandler(BaseAssetHandler):\n"
                    "    def get(self, path):\n"
                    "        return open(path).read()\n"
                )
            },
            "python",
            ["handler.py"],
        )
        dvv = res_vv.get("data") or res_vv
        opens_vv = [s for s in dvv.get("unguarded_sinks", []) if s.get("call") == "open"]
        self.assertTrue(opens_vv and opens_vv[0].get("confidence") == "high", opens_vv)

        # 2. guard_scope="access_control" must NOT clear SQLi; ensure_str is NOT a guard; assert commonpath IS a guard
        self.assertFalse(_is_guard_call_stmt(SimpleNamespace(operation="call_stmt", name="ensure_str", receiver=""), "ensure_str(x)"))
        self.assertFalse(_is_guard_call_stmt(SimpleNamespace(operation="call_stmt", name="commonpath", receiver="os.path"), "os.path.commonpath([a, b])"))
        import networkx as nx
        cfg = nx.DiGraph()
        cfg.add_edge(1, 2, weight=1)
        cfg.add_edge(1, 3, weight=2)
        stmts = {
            1: SimpleNamespace(operation="if_stmt", condition="user.is_authenticated", start_row=1),
            2: SimpleNamespace(operation="object_call_stmt", receiver="cur", name="execute", positional_args=["q"], named_args=None, start_row=2),
            3: SimpleNamespace(operation="return_stmt", name="", start_row=3),
        }
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "g.py"
            fp.write_text("def f(user, cur, q):\n    if user.is_authenticated:\n        cur.execute(q)\n", encoding="utf-8")
            loader = SimpleNamespace(
                convert_stmt_id_to_method_id=lambda _sid: 1,
                convert_stmt_id_to_unit_id=lambda _sid: 1,
                convert_module_id_to_module_info=lambda _uid: SimpleNamespace(original_path=str(fp), unit_path=str(fp)),
                get_method_cfg=lambda _mid: cfg,
                get_stmt_gir=lambda sid: stmts.get(sid),
            )
            sg = extract_cfg_guards_for_stmt(loader, 2, vuln_type="sql_injection")
            self.assertFalse(any(g["is_security_guard"] for g in sg), sg)
            ag = extract_cfg_guards_for_stmt(loader, 2, vuln_type="access_control")
            self.assertTrue(any(g["is_security_guard"] for g in ag), ag)

        # 3. Indented raw-line span regexes, annotated/f-string constants, negated-class non-ReDoS
        res_rx = self._run_slice(
            {
                "rx.py": (
                    "import re\n"
                    "PREFIX: str = 'abc'\n"
                    "SAFE_RE = re.compile(rf'^{PREFIX}[a-z]+$')  # comment\n"
                    "def clean(localpart, value, line):\n"
                    "    a = re.sub(r'[^\\w]', '-', localpart).lower()\n"
                    "    b = re.search(r'[\\x00-\\x1f\\x7f-\\x9f]', value) is not None\n"
                    "    c = re.compile('(.*?)#.*').sub(r'\\1', line).strip()\n"
                    "    return a, b, c\n"
                )
            },
            "python",
            ["rx.py"],
        )
        drx = res_rx.get("data") or res_rx
        rx_sinks = [s for s in drx.get("unguarded_sinks", []) if s.get("vuln_type") == "resource_exhaustion"]
        self.assertEqual(rx_sinks, [], f"Expected safe indented/annotated literal regexes skipped: {rx_sinks}")
        self.assertFalse(_has_catastrophic_backtracking("(?:[^/]+/)+"))
        self.assertFalse(_has_catastrophic_backtracking("((?:foo)|(?:bar))+"))
        self.assertTrue(_has_catastrophic_backtracking("(a+)+"))

        # 4. Constant parameterized SQL with dynamic bound tuple + internal url_for redirect + decompress/XML/symlink flags
        self.assertTrue(_is_const_sql_call("db.execute('INSERT OR REPLACE INTO counters VALUES (?, ?, ?, ?)', (*key, expires, count + 1))"))
        self.assertTrue(_is_const_sql_call("session.execute(select(Task).where(Task.id == tid))"))
        self.assertTrue(is_safe_internal_redirect('redirect(url_for("Airflow.index", lastrun=x))'))
        self.assertFalse(is_safe_internal_redirect('redirect(url_for("Airflow.index", _external=True))'))
        self.assertTrue(match_safe_flag('os.chmod(path, 0o600, follow_symlinks=False)', ["follow_symlinks=False"]))
        self.assertTrue(match_safe_flag('minidom.parseString(data, parser=ProtectedExpatParser())', ["ProtectedExpatParser"]))
        self.assertTrue(match_safe_flag('subprocess.run(["git", "status"], capture_output=True, check=True)', ["shell=False"]))
        # Module-level zlib.decompress(data, -15) has wbits, NOT max_length -> must stay unguarded!
        res_dec = self._run_slice(
            {
                "dec.py": (
                    "import zlib\n"
                    "def f(data, widget):\n"
                    "    widget.decompress(data)\n"
                    "    return zlib.decompress(data, -15)\n"
                )
            },
            "python",
            ["dec.py"],
        )
        ddec = res_dec.get("data") or res_dec
        dec_sinks = [s for s in ddec.get("unguarded_sinks", []) if "decompress" in str(s.get("call", ""))]
        self.assertEqual(len(dec_sinks), 1, dec_sinks)
        self.assertTrue(dec_sinks[0]["unguarded"], dec_sinks)

        # 5. trace-dataflow(direction="both") on DEF line `val = raw` returns BOTH forward AND backward observed!
        with tempfile.TemporaryDirectory(prefix="lian_w1_both_") as tmp:
            proj = Path(tmp) / "proj"
            ws = Path(tmp) / "ws"
            proj.mkdir()
            (proj / "views.py").write_text(
                "def get(raw):\n"
                "    val = raw\n"
                "    return open(val).read()\n",
                encoding="utf-8",
            )
            an = api.analyze(str(proj), "python", workspace=ws, scope_files=["views.py"], auto_entry_on_scope=True, timeout=60)
            rid = (an.get("data") or an)["run_id"]
            td = api.query("trace-dataflow", workspace=ws, run_id=rid, file="views.py", line=2, symbol="val", direction="both")
            tdd = td.get("data") or td
            self.assertEqual(tdd["forward"]["status"], "observed", tdd)
            self.assertEqual(tdd["backward"]["status"], "observed", tdd)
            self.assertTrue(any(s.get("symbol") == "raw" for s in tdd["backward"].get("sources", [])), tdd["backward"])
            self.assertFalse(any(s.get("line") == 2 and s.get("symbol") == "val" for s in tdd["backward"].get("sources", [])), tdd["backward"])

    def test_wave2_unclosed_args_cross_file_consts_config_dict_parity_and_class_entry(self):
        from lian.taint.redos_analysis import _split_call_args
        from lian.taint.sink_scanner import _is_const_sql_call

        # 1. Unclosed multi-line truncated call args still extracted & safe SQL recognized
        trunc_sql = "session.execute(\n    select(Task.id, Task.state)\n    .where(Task.id == tid)"
        self.assertEqual(len(_split_call_args(trunc_sql, "execute")), 1)
        self.assertTrue(_is_const_sql_call(trunc_sql, short_name="execute"))
        self.assertFalse(_is_const_sql_call("cur.execute(f'SELECT {x}')", short_name="execute"))

        # 2. Cross-file imported constants: safe suppressed, ReDoS flagged, local overrides imported
        res_imp = self._run_slice(
            {
                "consts.py": (
                    'SAFE_PAT = r"^[a-z]+$"\n'
                    'BAD_PAT = r"(a+)+$"\n'
                    'OVERRIDE_PAT = r"(a+)+$"\n'
                ),
                "app.py": (
                    "import re\n"
                    "from consts import SAFE_PAT, BAD_PAT, OVERRIDE_PAT\n"
                    'OVERRIDE_PAT = r"^[0-9]+$"\n'
                    "def check(s):\n"
                    "    a = re.search(SAFE_PAT, s)\n"
                    "    b = re.search(BAD_PAT, s)\n"
                    "    c = re.search(OVERRIDE_PAT, s)\n"
                    "    return (a, b, c)\n"
                ),
            },
            "python",
            ["app.py"],
        )
        dimp = res_imp.get("data") or res_imp
        imp_rx = [s for s in dimp.get("unguarded_sinks", []) if s.get("vuln_type") == "resource_exhaustion"]
        self.assertEqual(len(imp_rx), 1, imp_rx)
        self.assertIn("BAD_PAT", imp_rx[0].get("code", ""), imp_rx)
        self.assertEqual(imp_rx[0].get("reason"), "redos_literal", imp_rx)

        # 3. Class config dict security parity (True counts, False does NOT count)
        res_cfg = self._run_slice(
            {
                "pages.py": (
                    "class BasePage:\n"
                    "    pass\n"
                    "class PageA(BasePage):\n"
                    "    _cp_config = {'tools.ratelimit.on': True}\n"
                    "    @expose\n"
                    "    def index(self): return 1\n"
                    "class PageB(BasePage):\n"
                    "    _cp_config = {'tools.ratelimit.on': True}\n"
                    "    @expose\n"
                    "    def index(self): return 2\n"
                    "class PageC(BasePage):\n"
                    "    _cp_config = {'tools.ratelimit.on': False}\n"
                    "    @expose\n"
                    "    def index(self): return 3\n"
                )
            },
            "python",
            ["pages.py"],
        )
        dcfg = res_cfg.get("data") or res_cfg
        sibs = dcfg.get("sibling_parity") or []
        self.assertTrue(
            any(
                "PageC" in str(d.get("target_class", ""))
                and "tools.ratelimit.on" in (d.get("missing_common_attrs") or ())
                for d in sibs
            ),
            sibs,
        )

        # 4. Exact file.py:Class.method entry-point filtering selects only A.handle, not B.handle
        with tempfile.TemporaryDirectory(prefix="lian_w2_cls_ep_") as tmp:
            proj = Path(tmp) / "proj"
            ws = Path(tmp) / "ws"
            proj.mkdir()
            (proj / "handlers.py").write_text(
                "class A:\n"
                "    def handle(self, x): return x\n"
                "class B:\n"
                "    def handle(self, x): return x\n",
                encoding="utf-8",
            )
            an = api.analyze(
                str(proj), "python", workspace=ws,
                entry_methods=["handlers.py:A.handle"], timeout=60,
            )
            rid = (an.get("data") or an)["run_id"]
            sl = api.query("security-slice", workspace=ws, run_id=rid, target_files=["handlers.py"])
            dsl = sl.get("data") or sl
            eps = dsl.get("entry_points") or []
            self.assertEqual(len(eps), 1, eps)
            self.assertEqual(eps[0]["line"], 2, eps)


if __name__ == "__main__":
    unittest.main()
