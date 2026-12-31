#!/usr/bin/env python3

import ast
import os
import unittest
from types import SimpleNamespace

from tests import _bootstrap  # noqa: F401

from lian.common_structs import MethodInClass, SourceSymbolScopeInfo
from lian.config.constants import EVENT_KIND
from lian.core.resolver import Resolver
from lian.events import event_return as er
from lian.events.default_event_handlers import abc_handlers
from lian.events.event_manager import EventManager
from lian.events.handler_template import EventData, EventHandlerManager


class TestEventPluginArchitecture(unittest.TestCase):
    def test_priority_ordering_and_context_passthrough(self):
        em = EventManager(SimpleNamespace(event_handlers=[]))
        order = []
        seen_ctx = []

        def make_handler(tag):
            def _h(data: EventData):
                order.append(tag)
                if data.context is not None:
                    seen_ctx.append((tag, data.context.marker))
                data.out_data = f"{data.in_data}->{tag}"
                return er.EventHandlerReturnKind.SUCCESS
            return _h

        em.register(EVENT_KIND.P1_TYPE_HIERARCHY_AFTER, make_handler("late"), langs=["demo"], priority=10)
        em.register(EVENT_KIND.P1_TYPE_HIERARCHY_AFTER, make_handler("mid1"), langs=["demo"], priority=0)
        em.register(EVENT_KIND.P1_TYPE_HIERARCHY_AFTER, make_handler("mid2"), langs=["demo"], priority=0)
        em.register(EVENT_KIND.P1_TYPE_HIERARCHY_AFTER, make_handler("early"), langs=["demo"], priority=-10)

        ev = EventData(
            "demo",
            EVENT_KIND.P1_TYPE_HIERARCHY_AFTER,
            "start",
            context={"marker": "ctx-ok"},
        )
        em.notify(ev)

        self.assertEqual(order, ["early", "mid1", "mid2", "late"])
        self.assertEqual(ev.out_data, "start->early->mid1->mid2->late")
        self.assertEqual(seen_ctx[0], ("early", "ctx-ok"))

    def test_plugin_on_helper_uses_class_langs_and_registers_all_subclasses(self):
        class DemoPlugin(EventHandlerManager):
            langs = ("demo_lang",)

            def enable(self):
                self.on(
                    EVENT_KIND.RESOLVER_SYMBOL_DECL_FALLBACK,
                    lambda data: er.EventHandlerReturnKind.SUCCESS,
                )

        em = EventManager(SimpleNamespace(event_handlers=[]))
        em.register_plugin(DemoPlugin)
        self.assertTrue(em.has_handlers(EVENT_KIND.RESOLVER_SYMBOL_DECL_FALLBACK, "demo_lang"))
        self.assertFalse(em.has_handlers(EVENT_KIND.RESOLVER_SYMBOL_DECL_FALLBACK, "python"))

    def test_cpp_resolver_fallbacks_and_language_isolation(self):
        em = EventManager(SimpleNamespace(event_handlers=[]))

        class FakeLoader:
            def __init__(self, lang_map):
                self.lang_map = lang_map

            def convert_unit_id_to_lang_name(self, uid):
                return self.lang_map.get(uid, "")

            def convert_stmt_id_to_scope_id(self, sid):
                return 0 if sid > 0 else -1

            def convert_stmt_id_to_method_id(self, sid):
                return 10 if sid == 50 else -1

            def convert_method_id_to_class_id(self, mid):
                return 20 if mid == 10 else -1

            def get_methods_in_class(self, cid):
                if cid == 20:
                    return [MethodInClass(unit_id=1, class_id=20, name="helper", stmt_id=30)]
                return []

            def convert_method_name_to_method_ids(self, name):
                return [40] if name == "global_fn" else []

            def convert_method_id_to_unit_id(self, mid):
                return 2 if mid == 40 else -1

            def convert_class_name_to_class_ids(self, name):
                return [60] if name == "GlobalCls" else []

            def convert_stmt_id_to_unit_id(self, sid):
                return 2 if sid == 60 else -1

            def get_import_node_with_name(self, _uid, _name):
                return None

            def get_import_deps(self):
                return None

            def get_unit_symbol_decl_summary(self, _uid):
                return None

        loader = FakeLoader({1: "cpp", 2: "cpp", 3: "python"})
        resolver = Resolver(SimpleNamespace(), em, loader)
        empty_summary = SimpleNamespace(
            symbol_name_to_scope_ids={},
            scope_id_to_available_scope_ids={},
            scope_id_to_symbol_info={},
        )

        # C++ enclosing-class bare method call resolves with higher priority than global symbol.
        member_res = resolver.resolve_symbol_source_decl(1, 50, "helper", empty_summary)
        self.assertIsInstance(member_res, SourceSymbolScopeInfo)
        self.assertEqual(member_res.source_symbol_id, 30)

        # C++ global function & class fallback resolve via CCppPlugin.
        fn_res = resolver.resolve_symbol_source_decl(1, 50, "global_fn", empty_summary)
        self.assertEqual(fn_res.source_symbol_id, 40)
        cls_res = resolver.resolve_symbol_source_decl(1, 50, "GlobalCls", empty_summary)
        self.assertEqual(cls_res.source_symbol_id, 60)

        # C++ cross-file class name fallback resolves via CCppPlugin.
        cls_ids = resolver.resolve_class_name_to_ids(1, 0, "GlobalCls")
        self.assertEqual(cls_ids, [60])

        # Non-C/C++ language (python) must NOT hit CCppPlugin handlers.
        py_res = resolver.resolve_symbol_source_decl(3, 50, "global_fn", empty_summary)
        self.assertEqual(py_res.source_symbol_id, -1)
        self.assertEqual(resolver.resolve_class_name_to_ids(3, 0, "GlobalCls"), [])

    def test_abc_handlers_run_after_core_priority_zero(self):
        em = EventManager(SimpleNamespace(event_handlers=[]))
        unflat = em._get_handlers(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, "abc")
        flat = em._get_handlers(EVENT_KIND.GIR_LIST_GENERATED, "abc")
        self.assertIn(abc_handlers.prepare_abc_unflattened_gir, unflat)
        self.assertEqual(unflat[-1], abc_handlers.prepare_abc_unflattened_gir)
        self.assertIn(abc_handlers.find_abc_lex_vars, flat)
        self.assertEqual(flat[-1], abc_handlers.find_abc_lex_vars)

    def test_core_passes_contain_no_hardcoded_language_branches(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        core_files = [
            "src/lian/basics/import_hierarchy.py",
            "src/lian/basics/type_hierarchy.py",
            "src/lian/core/resolver/symbol_lookup.py",
            "src/lian/lang/lang_analysis.py",
        ]
        forbidden = {"c", "cpp", "abc"}
        offenders = []
        for rel in core_files:
            path = os.path.join(repo_root, rel)
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Compare):
                    for comp in node.comparators:
                        if isinstance(comp, ast.Constant) and comp.value in forbidden:
                            offenders.append(f"{rel}:{node.lineno} compares to {comp.value!r}")
                        elif isinstance(comp, (ast.Tuple, ast.List, ast.Set)):
                            for elt in comp.elts:
                                if isinstance(elt, ast.Constant) and elt.value in forbidden:
                                    offenders.append(f"{rel}:{node.lineno} checks {elt.value!r}")
        self.assertEqual(offenders, [], f"Hardcoded language branches found in core:\n" + "\n".join(offenders))

    def test_entry_points_exclude_paths_case_insensitive(self):
        from lian.basics.entry_points import EntryPointGenerator

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        default_settings = os.path.join(repo_root, "default_settings")
        options = SimpleNamespace(
            default_settings=default_settings,
            additional_settings="",
            entry_methods=None,
            scope_files=None,
            auto_entry_on_scope=False,
            lang=["cpp"],
        )
        ep = EntryPointGenerator(options, None, None)

        def _make_unit(rel_path):
            return SimpleNamespace(
                unit_path=f"/ws/{rel_path}",
                original_path=f"/repo/{rel_path}",
                module_id=1,
                lang="cpp",
            )

        self.assertEqual(ep.filter_rule_by_unit_info(_make_unit("cmake/detect_libcpp_version.cpp")), [])
        self.assertEqual(ep.filter_rule_by_unit_info(_make_unit("CMake/check.cpp")), [])
        self.assertEqual(ep.filter_rule_by_unit_info(_make_unit("db/foo_test.cc")), [])
        self.assertEqual(ep.filter_rule_by_unit_info(_make_unit("db/foo_test.cpp")), [])
        self.assertTrue(ep.filter_rule_by_unit_info(_make_unit("db/leveldbutil.cc")))


if __name__ == "__main__":
    unittest.main()
