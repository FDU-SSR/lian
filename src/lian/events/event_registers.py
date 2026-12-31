#!/usr/bin/env python3

from lian.config import config
from lian.config.constants import EVENT_KIND
from lian.events.default_event_handlers import (
    basic,
    init_new_file_and_object,
    this_field_read,
)
from lian.events.default_event_handlers.abc_handlers import AbcPlugin
from lian.events.default_event_handlers.c_cpp_handlers import CCppPlugin
from lian.events.default_event_handlers.js_handlers import JavaScriptPlugin
from lian.events.default_event_handlers.llvm_handlers import LlvmPlugin
from lian.events.default_event_handlers.php_handlers import PhpPlugin
from lian.events.default_event_handlers.python_handlers import PythonPlugin
from lian.events.handler_template import EventHandlerManager


class CoreEventPlugin(EventHandlerManager):
    langs = (config.ANY_LANG,)

    def enable(self):
        self.on(EVENT_KIND.MOCK_SOURCE_CODE_READY, basic.replace_percent_symbol_in_mock)
        self.on(EVENT_KIND.GIR_LIST_GENERATED, basic.add_main_func, priority=0)
        self.on(
            EVENT_KIND.P2STATE_FIELD_READ_BEFORE,
            this_field_read.resolve_this_field_method,
            priority=0,
        )
        self.on(
            EVENT_KIND.P2STATE_NEW_OBJECT_BEFORE,
            init_new_file_and_object.init_new_object,
            priority=-10,
        )
        self.on(
            EVENT_KIND.P2STATE_NEW_OBJECT_AFTER,
            init_new_file_and_object.apply_constructor_summary,
            priority=0,
        )


class JavaPlugin(EventHandlerManager):
    langs = ("java",)

    def enable(self):
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, basic.unify_this)


BUILTIN_LANGUAGE_PLUGINS = (
    CoreEventPlugin,
    CCppPlugin,
    PythonPlugin,
    JavaScriptPlugin,
    PhpPlugin,
    JavaPlugin,
    LlvmPlugin,
    AbcPlugin,
)


class DefaultEventHandlerManager(EventHandlerManager):
    def enable(self):
        self.event_manager.register_plugins(BUILTIN_LANGUAGE_PLUGINS)
