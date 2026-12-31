#!/usr/bin/env python3

import inspect
import importlib.util

from lian.util import util
from lian.config import config
from lian.config.constants import (
    EVENT_KIND,
)
import lian.events.event_return as er
from lian.events.handler_template import EventData
from lian.events.event_registers import DefaultEventHandlerManager


class EventManager:
    def __init__(self, options):
        """
        Registry of lifecycle event handlers keyed by EVENT_KIND.
        Each entry is stored as (priority, seq, langs, handler), sorted by
        ascending priority and preserving registration order on ties.
        """
        self.options = options
        self.optional_event_handler_paths = getattr(options, "event_handlers", None) or []
        self.event_handlers = {
            event_id: []
            for event_id in EVENT_KIND
            if event_id != EVENT_KIND.NONE
        }
        self._handler_seq = 0
        self._dispatch_cache = {}
        self.register_default_event_handlers()
        self.register_optional_event_handlers()

    def add_handler(self, handler_list: list, func, langs, priority: int = 0):
        handler_list.append((priority, self._handler_seq, langs, func))
        self._handler_seq += 1
        self._dispatch_cache.clear()

    def _get_handlers(self, event, lang):
        key = (event, lang)
        cached = self._dispatch_cache.get(key)
        if cached is not None:
            return cached
        all_handlers = self.event_handlers.get(event)
        if not all_handlers:
            matched = ()
        else:
            candidates = [
                (priority, seq, handler)
                for priority, seq, langs, handler in all_handlers
                if lang in langs or config.ANY_LANG in langs
            ]
            candidates.sort(key=lambda item: (item[0], item[1]))
            matched = tuple(handler for _, _, handler in candidates)
        self._dispatch_cache[key] = matched
        return matched

    def has_handlers(self, event, lang) -> bool:
        cached = self._dispatch_cache.get((event, lang))
        if cached is not None:
            return bool(cached)
        return bool(self._get_handlers(event, lang))

    def notify(self, data: EventData):
        event_return = er.config_event_unprocessed()
        key = (data.event, data.lang)
        handlers = self._dispatch_cache.get(key)
        if handlers is None:
            handlers = self._get_handlers(data.event, data.lang)
        data.out_data = data.in_data

        if not handlers:
            return event_return

        opts = self.options
        debug = bool(opts and getattr(opts, "debug", False))
        for handler in handlers:
            if debug:
                util.debug("Handling the event: ", EVENT_KIND[data.event], " with the handler: ", handler)
            current_return = handler(data)
            event_return = er.sync_event_return(current_return, event_return)
            if er.should_block_other_event_handlers(event_return):
                return event_return
            if er.is_event_successfully_processed(current_return):
                data.in_data = data.out_data

        return event_return

    def register_plugin(self, plugin_cls):
        plugin_cls(self).enable()

    def register_plugins(self, plugin_classes):
        for plugin_cls in plugin_classes:
            self.register_plugin(plugin_cls)

    def register_default_event_handlers(self):
        DefaultEventHandlerManager(self).enable()

    def register_extern_system(self, extern_system):
        if extern_system:
            self.register(
                event=EVENT_KIND.P2STATE_EXTERN_CALLEE,
                handler=extern_system.handle,
                langs=[config.ANY_LANG],
            )

    def register_optional_event_handlers(self):
        def get_concrete_classes(module):
            from lian.events.handler_template import EventHandlerManager
            classes = inspect.getmembers(module, inspect.isclass)
            result = []
            for _class_name, class_type in sorted(classes, key=lambda item: item[0]):
                if (
                    class_type.__module__ == module.__name__
                    and not inspect.isabstract(class_type)
                    and issubclass(class_type, EventHandlerManager)
                    and class_type is not EventHandlerManager
                ):
                    result.append(class_type)
            return result

        def create_instance_from_path(app_path):
            module_name = f"lian_optional_event_plugin_{abs(hash(app_path))}"
            spec = importlib.util.spec_from_file_location(module_name, app_path)
            if spec is None or spec.loader is None:
                return
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            for concrete_class in get_concrete_classes(module):
                self.register_plugin(concrete_class)

        for path in self.optional_event_handler_paths:
            create_instance_from_path(path)

    def register(self, event, handler, langs=config.ANY_LANG, priority: int = 0):
        if event not in self.event_handlers:
            util.warn(f"Unknown event: {event}")
            return

        if isinstance(langs, str):
            langs = [langs]
        elif isinstance(langs, (set, tuple)):
            langs = list(langs)

        self.add_handler(self.event_handlers[event], handler, langs, priority=priority)

    def register_list(self, handler_list):
        for element in handler_list:
            self.register(
                element.event,
                element.handler,
                element.langs,
                priority=getattr(element, "priority", 0),
            )
