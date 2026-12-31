#!/usr/bin/env python3

import dataclasses
from types import SimpleNamespace


class EventData:
    __slots__ = ("lang", "event", "in_data", "out_data", "context")

    def __init__(self, lang="", event=-1, in_data=None, out_data=None, context=None):
        self.lang = lang
        self.event = event
        if in_data is None:
            self.in_data = SimpleNamespace()
        elif type(in_data) is dict:
            self.in_data = SimpleNamespace(**in_data)
        else:
            self.in_data = in_data
        if out_data is None:
            self.out_data = self.in_data if type(self.in_data) is SimpleNamespace else SimpleNamespace()
        else:
            self.out_data = out_data
        if type(context) is dict:
            self.context = SimpleNamespace(**context)
        else:
            self.context = context

    def __repr__(self):
        base = (
            f"EventData(lang={self.lang}, event={self.event}, "
            f"in_data={self.in_data}, out_data={self.out_data}"
        )
        if self.context is not None:
            return f"{base}, context={self.context})"
        return f"{base})"


@dataclasses.dataclass
class EventHandler:
    langs: object
    event: int
    handler: object
    priority: int = 0


class EventHandlerManager:
    langs: tuple[str, ...] = ()

    def __init__(self, event_manager):
        self.event_manager = event_manager
        self.app_path = __file__

    def on(self, event, handler, langs=None, priority: int = 0):
        target_langs = self.langs if langs is None else langs
        if not target_langs:
            raise ValueError(
                f"{type(self).__name__}.on() requires non-empty langs for event {event}"
            )
        self.event_manager.register(
            event, handler, langs=target_langs, priority=priority
        )

    def enable(self):
        pass
