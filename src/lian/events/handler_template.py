#!/usr/bin/env python3

import dataclasses
from types import SimpleNamespace
from lian.util import util

class EventData:
    def __init__(self, lang = "", event = -1, in_data = None, out_data = None):
        self.lang = lang
        self.event = event
        if in_data is None:
            self.in_data = SimpleNamespace()
        elif isinstance(in_data, dict):
            self.in_data = SimpleNamespace(**in_data)
        else:
            self.in_data = in_data
        self.out_data = SimpleNamespace() if out_data is None else out_data

    def __repr__(self):
        return f"EventData(lang={self.lang}, event={self.event}, in_data={self.in_data}, out_data={self.out_data})"

@dataclasses.dataclass
class EventHandler:
    langs: str
    event: int
    handler: object

class EventHandlerManager:
    def __init__(self, event_manager):
        self.event_manager = event_manager
        self.app_path = __file__

    def enable(self):
        # self.event_manager.register(event, None)
        pass
