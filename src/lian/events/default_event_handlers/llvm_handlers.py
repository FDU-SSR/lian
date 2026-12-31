#!/usr/bin/env python3
"""Language plugin for LLVM IR source preprocessing."""

import re
import struct

from lian.config.constants import EVENT_KIND
from lian.events import event_return as er
from lian.events.handler_template import EventData, EventHandlerManager


def preprocess_llvm_float_value(data: EventData):
    code = data.in_data
    matches = re.finditer(r"\b(float|bfloat|x86_fp80|fp128|ppc_fp128) 0x([0-9A-Fa-f]+)\b", code)
    for match in matches:
        float_name = match.group(1)
        hex_string = match.group(2)
        int_value = int(hex_string, 16)
        try:
            if len(hex_string) <= 16:
                float_value = struct.unpack(">d", int_value.to_bytes(8, byteorder="big"))[0]
                formatted_float = float(format(float_value, ".4f"))
                code = code.replace(match.group(0), f"{float_name} {formatted_float}")
        except (OverflowError, ValueError, struct.error):
            pass
    data.out_data = code
    return er.EventHandlerReturnKind.SUCCESS


class LlvmPlugin(EventHandlerManager):
    langs = ("llvm",)

    def enable(self):
        self.on(EVENT_KIND.ORIGINAL_SOURCE_CODE_READY, preprocess_llvm_float_value)
