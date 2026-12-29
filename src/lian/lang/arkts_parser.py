#!/usr/bin/env python3

from lian.lang import common_parser, typescript_parser


class Parser(typescript_parser.Parser):
    IDENTIFIER_NODE_TYPES = common_parser.Parser.IDENTIFIER_NODE_TYPES

    def init(self):
        super().init()
        self._literal_map.pop("shorthand_property_identifier", None)
