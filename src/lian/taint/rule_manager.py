#!/usr/bin/env python3

# "lian/src/lian/externs/extern_rule.py"

# add source tag
# - interface: add_tag(tag, value)
# - .yaml config

import dataclasses
import os

from lian.config import config
from lian.util import util

@dataclasses.dataclass
class Rule:
    """
    rule_id                 : id of rule
    rule_type               : code or rule

    lang                    : language
    name                    : name of class_name.method_name
    args                    : arguments of args

    A rule:
        how to write a rule of src/dst?
            - %this         : access this
            - %arg[0-9]+    : access argument
            - %return       : access return value
            - .             : access internal field
        should unset the taint?
            - unset         : unset the taint
    """
    rule_id: int = -1

    kind: int = -1
    lang: str = config.ANY_LANG
    name: str = ""
    operation: str = ""
    receiver: str = ""
    field: list = dataclasses.field(default_factory=list)
    target: str = ""
    args: list = dataclasses.field(default_factory=list)
    tag: list = dataclasses.field(default_factory=list)
    src: list = dataclasses.field(default_factory=list)
    dst: list = dataclasses.field(default_factory=list)
    attr: str = ""
    unset: bool = False
    unit_path: str = ""
    unit_name: str = ""
    line_num: str = ""
    key: str = ""
    vuln_type: str = ""
    # mock_path: str          = ""
    # mock_id: int            = -1

    # model_method: object    = None

    # def __repr__(self):
    #     return f"Rule(rule_id={self.rule_id}, kind={self.kind}, lang={self.lang}, class_name={self.class_name}, method_name={self.method_name}, args={self.args}, src={self.src}, dst={self.dst}, unset={self.unset}, mock_path={self.mock_path}, mock_id={self.mock_id}, model_method={self.model_method})"

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "kind": self.kind,
            "lang": self.lang,
            "name": self.name,
            "operation": self.operation,
            "receiver": self.receiver,
            "field": self.field,
            "target": self.target,
            "args": self.args,
            "tag": self.tag,
            "src": self.src,
            "dst": self.dst,
            "attr": self.attr,
            "unset": self.unset,
            "unit_path": self.unit_path,
            "unit_name": self.unit_name,
            "line_num": self.line_num,
            "key": self.key,
            "vuln_type": self.vuln_type,
        }

@dataclasses.dataclass
class SourceCodeRule:
    unit_path: str = ""
    line_num: str = ""
    symbol_name: str = ""
    kind: int = -1
    lang: str = config.ANY_LANG


class RuleManager:
    def __init__(self, default_settings = None):
        self.all_sources = []
        self.all_sinks = []
        self.all_propagations = []
        self.all_sources_from_code = []
        self.all_sinks_from_code = []
        self.taint_source = config.TAINT_SOURCE
        self.taint_sink = config.TAINT_SINK
        self.taint_prop = config.TAINT_PROPAGATION
        self.taint_source_from_code = config.TAINT_SOURCE_FROM_CODE
        self.taint_sink_from_code = config.TAINT_SINK_FROM_CODE
        self.default_settings = default_settings
        if default_settings:
            self.taint_source = os.path.join(default_settings, "source.yaml")
            self.taint_sink = os.path.join(default_settings, "sink.yaml")
            self.taint_prop = os.path.join(default_settings, "propagation.yaml")

        self.init()

    def _load_rules(self, path, rule_kind, target_list, include_attr=False, include_key=False, include_vuln_type=False):
        with open(path, 'r') as file:
            data = util.yaml_safe_load(file)
            for rule_group in (data or []):
                lang = rule_group["lang"]
                for rule in (rule_group.get("rules") or []):
                    kwargs = dict(
                        kind=rule_kind,
                        lang=lang,
                        name=rule.get("name", None),
                        operation=rule.get("operation", None),
                        receiver=rule.get("receiver", None),
                        field=rule.get("field", []),
                        target=rule.get("target", None),
                        args=rule.get("args", None),
                        tag=rule.get("tag", None),
                        src=rule.get("src", None),
                        dst=rule.get("dst", None),
                        unit_path=rule.get("unit_path", None),
                        unit_name=rule.get("unit_name", None),
                        line_num=rule.get("line_num", None),
                        unset=rule.get("unset", None),
                    )
                    if include_attr:
                        kwargs["attr"] = rule.get("attr", None)
                    if include_key:
                        kwargs["key"] = rule.get("key", None)
                    if include_vuln_type:
                        kwargs["vuln_type"] = rule.get("vuln_type", None)
                    target_list.append(Rule(**kwargs))

    def _load_source_code_rules(self, path, rule_kind, target_list):
        with open(path, 'r') as file:
            data = util.yaml_safe_load(file)
            for rule_group in (data or []):
                lang = rule_group["lang"]
                for rule in (rule_group.get("rules") or []):
                    target_list.append(SourceCodeRule(
                        kind=rule_kind,
                        lang=lang,
                        unit_path=rule.get("unit_path", None),
                        line_num=rule.get("line_num", None),
                        symbol_name=rule.get("symbol_name", None),
                    ))

    def init(self):
        if self.default_settings:
            self._load_rules(self.taint_source, "source", self.all_sources, include_attr=True, include_key=True)
            self._load_rules(self.taint_sink, "sink", self.all_sinks, include_key=True, include_vuln_type=True)
            self._load_rules(self.taint_prop, "prop", self.all_propagations)

        self._load_source_code_rules(self.taint_source_from_code, "source", self.all_sources_from_code)
        self._load_source_code_rules(self.taint_sink_from_code, "sink", self.all_sinks_from_code)
