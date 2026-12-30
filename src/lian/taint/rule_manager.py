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
    safe_if_const_args: list = dataclasses.field(default_factory=list)
    safe_flags: list = dataclasses.field(default_factory=list)
    exclude_receivers: list = dataclasses.field(default_factory=list)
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
            "safe_if_const_args": self.safe_if_const_args,
            "safe_flags": self.safe_flags,
            "exclude_receivers": self.exclude_receivers,
        }

@dataclasses.dataclass
class SourceCodeRule:
    unit_path: str = ""
    line_num: str = ""
    symbol_name: str = ""
    kind: int = -1
    lang: str = config.ANY_LANG


class RuleManager:
    def __init__(self, default_settings = None, additional_settings = None):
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
        self.additional_settings = additional_settings
        if default_settings:
            self.taint_source = os.path.join(default_settings, "source.yaml")
            self.taint_sink = os.path.join(default_settings, "sink.yaml")
            self.taint_prop = os.path.join(default_settings, "propagation.yaml")
            self.taint_source_from_code = os.path.join(default_settings, "source_from_code.yaml")
            self.taint_sink_from_code = os.path.join(default_settings, "sink_from_code.yaml")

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
                        kwargs["safe_if_const_args"] = list(rule.get("safe_if_const_args") or [])
                        kwargs["safe_flags"] = list(rule.get("safe_flags") or [])
                        kwargs["exclude_receivers"] = list(rule.get("exclude_receivers") or [])
                    target_list.append(Rule(**kwargs))

    _YAML_KEYWORDS = frozenset({"null", "~", "true", "false", "yes", "no", "on", "off"})

    @classmethod
    def _parse_fast_scalar(cls, raw_val):
        val = raw_val.strip()
        if not val:
            return None
        if val[0] in ('"', "'"):
            quote = val[0]
            if len(val) < 2 or val[-1] != quote:
                return None
            inner = val[1:-1]
            if "\\" in inner or quote in inner:
                return None
            return inner
        if "#" in val or ":" in val or val[0] in "[{>|*&!%@`":
            return None
        if val.lower() in cls._YAML_KEYWORDS:
            return None
        return val

    def _fast_load_source_code_rules(self, path, rule_kind, target_list) -> bool:
        parsed = []
        cur_lang = None
        in_rules = False
        cur_rule = None

        def _flush_rule():
            nonlocal cur_rule
            if cur_rule is not None:
                parsed.append(SourceCodeRule(
                    kind=rule_kind,
                    lang=cur_lang,
                    unit_path=cur_rule.get("unit_path", None),
                    line_num=cur_rule.get("line_num", None),
                    symbol_name=cur_rule.get("symbol_name", None),
                ))
                cur_rule = None

        with open(path, 'r', encoding='utf-8') as file:
            for raw in file:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("- lang:"):
                    _flush_rule()
                    lang = self._parse_fast_scalar(line[7:])
                    if lang is None:
                        return False
                    cur_lang = lang
                    in_rules = False
                elif line == "rules:":
                    if cur_lang is None:
                        return False
                    _flush_rule()
                    in_rules = True
                elif line.startswith("- unit_path:"):
                    if not in_rules:
                        return False
                    _flush_rule()
                    unit_path = self._parse_fast_scalar(line[12:])
                    if unit_path is None:
                        return False
                    cur_rule = {"unit_path": unit_path}
                elif line.startswith("line_num:"):
                    if cur_rule is None:
                        return False
                    num_str = line[9:].strip()
                    if not num_str or not (num_str.isdigit() or (num_str[0] == "-" and len(num_str) > 1 and num_str[1:].isdigit())):
                        return False
                    cur_rule["line_num"] = int(num_str)
                elif line.startswith("symbol_name:"):
                    if cur_rule is None:
                        return False
                    sym = self._parse_fast_scalar(line[12:])
                    if sym is None:
                        return False
                    cur_rule["symbol_name"] = sym
                else:
                    return False

        _flush_rule()
        target_list.extend(parsed)
        return True

    def _load_source_code_rules(self, path, rule_kind, target_list):
        if self._fast_load_source_code_rules(path, rule_kind, target_list):
            return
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

    def _load_settings_dir(self, settings_dir):
        if not settings_dir or not os.path.isdir(settings_dir):
            return
        source_path = os.path.join(settings_dir, "source.yaml")
        sink_path = os.path.join(settings_dir, "sink.yaml")
        prop_path = os.path.join(settings_dir, "propagation.yaml")
        src_code_path = os.path.join(settings_dir, "source_from_code.yaml")
        sink_code_path = os.path.join(settings_dir, "sink_from_code.yaml")
        if os.path.exists(source_path):
            self._load_rules(source_path, "source", self.all_sources, include_attr=True, include_key=True)
        if os.path.exists(sink_path):
            self._load_rules(sink_path, "sink", self.all_sinks, include_key=True, include_vuln_type=True)
        if os.path.exists(prop_path):
            self._load_rules(prop_path, "prop", self.all_propagations)
        if os.path.exists(src_code_path):
            self._load_source_code_rules(src_code_path, "source", self.all_sources_from_code)
        if os.path.exists(sink_code_path):
            self._load_source_code_rules(sink_code_path, "sink", self.all_sinks_from_code)

    def init(self):
        if self.default_settings:
            self._load_settings_dir(self.default_settings)
        else:
            if self.taint_source_from_code and os.path.exists(self.taint_source_from_code):
                self._load_source_code_rules(self.taint_source_from_code, "source", self.all_sources_from_code)
            if self.taint_sink_from_code and os.path.exists(self.taint_sink_from_code):
                self._load_source_code_rules(self.taint_sink_from_code, "sink", self.all_sinks_from_code)

        if self.additional_settings and os.path.isdir(self.additional_settings):
            self._load_settings_dir(self.additional_settings)
