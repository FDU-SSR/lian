#!/usr/bin/env python3

import os
import dataclasses

from lian.util import util
from lian.config import config
from lian.util.loader import Loader
from lian.config.constants import (LIAN_SYMBOL_KIND)

@dataclasses.dataclass
class EntryPointRule:
    lang: str = ""
    unit_id: int = -1
    unit_path: str = ""
    unit_name: str = ""
    method_id: int = -1
    method_list: list[str] = dataclasses.field(default_factory=list)
    exclude_paths: list[str] = dataclasses.field(default_factory=list)
    attrs: list[str] = dataclasses.field(default_factory=list)
    args: str = ""
    return_type: str = ""

    def __post_init__(self):
        self.check_availability()
        if self.is_method_list_available and not isinstance(self.method_list, frozenset):
            self.method_list = frozenset(self.method_list)

    def check_availability(self):
        self.is_lang_available = util.is_available(self.lang)
        self.is_unit_name_available = util.is_available(self.unit_name)
        self.is_unit_path_available = util.is_available(self.unit_path)
        self.is_method_list_available = util.is_available(self.method_list)
        self.is_exclude_paths_available = util.is_available(self.exclude_paths)
        self.is_attrs_available = util.is_available(self.attrs)
        self.is_args_available = util.is_available(self.args)
        self.is_return_type_available = util.is_available(self.return_type)

class EntryPointGenerator:
    def __init__(self, options, event_manager, loader) -> None:
        self.options = options
        self.event_manager = event_manager
        self.loader:Loader = loader
        self.entry_point_rules = []
        self.entry_point_results = set()
        self._indexed_rule_count = -1
        self._generic_rules_by_lang = {}
        self._unit_name_exact_by_lang = {}
        self._unit_name_substr_by_lang = {}
        self._load_settings()

    def _ensure_rule_index(self):
        if self._indexed_rule_count == len(self.entry_point_rules):
            return
        generic_by_lang = {}
        exact_by_lang = {}
        substr_by_lang = {}
        for idx, rule in enumerate(self.entry_point_rules):
            lang_key = rule.lang if (rule.is_lang_available and rule.lang != config.ANY_LANG) else ""
            entry = (idx, rule)
            if rule.is_unit_name_available:
                if "." in rule.unit_name:
                    exact_by_lang.setdefault(lang_key, {}).setdefault(rule.unit_name, []).append(entry)
                else:
                    substr_by_lang.setdefault(lang_key, {}).setdefault(rule.unit_name, []).append(entry)
            else:
                generic_by_lang.setdefault(lang_key, []).append(entry)
        self._generic_rules_by_lang = generic_by_lang
        self._unit_name_exact_by_lang = exact_by_lang
        self._unit_name_substr_by_lang = substr_by_lang
        self._indexed_rule_count = len(self.entry_point_rules)

    def _filter_yaml_by_active_langs(self, raw_text: str):
        active_langs = set(getattr(self.options, "lang", None) or ())
        if not active_langs or "&" in raw_text:
            return raw_text
        blocks = []
        cur = []
        for line in raw_text.splitlines(keepends=True):
            if line.startswith("- "):
                if cur:
                    blocks.append("".join(cur))
                cur = [line]
            elif cur:
                cur.append(line)
        if cur:
            blocks.append("".join(cur))
        if not blocks:
            return raw_text
        kept = []
        for block in blocks:
            lang_val = None
            for line in block.splitlines():
                stripped = line.strip()
                if stripped.startswith("- lang:"):
                    raw_val = stripped.split(":", 1)[1].strip()
                elif stripped.startswith("lang:"):
                    raw_val = stripped.split(":", 1)[1].strip()
                else:
                    continue
                if raw_val and raw_val[0] in ("'", '"'):
                    quote = raw_val[0]
                    end_idx = raw_val.find(quote, 1)
                    lang_val = raw_val[1:end_idx] if end_idx > 0 else raw_val.strip("\"'")
                else:
                    lang_val = raw_val.split("#", 1)[0].strip()
                break
            if lang_val is None or lang_val == "" or lang_val == config.ANY_LANG or lang_val in active_langs:
                kept.append(block)
        return "".join(kept)

    def _parse_config_file(self, file_path):
        # 判断是否可以打开
        if not os.path.isfile(file_path):
            util.error("Failed to open entry point file: " + file_path)
            return

        with open(file_path, "r") as f:
            raw_text = f.read()
        filtered = self._filter_yaml_by_active_langs(raw_text)
        if not filtered.strip():
            return
        data = util.yaml_safe_load(filtered)
        if data is None:
            util.error("Failed to load entry point file: " + file_path)
            return

        for line in data:
            try:
                self.entry_point_rules.append(
                    EntryPointRule(
                        **line
                    )
                )
            except Exception as e:
                util.error_and_quit(f"Failed to parse entry point file ({file_path}), error: {e}")

    def _load_settings(self):
        dirs = [self.options.default_settings]
        extra = getattr(self.options, "additional_settings", "")
        if extra and os.path.isdir(extra):
            dirs.append(extra)
        for settings_dir in dirs:
            if not settings_dir or not os.path.isdir(settings_dir):
                continue
            for file_name in sorted(os.listdir(settings_dir)):
                full_path = os.path.join(settings_dir, file_name)
                if not os.path.isfile(full_path):
                    continue
                processing_flag, _ = util.check_file_processing_flag_and_extract_lang(file_name, config.ENTRY_POINTS_FILE)
                if not processing_flag:
                    continue
                self._parse_config_file(full_path)

    def filter_rule_by_unit_info(self, unit_info):
        self._ensure_rule_index()
        unit_path = unit_info.unit_path
        unit_name = os.path.basename(unit_path)
        module_id = unit_info.module_id
        lang_keys = (unit_info.lang, "") if unit_info.lang else ("",)
        matched = []

        def _matches_unit(rule):
            if rule.unit_id >= 0 and rule.unit_id != module_id:
                return False
            if rule.is_unit_path_available and rule.unit_path not in unit_path:
                return False
            if rule.is_exclude_paths_available and any(ex in unit_path for ex in rule.exclude_paths):
                return False
            return True

        for lang_key in lang_keys:
            for idx, rule in self._generic_rules_by_lang.get(lang_key, ()):
                if _matches_unit(rule):
                    matched.append((idx, rule))

            for idx, rule in self._unit_name_exact_by_lang.get(lang_key, {}).get(unit_name, ()):
                if _matches_unit(rule):
                    matched.append((idx, rule))

            for rule_unit_name, grouped_rules in self._unit_name_substr_by_lang.get(lang_key, {}).items():
                if rule_unit_name not in unit_name:
                    continue
                for idx, rule in grouped_rules:
                    if _matches_unit(rule):
                        matched.append((idx, rule))

        if len(matched) > 1:
            matched.sort(key=lambda item: item[0])
        return [rule for _, rule in matched]
    
    def check_rules(self, unit_info, unit_scope, candidate_rules):
        all_method_scopes = unit_scope.query_index_column_value("scope_kind", LIAN_SYMBOL_KIND.METHOD_KIND)
        for scope in all_method_scopes:
            name = scope.name if util.is_available(scope.name) else ""
            attrs = scope.attrs if util.is_available(scope.attrs) else ""
            args = ""  # 当前未从 scope 获取 args，可后续扩展
            return_type = ""  # 同上

            matched = False
            for rule in candidate_rules:
                # 跳过已由 unit_id/unit_name/unit_path/lang 排除的规则（已在上一步处理）

                # 检查 method_id（精确匹配）
                if rule.method_id >= 0:
                    if rule.method_id == scope.stmt_id:
                        matched = True
                        break
                    else:
                        continue  # 此规则不匹配当前 method

                # 检查 method_list（名称列表）
                if rule.is_method_list_available and name not in rule.method_list:
                    continue

                # 检查 attrs（全包含）
                if rule.is_attrs_available:
                    if not attrs or not all(attr in attrs for attr in rule.attrs):
                        continue

                # 检查 args（当前未实现，保留逻辑）
                if rule.is_args_available and rule.args != args:
                    continue

                # 检查 return_type（当前未实现，保留逻辑）
                if rule.is_return_type_available and rule.return_type != return_type:
                    continue

                # 所有条件通过
                matched = True
                break

            if matched:
                self.entry_point_results.add(scope.stmt_id)
                
    def collect_entry_points_from_unit_scope(self, unit_info, unit_scope):
        # Step 1: 预筛选与当前 unit_info 匹配的规则
        candidate_rules = self.filter_rule_by_unit_info(unit_info)
        # 如果没有候选规则，直接跳过
        if not candidate_rules:
            return
        # Step 2: 遍历方法，仅用候选规则判断
        self.check_rules(unit_info, unit_scope, candidate_rules)

    def save_results(self):
        self.loader.save_entry_points(self.entry_point_results)

