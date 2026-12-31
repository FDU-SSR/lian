#!/usr/bin/env python3

import os
import dataclasses

from lian.util import util
from lian.config import config
from lian.util.loader import Loader
from lian.taint.guard_analysis import (
    _WEB_ROUTE_DEC_RE,
    is_web_handler_method,
    is_web_param_decl,
    loader_get,
    matches_target_file,
    resolve_file_path,
)
from lian.taint.sink_scanner import (
    _unit_lang,
    sink_short_names_for_lang,
)
from lian.config.constants import (LIAN_SYMBOL_KIND)

_AUTO_SKIP_DUNDER_METHODS = frozenset({
    "__repr__", "__str__", "__eq__", "__ne__", "__lt__", "__le__",
    "__gt__", "__ge__", "__hash__", "__len__", "__bool__", "%unit_init",
    "%class_sinit",
})


@dataclasses.dataclass
class EntryPointRule:
    lang: str = ""
    unit_id: int = -1
    unit_path: str = ""
    unit_name: str = ""
    method_id: int = -1
    class_name: str = ""
    method_list: list[str] = dataclasses.field(default_factory=list)
    exclude_methods: frozenset[str] = dataclasses.field(default_factory=frozenset)
    exclude_paths: list[str] = dataclasses.field(default_factory=list)
    attrs: list[str] = dataclasses.field(default_factory=list)
    args: str = ""
    return_type: str = ""
    exact_path: bool = False
    is_explicit: bool = False

    def __post_init__(self):
        self.check_availability()
        if self.is_method_list_available and not isinstance(self.method_list, frozenset):
            self.method_list = frozenset(self.method_list)
        if self.is_exclude_methods_available and not isinstance(self.exclude_methods, frozenset):
            self.exclude_methods = frozenset(self.exclude_methods)

    def check_availability(self):
        self.is_lang_available = util.is_available(self.lang)
        self.is_unit_name_available = util.is_available(self.unit_name)
        self.is_unit_path_available = util.is_available(self.unit_path)
        self.is_class_name_available = util.is_available(self.class_name)
        self.is_method_list_available = util.is_available(self.method_list)
        self.is_exclude_methods_available = util.is_available(self.exclude_methods)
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
        self._auto_entry_meta = {}
        self._explicit_entry_ids = set()
        self._explicit_entry_methods = False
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
            except (TypeError, ValueError) as e:
                util.error_and_quit(f"Failed to parse entry point file ({file_path}), error: {e}")

    @staticmethod
    def _strip_dot_slash(path: str) -> str:
        while path.startswith("./"):
            path = path[2:]
        return path

    @staticmethod
    def _normalize_list_option(value):
        if not value:
            return []
        raw_items = [value] if isinstance(value, str) else list(value)
        result = []
        for item in raw_items:
            for part in str(item).split(","):
                cleaned = part.strip()
                if cleaned:
                    result.append(cleaned)
        return result

    def _load_settings(self):
        entry_methods = self._normalize_list_option(getattr(self.options, "entry_methods", None))
        scope_files = self._normalize_list_option(getattr(self.options, "scope_files", None))
        auto_scope = bool(getattr(self.options, "auto_entry_on_scope", False))
        self._explicit_entry_methods = bool(entry_methods)
        has_dynamic_entries = bool(entry_methods or (auto_scope and scope_files))

        dirs = [] if has_dynamic_entries else [self.options.default_settings]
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

        for spec in entry_methods:
            if ":" in spec:
                raw_path, raw_sym = spec.rsplit(":", 1)
                parts = [p for p in raw_sym.strip().split(".") if p]
                method_name = parts[-1] if parts else ""
                class_name = parts[-2] if len(parts) >= 2 else ""
                unit_path = raw_path.strip().replace("\\", "/")
                if not unit_path.startswith("/"):
                    unit_path = self._strip_dot_slash(unit_path)
                if method_name:
                    self.entry_point_rules.append(
                        EntryPointRule(
                            unit_path=unit_path,
                            class_name=class_name,
                            method_list=[method_name],
                            exact_path=True,
                            is_explicit=True,
                        )
                    )
            else:
                parts = [p for p in spec.strip().split(".") if p]
                method_name = parts[-1] if parts else ""
                class_name = parts[-2] if len(parts) >= 2 else ""
                if method_name:
                    self.entry_point_rules.append(
                        EntryPointRule(class_name=class_name, method_list=[method_name], is_explicit=True)
                    )

        if auto_scope and scope_files:
            inbound_scope = self._normalize_list_option(getattr(self.options, "_inbound_scope_files", None))
            for sf in (*scope_files, *inbound_scope):
                norm_sf = sf.replace("\\", "/")
                if not norm_sf.startswith("/"):
                    norm_sf = self._strip_dot_slash(norm_sf)
                if norm_sf:
                    self.entry_point_rules.append(
                        EntryPointRule(
                            unit_path=norm_sf,
                            exclude_methods=_AUTO_SKIP_DUNDER_METHODS,
                            exact_path=True,
                        )
                    )

    @staticmethod
    def _path_matches(rule_path: str, *candidates: str) -> bool:
        rp = rule_path.replace("\\", "/").strip()
        if not rp:
            return False
        is_abs = rp.startswith("/")
        rp_clean = rp if is_abs else EntryPointGenerator._strip_dot_slash(rp)
        for raw in candidates:
            cp = (raw or "").replace("\\", "/")
            if not cp:
                continue
            if is_abs:
                if cp == rp_clean:
                    return True
            else:
                if cp == rp_clean or cp.endswith("/" + rp_clean):
                    return True
        return False

    def filter_rule_by_unit_info(self, unit_info):
        self._ensure_rule_index()
        unit_path = unit_info.unit_path.replace("\\", "/")
        orig_path = (getattr(unit_info, "original_path", "") or "").replace("\\", "/")
        unit_path_lower = unit_path.lower()
        orig_path_lower = orig_path.lower()
        unit_name = os.path.basename(unit_path)
        module_id = unit_info.module_id
        lang_keys = (unit_info.lang, "") if unit_info.lang else ("",)
        matched = []

        def _matches_unit(rule):
            if rule.unit_id >= 0 and rule.unit_id != module_id:
                return False
            if rule.is_unit_path_available:
                if getattr(rule, "exact_path", False):
                    if not self._path_matches(rule.unit_path, unit_path, orig_path):
                        return False
                else:
                    rp = rule.unit_path.replace("\\", "/")
                    if rp not in unit_path and (not orig_path or rp not in orig_path):
                        return False
            if rule.is_exclude_paths_available and any(
                (ex_l := ex.lower()) in unit_path_lower or (orig_path_lower and ex_l in orig_path_lower)
                for ex in rule.exclude_paths
            ):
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
        class_names = {
            int(row.stmt_id): str(getattr(row, "name", "") or "").strip()
            for row in unit_scope
            if getattr(row, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND
        }
        known_class_names = set(class_names.values())
        matched_ids = set()
        for scope in all_method_scopes:
            name = scope.name if util.is_available(scope.name) else ""
            attrs = scope.attrs if util.is_available(scope.attrs) else ""
            scope_class = class_names.get(int(getattr(scope, "scope_id", -1)), "") if util.is_available(getattr(scope, "scope_id", None)) else ""
            args = ""  # 当前未从 scope 获取 args，可后续扩展
            return_type = ""  # 同上

            matched = False
            matched_explicit = False
            for rule in candidate_rules:
                # 跳过已由 unit_id/unit_name/unit_path/lang 排除的规则（已在上一步处理）

                # 检查 method_id（精确匹配）
                if rule.method_id >= 0:
                    if rule.method_id == scope.stmt_id:
                        matched = True
                        matched_explicit = bool(getattr(rule, "is_explicit", False))
                        break
                    else:
                        continue  # 此规则不匹配当前 method

                # 检查 method_list（名称列表）
                if rule.is_method_list_available and name not in rule.method_list:
                    continue

                if rule.is_class_name_available and rule.class_name in known_class_names and scope_class != rule.class_name:
                    continue

                if rule.is_exclude_methods_available and name in rule.exclude_methods:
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
                matched_explicit = bool(getattr(rule, "is_explicit", False))
                break

            if matched:
                sid = int(scope.stmt_id)
                matched_ids.add(sid)
                self.entry_point_results.add(sid)
                self._auto_entry_meta[sid] = (name, attrs)
                if matched_explicit:
                    self._explicit_entry_ids.add(sid)

        # When explicit entry_methods point to an outer factory/builder function,
        # include nested closure/handler functions defined inside it.
        if self._explicit_entry_methods and matched_ids:
            scope_parent = {}
            for row in unit_scope:
                rsid = getattr(row, "stmt_id", None)
                rpid = getattr(row, "scope_id", None)
                if util.is_available(rsid) and util.is_available(rpid):
                    scope_parent[int(rsid)] = int(rpid)
            for scope in all_method_scopes:
                sid = int(scope.stmt_id)
                if sid in matched_ids:
                    continue
                name = scope.name if util.is_available(scope.name) else ""
                if not name or name.startswith("%") or name in _AUTO_SKIP_DUNDER_METHODS:
                    continue
                cur = int(scope.scope_id) if util.is_available(getattr(scope, "scope_id", None)) else -1
                seen = {sid}
                for _ in range(8):
                    if cur <= 0 or cur in seen:
                        break
                    if cur in matched_ids:
                        attrs = scope.attrs if util.is_available(scope.attrs) else ""
                        self.entry_point_results.add(sid)
                        self._auto_entry_meta[sid] = (name, attrs)
                        if cur in self._explicit_entry_ids:
                            self._explicit_entry_ids.add(sid)
                        break
                    seen.add(cur)
                    cur = scope_parent.get(cur, -1)
                
    def collect_entry_points_from_unit_scope(self, unit_info, unit_scope):
        # Step 1: 预筛选与当前 unit_info 匹配的规则
        candidate_rules = self.filter_rule_by_unit_info(unit_info)
        # 如果没有候选规则，直接跳过
        if not candidate_rules:
            return
        # Step 2: 遍历方法，仅用候选规则判断
        self.check_rules(unit_info, unit_scope, candidate_rules)

    def prune_auto_entries(self, loader):
        """When using auto_entry_on_scope, drop internal helpers and rank top auto entries while pinning explicit ones."""
        scope_files = self._normalize_list_option(getattr(self.options, "scope_files", None))
        auto_scope = bool(getattr(self.options, "auto_entry_on_scope", False))
        if not (auto_scope and scope_files):
            return
        if not self.entry_point_results:
            return

        explicit_ids = set(getattr(self, "_explicit_entry_ids", ()) or ())
        pinned_names = {
            (self._auto_entry_meta.get(int(mid), ("", ""))[0] or str(loader.convert_method_id_to_method_name(mid) or "")).strip()
            for mid in explicit_ids
        }
        pinned_names.discard("")
        callers_for_name = {}
        unit_by_mid = {}
        cls_by_mid = {}
        fanout = {}
        body_size = {}
        scope_norm = {str(s).replace("\\", "/").lstrip("./") for s in scope_files if str(s).strip()}
        in_scope_file = {}
        web_cache = {}
        sh_cache = {}
        tg_cache = {}
        calls_pinned = {}
        has_sink_or_route = {}
        unit_sink_names = {}
        unit_fp = {}
        line_cache = {}
        sh_loaded_uids = set()
        for mid in self.entry_point_results:
            imid = int(mid)
            raw_uid = loader_get(loader, "convert_stmt_id_to_unit_id", imid)
            uid = int(raw_uid) if raw_uid is not None else -1
            unit_by_mid[imid] = uid
            if uid >= 0 and uid not in sh_loaded_uids:
                sh_loaded_uids.add(uid)
                fp = resolve_file_path(loader, uid)
                unit_fp[uid] = fp
                unit_sink_names[uid] = sink_short_names_for_lang(_unit_lang(loader, uid, fp))
                sh = loader_get(loader, "get_unit_scope_hierarchy", uid, default=())
                sh_cache[uid] = tuple(sh)
                cids = {
                    int(r.stmt_id)
                    for r in sh
                    if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.CLASS_KIND
                }
                for r in sh:
                    if getattr(r, "scope_kind", None) == LIAN_SYMBOL_KIND.METHOD_KIND:
                        sc_id = int(getattr(r, "scope_id", -1))
                        cls_by_mid[int(r.stmt_id)] = sc_id if sc_id in cids else -1
        for mid in self.entry_point_results:
            imid = int(mid)
            uid = unit_by_mid.get(imid, -1)
            caller_cls = cls_by_mid.get(imid, -1)
            sink_names = unit_sink_names.get(uid, ())
            _mname, mattrs = self._auto_entry_meta.get(imid, ("", ""))
            fp = unit_fp.get(uid, "")
            in_scope_file[imid] = bool(fp and matches_target_file(fp, scope_norm, ""))
            calls_pinned[imid] = False
            has_sink_or_route[imid] = bool(
                (mattrs and _WEB_ROUTE_DEC_RE.search(str(mattrs)))
                or is_web_handler_method(
                    loader, imid, cache=web_cache, sh_cache=sh_cache, line_cache=line_cache, type_graph_cache=tg_cache,
                )
            )
            callees = loader_get(loader, "get_method_internal_callees", mid, default=())
            fanout[imid] = len(callees)
            for item in callees:
                sid = getattr(item, "stmt_id", None)
                if sid is None:
                    continue
                stmt = loader.get_stmt_gir(int(sid))
                raw_name = str(getattr(stmt, "name", "") or "").strip() if stmt is not None else ""
                if raw_name:
                    short = raw_name.rsplit(".", 1)[-1]
                    callers_for_name.setdefault((uid, caller_cls, short), set()).add(imid)
                    if short in pinned_names:
                        calls_pinned[imid] = True
                    if sink_names and short in sink_names:
                        has_sink_or_route[imid] = True
            sids = loader_get(loader, "convert_method_id_to_stmt_ids", mid, default=())
            body_size[imid] = len(sids)

        pinned = []
        auto_kept = []
        for mid in sorted(self.entry_point_results):
            imid = int(mid)
            mname, attrs = self._auto_entry_meta.get(imid, ("", ""))
            if not mname:
                mname = str(loader.convert_method_id_to_method_name(mid) or "")
            if imid in explicit_ids:
                pinned.append((imid, mname, attrs))
                continue
            uid = unit_by_mid.get(imid, -1)
            mcls = cls_by_mid.get(imid, -1)
            is_private = mname.startswith("_") and not (mname.startswith("__") and mname.endswith("__"))
            other_callers = (callers_for_name.get((uid, mcls, mname), set()) - {imid})
            if not other_callers and mcls == -1:
                # Also match callers from class methods calling a module-level private helper
                for (cuid, _ccls, cname), cset in callers_for_name.items():
                    if cuid == uid and cname == mname:
                        other_callers |= (cset - {imid})
            if is_private and other_callers:
                continue
            auto_kept.append((imid, mname, attrs))
        if not pinned and not auto_kept:
            auto_kept = [
                (int(mid), *self._auto_entry_meta.get(int(mid), ("", "")))
                for mid in sorted(self.entry_point_results)
            ]

        max_entries = int(getattr(self.options, "max_auto_entries", 60) or 0)
        if max_entries > 0 and len(auto_kept) > max_entries:
            def _rank(item):
                mid, mname, attrs = item
                is_dunder = mname.startswith("__") and mname.endswith("__")
                is_private = mname.startswith("_") and not is_dunder
                has_dec = bool(attrs and str(attrs).strip() and str(attrs).strip() != "[]")
                # Prioritize callers of pinned entries, target scope files, and sink/route handlers.
                tier = 0 if (not is_private and not is_dunder) else (1 if is_dunder and mname == "__init__" else 2)
                return (
                    0 if calls_pinned.get(mid) else 1,
                    0 if in_scope_file.get(mid) else 1,
                    0 if has_sink_or_route.get(mid) else 1,
                    tier,
                    0 if has_dec else 1,
                    -fanout.get(mid, 0),
                    -body_size.get(mid, 0),
                    mid,
                )

            auto_kept.sort(key=_rank)
            auto_kept = auto_kept[:max_entries]

        new_results = {mid for mid, _, _ in pinned} | {mid for mid, _, _ in auto_kept}
        if new_results != self.entry_point_results:
            self.entry_point_results = new_results
            self.loader._entry_points_loader.save(self.entry_point_results, replace=True)
            loader.export_entry_points()

    def save_results(self):
        self.loader.save_entry_points(self.entry_point_results)

