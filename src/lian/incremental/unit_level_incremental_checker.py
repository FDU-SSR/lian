from lian.util.loader import Loader
import os
from lian.config import config
from lian.util import util
import copy
from lian.common_structs import Scope
from lian.config.constants import LIAN_SYMBOL_KIND as SymbolKind


class UnitLevelIncrementalChecker:

    _instance = None

    def __init__(self, options, event_manager, current_loader):
        self.options = copy.deepcopy(options)
        workspace_path = self.options.workspace
        self.current_loader = current_loader
        self.bak_path = os.path.join(workspace_path, config.BACKUP_DIR)
        self.options.workspace = self.bak_path
        self.event_manager = event_manager
        self.bak_loader = Loader(self.options)

        self.bak_loader.restore()
        self.module_symbol_backup = self.bak_loader.get_module_symbol_table()
        self._backup_index = {}
        self._unit_id_to_prev_uid = {}
        self._claimed_prev_uids = set()
        if self.module_symbol_backup:
            for row in self.module_symbol_backup:
                unit_hash = getattr(row, "hash", "")
                if not unit_hash:
                    continue
                sym_type = getattr(row, "symbol_type", None)
                if sym_type is not None and sym_type != SymbolKind.UNIT_SYMBOL:
                    continue
                identity, unit_ext, lang, is_extern = self._unit_identity_key(row)
                self._backup_index[(identity, unit_ext, lang, is_extern, unit_hash)] = int(row.module_id)

        self.max_stmt_id = -1

    def close(self):
        if getattr(self, "bak_loader", None) is not None:
            self.bak_loader.close()

    @classmethod
    def close_instance(cls):
        if cls._instance is not None:
            try:
                cls._instance.close()
            finally:
                cls._instance = None

    # singleton pattern
    @classmethod
    def init(cls, options, event_manager, current_loader):
        cls.close_instance()
        cls._instance = UnitLevelIncrementalChecker(options, event_manager, current_loader)
    @classmethod
    def unit_level_incremental_checker(cls):
        if cls._instance is None:
            util.error_and_quit("Accessing a nonexistent incremental checker instance")
        # util.debug("Singleton called")
        return cls._instance


    def revive_data_from_dict(self, data, Classname):
        empty_object = Classname()
        return empty_object.from_dict(data)

    def revive_data_from_dict_list(self, dict_list, Classname):
        result = []
        for item in dict_list:
            result.append(self.revive_data_from_dict(item, Classname))
        return result

    def check_unit_id_analyzed(self, unit_id):
        unit_info = self.current_loader.convert_module_id_to_module_info(unit_id)
        return self.check_unit_analyzed(unit_info)

    @staticmethod
    def _unit_identity_key(unit_info):
        exported_name = getattr(unit_info, "exported_name", "") or ""
        original_path = getattr(unit_info, "original_path", "") or ""
        unit_path = getattr(unit_info, "unit_path", "") or ""
        if exported_name:
            identity = exported_name
        elif original_path:
            identity = os.path.normpath(original_path)
        else:
            identity = os.path.normpath(unit_path) if unit_path else ""
        unit_ext = (getattr(unit_info, "unit_ext", "") or "").lower()
        if not unit_ext:
            src_path = original_path or unit_path
            if src_path:
                unit_ext = os.path.splitext(src_path)[1].lower()
        lang = getattr(unit_info, "lang", "") or ""
        is_extern = bool(getattr(unit_info, "is_extern", False))
        return identity, unit_ext, lang, is_extern

    def check_unit_analyzed(self, unit_info):
        if not self._backup_index:
            return None
        cur_uid = getattr(unit_info, "module_id", None)
        if cur_uid in self._unit_id_to_prev_uid:
            return self._unit_id_to_prev_uid[cur_uid]
        unit_hash = getattr(unit_info, "hash", "")
        if not unit_hash:
            return None
        identity, unit_ext, lang, is_extern = self._unit_identity_key(unit_info)
        previous_uid = self._backup_index.get((identity, unit_ext, lang, is_extern, unit_hash))
        if previous_uid is None or previous_uid in self._claimed_prev_uids:
            self._unit_id_to_prev_uid[cur_uid] = None
            return None
        self._claimed_prev_uids.add(previous_uid)
        self._unit_id_to_prev_uid[cur_uid] = previous_uid
        return previous_uid

    def fetch_gir(self, previous_uid, current_node_id):
        unit_gir_df = self.bak_loader.get_unit_gir(previous_uid)
        if not unit_gir_df:
            return current_node_id, None
        if len(unit_gir_df) == 0:
            return current_node_id, None
        unit_gir_list = [
            {k: v for k, v in stmt.items() if k != "unit_id"}
            for stmt in unit_gir_df.convert_to_dict_list()
        ]
        for stmt in unit_gir_list:
            self.max_stmt_id = max(self.max_stmt_id, stmt["stmt_id"])
        return max(current_node_id, self.max_stmt_id + 1), unit_gir_list

    def fetch_scope(self, previous_uid):
        scope_pack = {}
        # scope_pack["stmt_ids"] = self.bak_loader.convert_unit_id_to_stmt_ids(previous_uid)
        scope_pack["method_stmt_ids"] = self.bak_loader.convert_unit_id_to_method_ids(previous_uid)
        scope_pack["class_stmt_ids"] = self.bak_loader.convert_unit_id_to_class_ids(previous_uid)
        scope_pack["namespace_stmt_ids"] = self.bak_loader.convert_unit_id_to_namespace_ids(previous_uid)
        scope_pack["variable_ids"] = self.bak_loader.convert_unit_id_to_variable_ids(previous_uid)
        scope_pack["import_stmt_ids"] = self.bak_loader.convert_unit_id_to_import_stmt_ids(previous_uid)

        method_id_to_method_name = {}
        method_id_to_parameter_ids = {}
        method_id_to_stmt_ids = {}
        method_stmt_ids = scope_pack["method_stmt_ids"]
        for stmt_id in method_stmt_ids:
            method_id_to_method_name[stmt_id] = self.bak_loader.convert_method_id_to_method_name(stmt_id)
            method_id_to_parameter_ids[stmt_id] = self.bak_loader.convert_method_id_to_parameter_ids(stmt_id)
            method_id_to_stmt_ids[stmt_id] = self.bak_loader.convert_method_id_to_stmt_ids(stmt_id)

        stmt_id_to_scope_id_cache = {}
        for sid in self.bak_loader.convert_unit_id_to_stmt_ids(previous_uid):
            sc = self.bak_loader.convert_stmt_id_to_scope_id(sid)
            if sc != -1:
                stmt_id_to_scope_id_cache[sid] = sc

        class_id_to_class_name = {}
        class_id_to_class_method_ids = {}
        class_id_to_class_field_ids = {}
        class_stmt_ids = scope_pack["class_stmt_ids"]
        for stmt_id in class_stmt_ids:
            class_id_to_class_name[stmt_id] = self.bak_loader.convert_class_id_to_class_name(stmt_id)
            class_id_to_class_method_ids[stmt_id] = self.bak_loader.convert_class_id_to_method_ids(stmt_id)
            class_id_to_class_field_ids[stmt_id] = self.bak_loader.convert_class_id_to_field_ids(stmt_id)

        scope_pack["method_id_to_method_name"] = method_id_to_method_name
        scope_pack["method_id_to_parameter_ids"] = method_id_to_parameter_ids
        scope_pack["method_id_to_stmt_ids"] = method_id_to_stmt_ids
        scope_pack["stmt_id_to_scope_id_cache"] = stmt_id_to_scope_id_cache
        scope_pack["class_id_to_class_name"] = class_id_to_class_name
        scope_pack["class_id_to_class_method_ids"] = class_id_to_class_method_ids
        scope_pack["class_id_to_class_field_ids"] = class_id_to_class_field_ids

        scope_space_df = self.bak_loader.get_unit_scope_hierarchy(previous_uid)
        if not scope_space_df:
            return None
        scope_space_list = scope_space_df.convert_to_dict_list()
        scope_pack["scope_space"] = self.revive_data_from_dict_list(scope_space_list, Scope)

        scope_pack["unit_symbol_decl_summary"] = self.bak_loader.get_unit_symbol_decl_summary(previous_uid)
        return scope_pack

    def fetch_cfg(self, method_id):
        return self.bak_loader.get_method_cfg(method_id)

    def previous_lang_analysis_results(self, unit_info, current_node_id):
        # util.debug("inc:", unit_info.module_id)
        previous_uid = self.check_unit_analyzed(unit_info)
        if not previous_uid:
            return current_node_id, None
        else:
            return self.fetch_gir(previous_uid, current_node_id)

    def previous_scope_hierarchy_analysis_results(self, unit_info):
        previous_uid = self.check_unit_analyzed(unit_info)
        if not previous_uid:
            return None
        else:
            return self.fetch_scope(previous_uid)
