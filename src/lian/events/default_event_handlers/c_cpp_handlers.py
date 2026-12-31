#!/usr/bin/env python3
"""Language plugin for C and C++ semantic specializations."""

import os

from lian.common_structs import MethodInClass, SourceSymbolScopeInfo
from lian.config.constants import (
    EVENT_KIND,
    IMPORT_GRAPH_EDGE_KIND,
    LIAN_SYMBOL_KIND,
)
from lian.events import event_return as er
from lian.events.default_event_handlers import (
    basic,
    this_field_read,
    this_field_write,
)
from lian.events.handler_template import EventData, EventHandlerManager

_C_HEADER_EXTS = (".h", ".hpp", ".hh", ".hxx", ".inl", ".inc")
_MAX_HEADER_EXPORT_SYMBOLS = 500


def _get_header_index(state, loader):
    if "header_index" in state and "header_abs_to_uid" in state:
        return state["header_index"], state["header_abs_to_uid"]
    suffix_index = {}
    abs_to_uid = {}
    for item in loader.get_module_symbol_table():
        if item.symbol_type != LIAN_SYMBOL_KIND.UNIT_SYMBOL:
            continue
        orig_path = getattr(item, "original_path", "") or ""
        if not orig_path:
            mod_info = loader.convert_module_id_to_module_info(item.module_id)
            orig_path = getattr(mod_info, "original_path", "") if mod_info is not None else ""
        if not orig_path:
            continue
        norm = os.path.normpath(orig_path).replace("\\", "/")
        if not norm.lower().endswith(_C_HEADER_EXTS):
            continue
        abs_to_uid[norm] = item.module_id
        parts = [p for p in norm.split("/") if p]
        for k in range(1, min(4, len(parts)) + 1):
            suffix = "/".join(parts[-k:])
            suffix_index.setdefault(suffix, []).append(item.module_id)
    state["header_index"] = suffix_index
    state["header_abs_to_uid"] = abs_to_uid
    return suffix_index, abs_to_uid


def _resolve_header_unit_ids(state, loader, include_str, unit_info, current_unit_id):
    suffix_index, abs_to_uid = _get_header_index(state, loader)
    if not suffix_index:
        return []
    inc = include_str.replace("\\", "/").strip()
    while inc.startswith("./"):
        inc = inc[2:]
    cur_path = getattr(unit_info, "original_path", "") if unit_info is not None else ""
    if cur_path:
        rel_candidate = os.path.normpath(os.path.join(os.path.dirname(cur_path), inc)).replace("\\", "/")
        hit_uid = abs_to_uid.get(rel_candidate)
        if hit_uid is not None and hit_uid != current_unit_id:
            return [hit_uid]

    while inc.startswith("../"):
        inc = inc[3:]
    inc = inc.lstrip("/")
    if not inc:
        return []

    exact_hits = [uid for uid in suffix_index.get(inc, ()) if uid != current_unit_id]
    if exact_hits:
        return exact_hits[:3]

    if "/" not in inc:
        return []
    basename = inc.rsplit("/", 1)[-1]
    base_hits = [uid for uid in suffix_index.get(basename, ()) if uid != current_unit_id]
    if len(base_hits) == 1:
        return base_hits
    return []


def resolve_c_include_stmt(data: EventData):
    """Resolve C/C++ #include directives into import edges and exported symbols."""
    in_data = data.in_data
    stmt = in_data.stmt
    import_path_str = in_data.import_path_str
    stmt_attrs = getattr(stmt, "attrs", "") or ""
    if stmt_attrs not in ("local", "system") and not import_path_str.lower().endswith(_C_HEADER_EXTS):
        return er.config_event_unprocessed()

    ih = in_data.import_hierarchy
    loader = in_data.loader
    unit_id = in_data.unit_id
    unit_info = in_data.unit_info
    external_symbols = in_data.external_symbols

    state = ih.plugin_state.setdefault("c_include", {})
    active = state.setdefault("active_header_imports", set())
    hdr_exports_cache = state.setdefault("header_exports_cache", {})
    completed_units = getattr(ih, "_completed_import_units", ())
    valid_weights = (
        IMPORT_GRAPH_EDGE_KIND.INTERNAL_SYMBOL,
        IMPORT_GRAPH_EDGE_KIND.EXTERNAL_SYMBOL,
    )
    add_edge = ih.add_import_graph_edge
    adjust_node = ih.adjust_result_symbol_node
    imp_stmt_id = stmt.stmt_id

    header_uids = _resolve_header_unit_ids(state, loader, import_path_str, unit_info, unit_id)
    if not header_uids:
        return er.config_event_unprocessed()

    for hdr_uid in header_uids:
        if hdr_uid in active:
            continue
        active.add(hdr_uid)
        try:
            ih.analyze_unit_import_stmts(hdr_uid)
        finally:
            active.discard(hdr_uid)
        ih.add_import_deps(unit_id, hdr_uid)
        exported_nodes = hdr_exports_cache.get(hdr_uid)
        if exported_nodes is None:
            hdr_succ = ih.import_graph._succ.get(hdr_uid)
            if not hdr_succ:
                continue
            exported_nodes = []
            sym_map = ih.symbol_id_to_symbol_node
            for child_id, edge_data in hdr_succ.items():
                if len(exported_nodes) >= _MAX_HEADER_EXPORT_SYMBOLS:
                    break
                sym_node = sym_map.get(child_id)
                if (
                    sym_node is None
                    or sym_node.symbol_id <= 0
                    or sym_node.symbol_type == LIAN_SYMBOL_KIND.UNKNOWN_KIND
                    or not sym_node.symbol_name
                ):
                    continue
                if edge_data.get("weight") not in valid_weights:
                    continue
                exported_nodes.append(sym_node)
            if hdr_uid in completed_units:
                hdr_exports_cache[hdr_uid] = exported_nodes
        for sym_node in exported_nodes:
            add_edge(
                unit_id,
                sym_node.symbol_id,
                sym_node.symbol_name,
                edge_kind=IMPORT_GRAPH_EDGE_KIND.EXTERNAL_SYMBOL,
                import_stmt_id=imp_stmt_id,
                alias="",
                symbol_type=sym_node.symbol_type,
            )
            external_symbols.append(adjust_node(sym_node, unit_id, stmt, ""))
    return (
        er.EventHandlerReturnKind.SUCCESS
        | er.EventHandlerReturnKind.STOP_OTHER_EVENT_HANDLERS
        | er.EventHandlerReturnKind.STOP_REQUESTERS
    )


def attach_cpp_out_of_line_methods(data: EventData):
    """Attach out-of-line C++ Class::Method definitions to their owning classes."""
    in_data = data.in_data
    th = in_data.type_hierarchy
    loader = in_data.loader
    cpp_unit_ids = in_data.unit_list

    class_name_to_entries = {}
    unit_dir_map = {}
    for unit_id in cpp_unit_ids:
        mod_info = loader.convert_module_id_to_module_info(unit_id)
        orig_path = getattr(mod_info, "original_path", "") if mod_info is not None else ""
        unit_dir_map[unit_id] = os.path.dirname(orig_path) if orig_path else ""
        for cid in (loader.convert_unit_id_to_class_ids(unit_id) or ()):
            cname = loader.convert_class_id_to_class_name(cid)
            if cname:
                class_name_to_entries.setdefault(cname, []).append((unit_id, cid))
    if not class_name_to_entries:
        return er.config_event_unprocessed()

    import_deps = loader.get_import_deps()
    attached_ids_by_class = {
        cid: {m.stmt_id for m in methods}
        for cid, methods in th.class_to_methods.items()
    }
    for uid in cpp_unit_ids:
        u_dir = unit_dir_map.get(uid, "")
        imported_uids = (
            set(import_deps.successors(uid))
            if (import_deps is not None and uid in import_deps)
            else set()
        )
        for mid in (loader.convert_unit_id_to_method_ids(uid) or ()):
            if loader.convert_method_id_to_class_id(mid) > 0:
                continue
            mname = loader.convert_method_id_to_method_name(mid)
            if not mname or "::" not in mname:
                continue
            parts = [p for p in mname.split("::") if p]
            if len(parts) < 2:
                continue
            owner_cls, short_name = parts[-2], parts[-1]
            candidates = class_name_to_entries.get(owner_cls)
            if not candidates:
                continue
            _, best_cid = min(
                candidates,
                key=lambda item: (
                    0 if item[0] == uid else (
                        1 if item[0] in imported_uids else (
                            2 if unit_dir_map.get(item[0], "") == u_dir else 3
                        )
                    ),
                    item[1],
                ),
            )
            seen_mids = attached_ids_by_class.setdefault(best_cid, set())
            if mid not in seen_mids:
                th.class_to_methods.setdefault(best_cid, []).append(
                    MethodInClass(
                        unit_id=uid,
                        class_id=best_cid,
                        name=short_name,
                        stmt_id=mid,
                    )
                )
                seen_mids.add(mid)
            existing = list(loader.convert_class_id_to_method_ids(best_cid) or ())
            if mid not in existing:
                existing.append(mid)
                loader.save_class_id_to_method_ids(best_cid, existing)
    return er.EventHandlerReturnKind.SUCCESS


def resolve_cpp_class_name_fallback(data: EventData):
    """Cross-file C++ class name lookup ranked by same-unit, imported-unit, global."""
    in_data = data.in_data
    loader = in_data.loader
    unit_id = in_data.unit_id
    simple_name = in_data.simple_name
    result = in_data.result

    import_deps = loader.get_import_deps()
    imported_uids = (
        set(import_deps.successors(unit_id))
        if (import_deps is not None and unit_id in import_deps)
        else set()
    )
    matched_cids = []
    for cid in (loader.convert_class_name_to_class_ids(simple_name) or ()):
        cuid = loader.convert_stmt_id_to_unit_id(cid)
        if cuid is None or cuid < 0 or loader.convert_unit_id_to_lang_name(cuid) != "cpp":
            continue
        matched_cids.append((0 if cuid == unit_id else (1 if cuid in imported_uids else 2), cid))
    if matched_cids:
        matched_cids.sort()
        best_rank = matched_cids[0][0]
        result.extend(cid for rank, cid in matched_cids if rank == best_rank)
        data.out_data = in_data
        return er.EventHandlerReturnKind.SUCCESS | er.EventHandlerReturnKind.STOP_OTHER_EVENT_HANDLERS
    return er.config_event_unprocessed()


def _resolve_global_c_function_by_name(loader, symbol_name):
    method_ids = loader.convert_method_name_to_method_ids(symbol_name)
    if not method_ids:
        return None
    for method_id in method_ids:
        target_unit_id = loader.convert_method_id_to_unit_id(method_id)
        if target_unit_id is None or target_unit_id < 0:
            continue
        scope_id = loader.convert_stmt_id_to_scope_id(method_id)
        return SourceSymbolScopeInfo(target_unit_id, method_id, scope_id)
    return None


def _resolve_global_cpp_class_by_name(loader, symbol_name):
    lookup = symbol_name.split("::")[-1] if "::" in symbol_name else symbol_name
    class_ids = loader.convert_class_name_to_class_ids(lookup)
    if not class_ids:
        return None
    for cid in sorted(class_ids):
        target_unit_id = loader.convert_stmt_id_to_unit_id(cid)
        if target_unit_id is None or target_unit_id < 0:
            continue
        if loader.convert_unit_id_to_lang_name(target_unit_id) != "cpp":
            continue
        scope_id = loader.convert_stmt_id_to_scope_id(cid)
        return SourceSymbolScopeInfo(target_unit_id, cid, scope_id)
    return None


def resolve_c_family_global_symbol(data: EventData):
    """Fallback lookup for C/C++ global linkage functions and C++ classes."""
    in_data = data.in_data
    loader = in_data.loader
    symbol_name = in_data.symbol_name

    global_result = _resolve_global_c_function_by_name(loader, symbol_name)
    if global_result is not None:
        in_data.result = global_result
        data.out_data = in_data
        return er.EventHandlerReturnKind.SUCCESS | er.EventHandlerReturnKind.STOP_OTHER_EVENT_HANDLERS

    if data.lang == "cpp":
        global_cls = _resolve_global_cpp_class_by_name(loader, symbol_name)
        if global_cls is not None:
            in_data.result = global_cls
            data.out_data = in_data
            return er.EventHandlerReturnKind.SUCCESS | er.EventHandlerReturnKind.STOP_OTHER_EVENT_HANDLERS

    return er.config_event_unprocessed()


class CCppPlugin(EventHandlerManager):
    langs = ("c", "cpp")

    def enable(self):
        self.on(EVENT_KIND.UNFLATTENED_GIR_LIST_GENERATED, basic.unify_this, langs=["cpp"])
        self.on(EVENT_KIND.P1_IMPORT_STMT_RESOLVE, resolve_c_include_stmt, langs=["c", "cpp"])
        self.on(EVENT_KIND.P1_TYPE_HIERARCHY_AFTER, attach_cpp_out_of_line_methods, langs=["cpp"])
        self.on(EVENT_KIND.RESOLVER_CLASS_NAME_FALLBACK, resolve_cpp_class_name_fallback, langs=["cpp"])
        self.on(
            EVENT_KIND.RESOLVER_SYMBOL_DECL_FALLBACK,
            this_field_read.resolve_enclosing_class_member_method,
            langs=["cpp"],
            priority=-10,
        )
        self.on(
            EVENT_KIND.RESOLVER_SYMBOL_DECL_FALLBACK,
            resolve_c_family_global_symbol,
            langs=["c", "cpp"],
            priority=10,
        )
        self.on(EVENT_KIND.P2STATE_FIELD_READ_AFTER, this_field_read.read_from_this_class, langs=["cpp"])
        self.on(EVENT_KIND.P2STATE_FIELD_WRITE_AFTER, this_field_write.write_to_this_class, langs=["cpp"])
