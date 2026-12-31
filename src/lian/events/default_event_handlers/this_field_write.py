#!/usr/bin/env python3
import copy
from lian.common_structs import AccessPoint, State, ComputeFrame, Symbol
from lian.core.stmt_states import StmtStates
from lian.events.handler_template import EventData
from lian.config import config
from lian.config.constants import (
    EVENT_KIND,
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
    LIAN_SYMBOL_KIND,
    ACCESS_POINT_KIND,
    ANALYSIS_PHASE_ID,
)
import lian.events.event_return as er
from lian.events.default_event_handlers.this_field_read import is_this_receiver
from lian.util import util
from lian.util.loader import Loader

check_this_write = is_this_receiver
access_path_formatter = util.access_path_formatter


def _canonical_snapshot_key(snap):
    return (
        snap["source_symbol_id"],
        snap["source_state_id"],
        str(snap["value"]),
        snap["data_type"],
        tuple(snap["data_type_ids"]),
        snap["state_type"],
        tuple(tuple(p) for p in snap["access_path"]),
        snap["tangping_flag"],
        tuple(sorted(snap["fields"].keys())),
        len(snap["tangping_elements"]),
    )


def _build_state_snapshots(source_states, space, max_depth=4, max_nodes=128, max_fields=32):
    """Build cycle-safe, bounded semantic snapshots for cross-entry reuse."""
    in_progress = set()
    budget = [max_nodes]

    def _snapshot_one(state_idx, depth):
        if budget[0] <= 0:
            return None
        if not isinstance(state_idx, int) or state_idx < 0 or state_idx >= len(space):
            return None
        state = space[state_idx]
        if not isinstance(state, State):
            return None
        budget[0] -= 1
        visit_key = (state_idx, state.state_id)
        access_path = [(p.kind, p.key, p.state_id) for p in (state.access_path or ())]
        snap = {
            "source_symbol_id": state.source_symbol_id,
            "source_state_id": state.source_state_id,
            "value": state.value,
            "data_type": state.data_type,
            "data_type_ids": tuple(sorted(state.data_type_ids)) if state.data_type_ids else (),
            "state_type": state.state_type,
            "access_path": access_path,
            "tangping_flag": bool(state.tangping_flag),
            "fields": {},
            "tangping_elements": [],
        }
        if depth >= max_depth or visit_key in in_progress or budget[0] <= 0:
            return snap
        in_progress.add(visit_key)
        try:
            if state.fields:
                fields_snap = {}
                for fname, child_idxs in state.fields.items():
                    if budget[0] <= 0 or len(fields_snap) >= max_fields:
                        break
                    children = _snapshot_list(child_idxs, depth + 1)
                    if children:
                        fields_snap[fname] = children
                snap["fields"] = fields_snap
            if state.tangping_elements and budget[0] > 0:
                snap["tangping_elements"] = _snapshot_list(state.tangping_elements, depth + 1)
        finally:
            in_progress.discard(visit_key)
        return snap

    def _snapshot_list(idx_iter, depth):
        items = []
        seen = set()
        for raw_idx in idx_iter:
            if budget[0] <= 0:
                break
            snap = _snapshot_one(int(raw_idx) if hasattr(raw_idx, "__index__") else raw_idx, depth)
            if snap is None:
                continue
            k = _canonical_snapshot_key(snap)
            if k not in seen:
                seen.add(k)
                items.append(snap)
                if len(items) >= config.MAX_FIELD_STATES:
                    break
        return items

    return _snapshot_list(source_states, 0)


def write_to_this_class(data: EventData):
    in_data = data.in_data
    frame: ComputeFrame = in_data.frame
    status = in_data.status
    receiver_states = in_data.receiver_states
    receiver_symbol: Symbol = in_data.receiver_symbol
    field_states = in_data.field_states
    defined_symbol = in_data.defined_symbol
    stmt_id = in_data.stmt_id
    stmt = in_data.stmt
    state_analysis:StmtStates = in_data.state_analysis
    loader:Loader = frame.loader
    source_states = in_data.source_states
    defined_states = in_data.defined_states
    app_return = er.config_event_unprocessed()
    resolver = state_analysis.resolver
    if not check_this_write(receiver_symbol, receiver_states, frame):
        return app_return
    is_p3 = state_analysis.analysis_phase_id == ANALYSIS_PHASE_ID.GLOBAL_SEMANTICS
    entry_members = None
    if is_p3:
        space = frame.symbol_state_space
        entry_members = getattr(space, "_this_class_members", None)
        if entry_members is None:
            entry_members = {}
            space._this_class_members = entry_members

    class_id = loader.convert_method_id_to_class_id(frame.method_id)
    if class_id is None or class_id <= 0:
        return app_return
    class_members = loader.convert_class_id_to_members(class_id)
    if class_members is None:
        class_members = {}
    new_snapshots = _build_state_snapshots(source_states, frame.symbol_state_space)
    members_loader = getattr(loader, "_class_id_to_members_loader", None)
    snap_key_cache = getattr(members_loader, "_member_snap_keys", None)
    changed = False

    for each_field_state_index in field_states:
        each_field_state = frame.symbol_state_space[each_field_state_index]
        if not isinstance(each_field_state, State) or each_field_state.value is None:
            continue
        field_name = str(each_field_state.value)
        if len(field_name) == 0:
            continue
        if is_p3:
            entry_members[(class_id, field_name)] = set(source_states)

        existing = class_members.get(field_name)
        merged_snaps = existing["__snapshots__"] if isinstance(existing, dict) and "__snapshots__" in existing else []
        if len(merged_snaps) >= config.MAX_FIELD_STATES:
            continue
        cache_key = (class_id, field_name)
        if snap_key_cache is not None and cache_key in snap_key_cache:
            seen = snap_key_cache[cache_key]
        else:
            seen = {_canonical_snapshot_key(s) for s in merged_snaps}
            if snap_key_cache is not None:
                snap_key_cache[cache_key] = seen
        field_changed = False
        for snap in new_snapshots:
            if len(merged_snaps) >= config.MAX_FIELD_STATES:
                break
            key = _canonical_snapshot_key(snap)
            if key not in seen:
                if not isinstance(existing, dict) or "__snapshots__" not in existing:
                    merged_snaps = list(merged_snaps)
                    existing = {"__snapshots__": merged_snaps}
                    class_members[field_name] = existing
                seen.add(key)
                merged_snaps.append(snap)
                field_changed = True
        if field_changed:
            changed = True

    if changed:
        loader.save_class_id_to_members(class_id, class_members)
    return app_return
