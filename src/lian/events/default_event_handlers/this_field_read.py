#!/usr/bin/env python3
from lian.common_structs import AccessPoint, State, ComputeFrame, Symbol, SourceSymbolScopeInfo
from lian.core.stmt_states import StmtStates
from lian.events.handler_template import EventData
from lian.config.constants import (
    EVENT_KIND,
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
    LIAN_SYMBOL_KIND,
    ACCESS_POINT_KIND
)
import lian.events.event_return as er
from lian.util import util
from lian.util.loader import Loader

def is_this_receiver(receiver_symbol, receiver_states, frame):
    if getattr(receiver_symbol, "name", None) == LIAN_INTERNAL.THIS:
        return True
    if receiver_states:
        space = frame.symbol_state_space
        space_list = space.space
        space_len = len(space_list)
        state_cls = State
        this_type = LIAN_INTERNAL.THIS
        for each_receiver_state_index in receiver_states:
            each_receiver_state = (
                space_list[each_receiver_state_index]
                if (type(each_receiver_state_index) is int and 0 <= each_receiver_state_index < space_len)
                else space[each_receiver_state_index]
            )
            if type(each_receiver_state) is state_cls:
                if each_receiver_state.data_type == this_type:
                    return True
            elif hasattr(each_receiver_state, "data_type") and each_receiver_state.data_type == this_type:
                return True
    return False

check_this_read = is_this_receiver

def resolve_this_field_method(data: EventData):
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
    defined_states = in_data.defined_states
    app_return = er.config_event_unprocessed()

    # Process only field reads related to self
    if not check_this_read(receiver_symbol,receiver_states,frame):
        data.out_data.receiver_states = receiver_states
        app_return = er.config_continue_event_processing(app_return)
        return app_return
    # Lazily index methods by name across the class hierarchy without copying MethodInClass objects.
    current_class_id = loader.convert_method_id_to_class_id(frame.method_id)
    cache_key = (current_class_id, tuple(frame.classes_of_method or ()))
    cache = getattr(frame, "_this_methods_by_name_cache", None)
    if cache is None:
        cache = {}
        frame._this_methods_by_name_cache = cache

    def _get_methods_by_name():
        methods_by_name = cache.get(cache_key)
        if methods_by_name is None:
            methods_by_name = {}
            seen_classes = set()
            for cid in (current_class_id, *cache_key[1]):
                if cid in seen_classes:
                    continue
                seen_classes.add(cid)
                for method in loader.get_methods_in_class(cid):
                    methods_by_name.setdefault(method.name, []).append(method.stmt_id)
            cache[cache_key] = methods_by_name
        return methods_by_name

    for each_receiver_state_index in tuple(receiver_states):
        each_receiver_state : State = frame.symbol_state_space[each_receiver_state_index]
        if not isinstance(each_receiver_state, State):
            continue

        for each_field_state_index in field_states:
            each_field_state = frame.symbol_state_space[each_field_state_index]
            if not isinstance(each_field_state, State) or each_field_state.value is None:
                continue
            field_name = str(each_field_state.value)
            if len(field_name) == 0:
                continue

            # Pass if the field already exists in current receiver_this_state
            if field_name in each_receiver_state.fields and len(each_receiver_state.fields[field_name]) > 0:
                continue

            # Retrieve all methods named field_name from indexed class methods
            found_method_ids = _get_methods_by_name().get(field_name)
            if not found_method_ids:
                continue

            # copy_on_change Create a profound copy of the original receiver_state
            new_receiver_state_index = state_analysis.create_copy_of_state_and_add_space(status, stmt_id, each_receiver_state_index, stmt)
            new_receiver_state = frame.symbol_state_space[new_receiver_state_index]
            for each_method_id in found_method_ids:
                field_method_state_index = state_analysis.create_state_and_add_space(
                    stmt_id = stmt_id,
                    status = status,
                    source_symbol_id = each_method_id,
                    source_state_id = each_receiver_state.source_state_id,
                    data_type = LIAN_INTERNAL.METHOD_DECL,
                    value = each_method_id,
                    access_path = state_analysis.copy_and_extend_access_path(
                        each_receiver_state.access_path,
                        AccessPoint(
                            kind = ACCESS_POINT_KIND.FIELD_NAME,
                            key = field_name
                        )
                    )
                )
                state_analysis.update_access_path_state_id(field_method_state_index)
                util.add_to_dict_with_default_set(new_receiver_state.fields, field_name, field_method_state_index)
            receiver_states.discard(each_receiver_state_index)
            receiver_states.add(new_receiver_state_index)
            # 新创了this_state副本之后，要把之前summary中的key_dynamic_content中原来的this_state去掉。否则之后取this_state的时候会状态爆炸
            state_analysis.unset_key_state_flag(receiver_symbol.symbol_id, each_receiver_state_index)
            # pprint.pprint(new_receiver_state)

    data.out_data.receiver_states = receiver_states
    app_return = er.config_continue_event_processing(app_return)
    return app_return


def _rebuild_state_from_snapshot(snap, frame: ComputeFrame, state_analysis: StmtStates, status, stmt_id, rebuilt_by_snap):
    if not isinstance(snap, dict):
        return None
    snap_id = id(snap)
    if snap_id in rebuilt_by_snap:
        return rebuilt_by_snap[snap_id]

    access_path = [
        AccessPoint(kind=k, key=key, state_id=sid)
        for k, key, sid in snap.get("access_path", ())
    ]
    state_index = state_analysis.create_state_and_add_space(
        status=status,
        stmt_id=stmt_id,
        source_symbol_id=snap.get("source_symbol_id", -1),
        source_state_id=snap.get("source_state_id", -1),
        value=snap.get("value", ""),
        data_type=snap.get("data_type", ""),
        state_type=snap.get("state_type", STATE_TYPE_KIND.REGULAR),
        access_path=access_path,
    )
    state_analysis.update_access_path_state_id(state_index)
    rebuilt_by_snap[snap_id] = state_index
    if status is not None and hasattr(status, "defined_states"):
        status.defined_states.add(state_index)

    rebuilt_state = frame.symbol_state_space[state_index]
    if isinstance(rebuilt_state, State):
        dt_ids = snap.get("data_type_ids")
        if dt_ids:
            rebuilt_state.data_type_ids = frozenset(dt_ids)
        rebuilt_state.tangping_flag = bool(snap.get("tangping_flag", False))
        for fname, child_snaps in snap.get("fields", {}).items():
            rebuilt_children = set()
            for child_snap in child_snaps:
                child_idx = _rebuild_state_from_snapshot(
                    child_snap, frame, state_analysis, status, stmt_id, rebuilt_by_snap
                )
                if child_idx is not None:
                    rebuilt_children.add(child_idx)
            if rebuilt_children:
                rebuilt_state.fields[fname] = rebuilt_children
        for elem_snap in snap.get("tangping_elements", ()):
            elem_idx = _rebuild_state_from_snapshot(
                elem_snap, frame, state_analysis, status, stmt_id, rebuilt_by_snap
            )
            if elem_idx is not None:
                rebuilt_state.tangping_elements.add(elem_idx)

    return state_index


def read_from_this_class(data: EventData):
    in_data = data.in_data
    frame: ComputeFrame = in_data.frame
    status = in_data.status
    receiver_states = in_data.receiver_states
    receiver_symbol: Symbol = in_data.receiver_symbol
    field_states = in_data.field_states
    defined_symbol = in_data.defined_symbol
    stmt_id = in_data.stmt_id
    state_analysis:StmtStates = in_data.state_analysis
    loader:Loader = frame.loader
    defined_states = in_data.defined_states
    app_return = er.config_event_unprocessed()
    resolver = state_analysis.resolver

    # Enabled exclusively in global_analysis this_field_read
    if not check_this_read(receiver_symbol,receiver_states,frame) or state_analysis.analysis_phase_id != 3:
        data.out_data.receiver_states = receiver_states
        app_return = er.config_continue_event_processing(app_return)
        return app_return

    result = set()
    space = frame.symbol_state_space
    entry_members = getattr(space, "_this_class_members", None)
    class_id = loader.convert_method_id_to_class_id(frame.method_id)
    if class_id is None or class_id <= 0:
        data.out_data.receiver_states = receiver_states
        return er.config_continue_event_processing(app_return)
    class_members = None
    rebuilt_by_snap = {}
    for each_field_state_index in field_states:
        each_field_state = space[each_field_state_index]
        if not isinstance(each_field_state, State):
            continue
        field_name = str(each_field_state.value)
        if len(field_name) == 0 or each_field_state.state_type == STATE_TYPE_KIND.ANYTHING:
            continue
        if entry_members is not None and (class_id, field_name) in entry_members:
            result.update(entry_members[(class_id, field_name)])
            continue
        read_fields = getattr(space, "_read_class_fields", None)
        if read_fields is None:
            read_fields = set()
            space._read_class_fields = read_fields
        read_fields.add((class_id, field_name))
        if class_members is None:
            class_members = loader.convert_class_id_to_members(class_id)
        if field_name in class_members:
            stored = class_members.get(field_name)
            if isinstance(stored, dict) and "__snapshots__" in stored:
                for snap in stored["__snapshots__"]:
                    rebuilt_idx = _rebuild_state_from_snapshot(
                        snap, frame, state_analysis, status, stmt_id, rebuilt_by_snap
                    )
                    if rebuilt_idx is not None:
                        result.add(rebuilt_idx)
            elif isinstance(stored, (set, list, tuple)):
                space_len = len(space)
                for idx in stored:
                    if isinstance(idx, int) and 0 <= idx < space_len and isinstance(space[idx], State):
                        result.add(idx)

    if not util.is_empty(result):
        defined_symbol.states.update(result)
        data.out_data.defined_states = result
        app_return = er.config_block_event_requester(app_return)
        return app_return

    data.out_data.receiver_states = receiver_states
    app_return = er.config_continue_event_processing(app_return)
    return app_return


def resolve_enclosing_class_member_method(data: EventData):
    """Reusable OOP fallback: resolve bare calls to enclosing class methods."""
    in_data = data.in_data
    if in_data.source_symbol_must_be_global or in_data.stmt_id <= 0:
        return er.config_event_unprocessed()
    loader: Loader = in_data.loader
    enclosing_mid = loader.convert_stmt_id_to_method_id(in_data.stmt_id)
    enclosing_cid = (
        loader.convert_method_id_to_class_id(enclosing_mid)
        if enclosing_mid and enclosing_mid > 0
        else -1
    )
    if not enclosing_cid or enclosing_cid <= 0:
        return er.config_event_unprocessed()
    symbol_name = in_data.symbol_name
    methods = loader.get_methods_in_class(enclosing_cid)
    if not methods:
        return er.config_event_unprocessed()
    cache = getattr(loader, "_enclosing_class_method_name_cache", None)
    if cache is None:
        cache = {}
        try:
            loader._enclosing_class_method_name_cache = cache
        except AttributeError:
            cache = None
    m = None
    if cache is not None:
        cache_entry = cache.get(enclosing_cid)
        methods_sig = (id(methods), len(methods))
        if cache_entry is not None and cache_entry[0] == methods_sig:
            by_name = cache_entry[1]
        else:
            by_name = {}
            for item in methods:
                by_name.setdefault(item.name, item)
            cache[enclosing_cid] = (methods_sig, by_name)
        m = by_name.get(symbol_name)
    else:
        for item in methods:
            if item.name == symbol_name:
                m = item
                break
    if m is not None:
        in_data.result = SourceSymbolScopeInfo(
            m.unit_id,
            m.stmt_id,
            loader.convert_stmt_id_to_scope_id(m.stmt_id),
        )
        data.out_data = in_data
        return er.EventHandlerReturnKind.SUCCESS | er.EventHandlerReturnKind.STOP_OTHER_EVENT_HANDLERS
    return er.config_event_unprocessed()
