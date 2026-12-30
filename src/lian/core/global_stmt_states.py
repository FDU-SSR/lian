#!/usr/bin/env python3

from lian.core.resolver import Resolver
from lian.core.stmt_states import StmtStates
from lian.util import util
from lian.config import config
from lian.util.loader import Loader
from lian.config.constants import (
    CALLEE_TYPE,
    LIAN_INTERNAL,
    STATE_TYPE_KIND,
)
from lian.common_structs import (
    CallSite,
    Argument,
    PathManager,
    StmtStatus,
    Symbol,
    State,
    ComputeFrame,
    P2ResultFlag,
    InterruptionData,
    SFGNode,
    SFGEdge,
    SFG_NODE_KIND,
    SFG_EDGE_KIND,
)

class GlobalStmtStates(StmtStates):
    def __init__(
        self, analysis_phase_id, event_manager, loader: Loader, resolver: Resolver, compute_frame: ComputeFrame,
        path_manager: PathManager, caller_unknown_callee_edge: dict, analyzed_method_list=None, complete_graph=None,
        entry_summary_instances=None, entry_last_summary=None, entry_context_memo=None,
        mutable_external_symbol_ids=None, callee_memo_safe_cache=None,
    ):
        super().__init__(
            analysis_phase_id=analysis_phase_id,
            event_manager=event_manager,
            loader=loader,
            resolver=resolver,
            compute_frame=compute_frame,
            call_graph=None,
            analyzed_method_list=analyzed_method_list,
            complete_graph=complete_graph,
        )
        self.path_manager = path_manager
        self.caller_unknown_callee_edge = caller_unknown_callee_edge
        self.entry_summary_instances = entry_summary_instances
        self.entry_last_summary = entry_last_summary
        self.entry_context_memo = entry_context_memo
        self.mutable_external_symbol_ids = mutable_external_symbol_ids if mutable_external_symbol_ids is not None else set()
        self.callee_memo_safe_cache = callee_memo_safe_cache if callee_memo_safe_cache is not None else {}

    def _is_callee_memo_safe(self, callee_id, _depth: int = 0, _visiting: set | None = None) -> bool:
        safe, _hit_cycle = self._check_callee_memo_safe(callee_id, _depth, _visiting)
        return safe

    def _check_callee_memo_safe(self, callee_id, depth: int = 0, visiting: set | None = None) -> tuple[bool, bool]:
        cached = self.callee_memo_safe_cache.get(callee_id)
        if cached is not None:
            return cached, False
        if visiting is not None and callee_id in visiting:
            return False, True
        if depth > 4:
            return False, False

        active = set() if visiting is None else visiting
        active.add(callee_id)
        hit_cycle = False
        safe = True
        try:
            get_du = getattr(self.loader, "get_method_def_use_summary", None)
            get_stmt = getattr(self.loader, "get_stmt_gir", None)
            get_stmt_ids = getattr(self.loader, "convert_method_id_to_stmt_ids", None)
            get_callees = getattr(self.loader, "get_method_internal_callees", None)
            is_mdecl = getattr(self.loader, "is_method_decl", None)
            if not (callable(get_du) and callable(get_stmt_ids) and callable(get_callees) and callable(is_mdecl)):
                safe = False
                return safe, hit_cycle

            callee_du = get_du(callee_id)
            if callee_du is not None:
                if callee_du.defined_external_symbol_ids:
                    safe = False
                elif callee_du.used_external_symbol_ids:
                    this_id = callee_du.this_symbol_id
                    mutable_ext = self.mutable_external_symbol_ids
                    for sid in callee_du.used_external_symbol_ids:
                        if sid == this_id:
                            continue
                        if sid < 0 or sid in mutable_ext or not callable(get_stmt):
                            safe = False
                            break
                        stmt = get_stmt(sid)
                        op = getattr(stmt, "operation", None) if stmt is not None else None
                        if op not in ("method_decl", "class_decl", "import_stmt", "from_import_stmt"):
                            safe = False
                            break
            if safe:
                stmt_ids = get_stmt_ids(callee_id) or ()
                if stmt_ids and not callable(get_stmt):
                    safe = False
                else:
                    for sid in stmt_ids:
                        stmt = get_stmt(sid)
                        op = getattr(stmt, "operation", None) if stmt is not None else None
                        if op in (
                            "field_write", "array_write", "record_write", "mem_write",
                            "array_insert", "array_append", "array_extend", "record_extend",
                            "slice_write", "del_stmt", "unset_stmt",
                        ):
                            safe = False
                            break
            if safe:
                try:
                    callees = get_callees(callee_id)
                except Exception:
                    callees = None
                if callees is None:
                    safe = False
                elif callees:
                    if depth >= 4:
                        safe = False
                    else:
                        for item in callees:
                            ctype = getattr(item, "callee_type", None)
                            target_id = getattr(item, "callee_symbol_id", -1)
                            if (
                                ctype != CALLEE_TYPE.DIRECT_CALLEE
                                or not isinstance(target_id, int)
                                or target_id <= 0
                                or not is_mdecl(target_id)
                            ):
                                safe = False
                                break
                            sub_safe, sub_cycle = self._check_callee_memo_safe(target_id, depth + 1, active)
                            hit_cycle |= sub_cycle
                            if not sub_safe:
                                safe = False
                                break
        finally:
            active.discard(callee_id)
        if not hit_cycle:
            self.callee_memo_safe_cache[callee_id] = safe
        return safe, hit_cycle

    def _is_callable_state_index(self, idx):
        if not hasattr(idx, "__index__") or isinstance(idx, bool):
            return False
        i = int(idx)
        space = self.frame.symbol_state_space
        if i < 0 or i >= len(space):
            return False
        state = space[i]
        return isinstance(state, State) and self.is_state_a_method_decl(state)

    def _contains_callable_arg(self, obj):
        if isinstance(obj, Argument):
            if self._is_callable_state_index(obj.index_in_space):
                return True
            if obj.states:
                return any(self._is_callable_state_index(s) for s in obj.states)
            return False
        if isinstance(obj, (list, tuple, set, frozenset)):
            return any(self._contains_callable_arg(item) for item in obj)
        return False

    def _summarize_state_sig(self, idx, _depth=0, _visited=None, _memo=None):
        if not hasattr(idx, "__index__") or isinstance(idx, bool):
            return None
        i = int(idx)
        space = self.frame.symbol_state_space
        if i < 0 or i >= len(space):
            return (i,)
        visited = set() if _visited is None else _visited

        def _walk(cur_i, depth):
            if _memo is not None:
                memo_key = (cur_i, depth)
                cached = _memo.get(memo_key)
                if cached is not None:
                    return cached, False
            if cur_i < 0 or cur_i >= len(space):
                return (cur_i,), False
            st = space[cur_i]
            if not isinstance(st, State):
                return ("nonstate", cur_i), False
            val = st.value
            try:
                hash(val)
            except TypeError:
                val = repr(val)
            base = (
                st.state_id,
                st.state_type,
                st.data_type,
                val,
                len(st.fields),
                len(st.array),
                bool(st.tangping_flag),
            )
            if depth >= 4:
                deep_sig = (*base, "truncated", cur_i)
                if _memo is not None:
                    _memo[(cur_i, depth)] = deep_sig
                return deep_sig, False
            if cur_i in visited:
                return base, True
            visited.add(cur_i)
            hit_cycle = False
            try:
                if st.fields:
                    f_items = []
                    for k, v in st.fields.items():
                        sub = []
                        for ci in v:
                            if not hasattr(ci, "__index__") or isinstance(ci, bool):
                                sub.append(None)
                            else:
                                csig, cyc = _walk(int(ci), depth + 1)
                                hit_cycle |= cyc
                                sub.append(csig)
                        f_items.append((str(k), frozenset(sub)))
                    f_items.sort()
                    fields_sig = tuple(f_items)
                else:
                    fields_sig = ()
                if st.array:
                    a_items = []
                    for slot in st.array:
                        sub = []
                        for ci in slot:
                            if not hasattr(ci, "__index__") or isinstance(ci, bool):
                                sub.append(None)
                            else:
                                csig, cyc = _walk(int(ci), depth + 1)
                                hit_cycle |= cyc
                                sub.append(csig)
                        a_items.append(frozenset(sub))
                    array_sig = tuple(a_items)
                else:
                    array_sig = ()
                if st.tangping_elements:
                    sub = []
                    for ci in st.tangping_elements:
                        if not hasattr(ci, "__index__") or isinstance(ci, bool):
                            sub.append(None)
                        else:
                            csig, cyc = _walk(int(ci), depth + 1)
                            hit_cycle |= cyc
                            sub.append(csig)
                    tp_sig = frozenset(sub)
                else:
                    tp_sig = ()
                res = base + (fields_sig, array_sig, tp_sig)
                if _memo is not None and not hit_cycle:
                    _memo[(cur_i, depth)] = res
                return res, hit_cycle
            finally:
                visited.discard(cur_i)

        sig, _ = _walk(i, _depth)
        return sig

    def _summarize_arg_sig(self, arg, _memo=None):
        if not isinstance(arg, Argument):
            return None
        sigs = set()
        if arg.states:
            for s in arg.states:
                sig = self._summarize_state_sig(s, _memo=_memo)
                if sig is not None:
                    sigs.add(sig)
        elif arg.index_in_space >= 0:
            sig = self._summarize_state_sig(arg.index_in_space, _memo=_memo)
            if sig is not None:
                sigs.add(sig)
        return frozenset(sigs) if sigs else (arg.state_id, arg.index_in_space)

    def _build_call_input_signature(self, callee_id, args, this_state_set):
        sig_memo = {}
        pos_sig = tuple(
            frozenset(self._summarize_arg_sig(a, _memo=sig_memo) for a in arg_set)
            for arg_set in (getattr(args, "positional_args", None) or ())
        )
        named = getattr(args, "named_args", None)
        named_sig = (
            tuple(
                sorted(
                    ((k, frozenset(self._summarize_arg_sig(a, _memo=sig_memo) for a in v))
                    for k, v in named.items()),
                    key=lambda kv: (type(kv[0]).__name__, str(kv[0])),
                )
            )
            if isinstance(named, dict) and named
            else ()
        )
        this_sig = frozenset(self._summarize_state_sig(i, _memo=sig_memo) for i in (this_state_set or ()))
        return (callee_id, pos_sig, named_sig, this_sig)

    def _has_callable_argument(self, args):
        if args is None:
            return False
        if self._contains_callable_arg(getattr(args, "positional_args", None)):
            return True
        named = getattr(args, "named_args", None)
        if isinstance(named, dict):
            return any(self._contains_callable_arg(v) for v in named.values())
        return False

    def compute_target_method_states(
        self, stmt_id, stmt, status, in_states,
        callee_method_ids, target_symbol, args,
        this_state_set = set(), new_object_flag = False
    ):
        callee_ids_to_be_analyzed = []
        caller_id = self.frame.method_id
        if config.DEBUG_FLAG and args is not None:
            util.debug(f"positional_args of stmt <{stmt_id}>: {args.positional_args}")
            util.debug(f"named_args of stmt <{stmt_id}>: {args.named_args}")
            util.debug(f"callee_method_ids: {callee_method_ids}")

        parameter_mapping_list = []
        reused_summaries = {}

        if len(callee_method_ids) == 0:
            callee_name = self.resolver.recover_callee_name(stmt, status, self.frame.symbol_state_space)
            unknown_callee_set = self.caller_unknown_callee_edge.get(str(caller_id), set())
            unknown_callee_set.add((str(stmt_id), callee_name))
            self.caller_unknown_callee_edge[str(caller_id)] = unknown_callee_set

        has_callable_arg = self._has_callable_argument(args)
        for each_callee_id in callee_method_ids:
            new_call_site = CallSite(caller_id, stmt_id, each_callee_id)
            callee_path = self.frame.call_path.add_callsite(new_call_site)

            # 精度取舍: 上下文预算（仅 --enable-context-budget 开启，且对含回调实参的调用豁免）。
            total_analyzed = self.frame.context_analyze_counter.get(("__total__",), 0)
            budget_exceeded = (
                config.ENABLE_CONTEXT_BUDGET
                and not has_callable_arg
                and (
                    self.frame.context_analyze_counter.get(each_callee_id, 0) >= config.MAX_METHOD_CONTEXT
                    or total_analyzed >= config.MAX_TOTAL_CONTEXT
                )
            )

            if(
                self.path_manager.path_exists(callee_path) or
                callee_path.count_cycles() > 1 or
                self.frame.frame_stack.has_method_id(each_callee_id) or
                self.frame.content_already_analyzed.get(new_call_site, False) or
                self.frame.call_site_analyze_counter.get(new_call_site, 0) > config.MAX_ANALYSIS_ROUND_FOR_CALL_SITE
            ):
                continue
            self.frame.call_site_analyze_counter[new_call_site] = self.frame.call_site_analyze_counter.get(new_call_site, 0) + 1
            if budget_exceeded:
                # 预算拦截: 标记为已处理, 仅复用同入口最近摘要，禁止回落读取跨入口历史缓存。
                self.frame.content_already_analyzed[new_call_site] = True
                cached = self.entry_last_summary.get(each_callee_id) if self.entry_last_summary is not None else None
                if cached is not None:
                    self._register_reused_summary(
                        args, each_callee_id, new_call_site, cached, None, stmt_id, reused_summaries
                    )
                continue

            memo_sig = None
            memo_safe = (
                self.entry_context_memo is not None
                and not has_callable_arg
                and self._is_callee_memo_safe(each_callee_id)
            )
            if memo_safe:
                memo_sig = self._build_call_input_signature(each_callee_id, args, this_state_set)
                memo_hit = self.entry_context_memo.get(memo_sig) if memo_sig is not None else None
                if memo_hit is not None:
                    cached_summary, cached_param_nodes = memo_hit
                    self.frame.content_already_analyzed[new_call_site] = True
                    self._register_reused_summary(
                        args, each_callee_id, new_call_site, cached_summary, cached_param_nodes, stmt_id, reused_summaries
                    )
                    continue

            self.frame.context_analyze_counter[each_callee_id] = self.frame.context_analyze_counter.get(each_callee_id, 0) + 1
            self.frame.context_analyze_counter[("__total__",)] = total_analyzed + 1

            if memo_sig is not None:
                pending_sigs = getattr(self.frame, "_pending_callee_sigs", None)
                if pending_sigs is None:
                    pending_sigs = self.frame._pending_callee_sigs = {}
                pending_sigs[new_call_site] = memo_sig

            callee_ids_to_be_analyzed.append(each_callee_id)
            # prepare callee parameters
            # 可能第二阶段没有这个caller->callee，因此该call的parameter_list可能是空的，在这个阶段还是需要生成一遍parameter_list
            parameters = self.prepare_parameters(each_callee_id)
            if config.DEBUG_FLAG:
                util.debug(f"parameters of callee <{each_callee_id}>: {parameters}")
            # current_parameter_mapping_list = self.loader.load_parameter_mapping(new_call_site)
            # if util.is_empty(current_parameter_mapping_list):
            current_parameter_mapping_list = []
            self.map_arguments(args, parameters, current_parameter_mapping_list, new_call_site)
            parameter_mapping_list.extend(current_parameter_mapping_list)

        classes_of_method = []
        for index in this_state_set:
            instance_state = self.frame.symbol_state_space[index]
            if isinstance(instance_state, State) and self.is_state_a_class_decl(instance_state):
                classes_of_method.append(instance_state.value)

        if len(callee_ids_to_be_analyzed) != 0:
            this_class_ids = []
            if status.used_symbols:
                name_symbol_index = status.used_symbols[0]
                name_symbol = self.frame.symbol_state_space[name_symbol_index]
                if isinstance(name_symbol, Symbol):
                    for name_state_index in name_symbol.states:
                        name_state = self.frame.symbol_state_space[name_state_index]
                        if isinstance(name_state, State) and self.is_state_a_class_decl(name_state):
                            this_class_ids.append(name_state.value)

            return P2ResultFlag(
                # states_changed = True,
                # defuse_changed = defuse_changed,
                interruption_flag = True,
                interruption_data = InterruptionData(
                    caller_id = self.frame.method_id,
                    call_stmt_id = stmt_id,
                    callee_ids = callee_ids_to_be_analyzed,
                    args_list = parameter_mapping_list,
                    classes_of_method = classes_of_method,
                    this_class_ids = this_class_ids,
                    this_state_set = set(this_state_set),
                ),
            )

        for each_callee_id in callee_method_ids:
            new_call_site = CallSite(caller_id, stmt_id, each_callee_id)
            self.frame.call_site_analyze_counter[new_call_site] = self.frame.call_site_analyze_counter.get(new_call_site, 0) + 1
            if caller_id != each_callee_id:
                new_path = self.frame.call_path.add_callsite(new_call_site)
                self.path_manager.add_path(new_path)
            # prepare callee summary instance and compact space
            callee_summary = reused_summaries.get(new_call_site)
            if callee_summary is None:
                if self.entry_summary_instances is not None:
                    callee_summary = self.entry_summary_instances.get(new_call_site.hash())
                else:
                    callee_summary = self.loader.get_method_summary_instance(new_call_site.hash())
            if callee_summary:
                callee_summary = callee_summary.copy()
                self.apply_callee_semantic_summary(
                    stmt_id, stmt, each_callee_id, args, callee_summary,
                    self.frame.symbol_state_space, this_state_set, new_object_flag
                )

        return P2ResultFlag()

    def parameter_decl_stmt_state(self, stmt_id, stmt, status: StmtStatus, in_states):
        parameter_name_symbol = self.frame.symbol_state_space[status.defined_symbol]
        if isinstance(parameter_name_symbol, Symbol) and self.frame.params_list:
            symbol_id = parameter_name_symbol.symbol_id
            parameter_name_symbol.states = set()
            for each_pair in self.frame.params_list:
                if each_pair.parameter_symbol_id == symbol_id and each_pair.arg_index_in_space >= 0:
                    parameter_state_index = each_pair.arg_index_in_space
                    # self.update_access_path_state_id(parameter_state_index)
                    parameter_name_symbol.states.add(parameter_state_index)
                    status.defined_states.add(parameter_state_index)
                    self.add_arg_to_param_edge(each_pair, status, parameter_name_symbol)

            if len(status.used_symbols) > 0:
                default_value_index = status.used_symbols[0]
                default_value = self.frame.symbol_state_space[default_value_index]
                if isinstance(default_value, Symbol):
                    value_state_indexes = self.read_used_states(default_value_index, in_states)
                    for default_value_state_index in value_state_indexes:
                        # self.tag_key_state_flag(stmt_id, default_value.symbol_id, default_value_state_index)
                        util.add_to_dict_with_default_set(
                            self.frame.method_summary_template.used_external_symbols,
                            default_value.symbol_id,
                            [default_value_state_index]
                        )

                else:
                    parameter_name_symbol.states.add(default_value_index)
        return P2ResultFlag()

    def is_used_in_call_stmt(self, sfg_node):
        for child in self.sfg.graph.successors(sfg_node):
            if child.node_type == SFG_NODE_KIND.STMT:
                op = child.name
                if not op:
                    stmt = self.loader.get_stmt_gir(child.def_stmt_id)
                    op = stmt.operation if stmt else ""
                if op in ("call_stmt", "object_call_stmt"):
                    return True
        return False

    def _register_reused_summary(
        self, args, callee_id, call_site, cached_summary, cached_param_nodes, stmt_id, reused_summaries
    ):
        parameters = self.prepare_parameters(callee_id)
        current_mapping = []
        self.map_arguments(args, parameters, current_mapping, call_site)
        reused_summaries[call_site] = cached_summary
        if self.entry_summary_instances is not None:
            self.entry_summary_instances[call_site.hash()] = cached_summary
        if self.sfg and cached_param_nodes:
            for pair in current_mapping:
                if pair.arg_index_in_space >= 0:
                    param_node = cached_param_nodes.get(pair.parameter_symbol_id)
                    if param_node is not None:
                        self._link_arg_parent_nodes_to_param_node(
                            pair.arg_index_in_space, param_node, param_node.def_stmt_id
                        )

    def _link_arg_parent_nodes_to_param_node(self, arg_index_in_space, param_sfg_node, edge_stmt_id):
        if not self.sfg:
            return
        for node in self.sfg.state_index_to_nodes.get(arg_index_in_space, ()):
            if self.node_is_state(node) and node.index == arg_index_in_space:
                # `node` 是参数对应的 STATE 节点；它的直接前驱通常是 SYMBOL。
                # 但在某些建图路径下，可能出现 STATE -> STATE 的链路（如 inclusion/copy），
                # 导致直接前驱里包含 STATE 节点。此时需要把这些 STATE 的父 SYMBOL 也纳入候选，
                # 以便找到真正“在 call_stmt/object_call_stmt 中被使用”的变量节点。
                all_parent_nodes = set(self.sfg.graph.predecessors(node))
                for parent in list(all_parent_nodes):
                    if getattr(parent, "node_type", None) != SFG_NODE_KIND.STATE:
                        continue
                    for pp in self.sfg.graph.predecessors(parent):
                        if getattr(pp, "node_type", None) == SFG_NODE_KIND.SYMBOL:
                            all_parent_nodes.add(pp)

                for parent_node in all_parent_nodes:
                    if not self.is_used_in_call_stmt(parent_node):
                        continue
                    self.sfg.add_edge(
                        parent_node,
                        param_sfg_node,
                        SFGEdge(
                            edge_type=SFG_EDGE_KIND.SYMBOL_FLOW,
                            stmt_id=edge_stmt_id,
                        ),
                    )
                    break

    def add_arg_to_param_edge(self, each_pair, status, parameter_name_symbol):
        param_sfg_node = SFGNode(
            node_type=SFG_NODE_KIND.SYMBOL,
            def_stmt_id=parameter_name_symbol.stmt_id,
            index=status.defined_symbol,
            node_id=parameter_name_symbol.symbol_id,
            name=parameter_name_symbol.name,
            context=self.frame.get_context(),
        )
        param_nodes = getattr(self.frame, "_param_sfg_nodes", None)
        if param_nodes is None:
            param_nodes = self.frame._param_sfg_nodes = {}
        param_nodes[parameter_name_symbol.symbol_id] = param_sfg_node
        self._link_arg_parent_nodes_to_param_node(
            each_pair.arg_index_in_space, param_sfg_node, parameter_name_symbol.stmt_id
        )
