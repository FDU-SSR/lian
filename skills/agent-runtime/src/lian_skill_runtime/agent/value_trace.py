"""Resolve a defined Python value against Lian's saved P3 state-flow graphs.

Also provides the source-snapshot fingerprint shared by the CLI and the MCP server.
"""
from collections import defaultdict, deque
from functools import lru_cache
import hashlib
import json
import math
import os
import time
from pathlib import Path

from lian_skill_runtime.agent.languages import scan_files

_STAT_HASH_CACHE: dict[str, tuple[int, int, str]] = {}
_STAT_HASH_CACHE_MAX = 50000
_RACY_WINDOW_NS = 1_000_000_000


def collect_file_stats(path, extensions, *, include=None, respect_gitignore=True):
    """Return {rel_path: [mtime_ns, size]} when all files are older than the racy window, else None."""
    root = Path(path).resolve(strict=True)
    files = scan_files(root, extensions, include=include, respect_gitignore=respect_gitignore)
    now_ns = time.time_ns()
    stats = {}
    for file in sorted(files):
        st = file.stat()
        if now_ns - st.st_mtime_ns <= _RACY_WINDOW_NS:
            return None
        name = file.name if file == root else file.relative_to(root).as_posix()
        stats[name] = [st.st_mtime_ns, st.st_size]
    return stats


def project_snapshot(path, extensions, *, include=None, respect_gitignore=True):
    """Fingerprint the files Lian scans, including new or removed source files."""
    root = Path(path).resolve(strict=True)
    files = scan_files(root, extensions, include=include, respect_gitignore=respect_gitignore)
    now_ns = time.time_ns()
    snapshot = hashlib.sha256()
    for file in sorted(files):
        st = file.stat()
        cache_key = str(file)
        cached = _STAT_HASH_CACHE.get(cache_key)
        if (
            cached is not None
            and cached[0] == st.st_mtime_ns
            and cached[1] == st.st_size
            and now_ns - st.st_mtime_ns > _RACY_WINDOW_NS
        ):
            file_digest = cached[2]
        else:
            contents = hashlib.sha256()
            with file.open("rb") as stream:
                for chunk in iter(lambda: stream.read(128 * 1024), b""):
                    contents.update(chunk)
            file_digest = contents.hexdigest()
            if now_ns - st.st_mtime_ns > _RACY_WINDOW_NS:
                if len(_STAT_HASH_CACHE) >= _STAT_HASH_CACHE_MAX:
                    _STAT_HASH_CACHE.clear()
                _STAT_HASH_CACHE[cache_key] = (st.st_mtime_ns, st.st_size, file_digest)
        name = file.name if file == root else file.relative_to(root).as_posix()
        snapshot.update(json.dumps([name, file_digest]).encode("utf-8"))
    return snapshot.hexdigest()


def evidence_locations(loader, root):
    root = Path(root)
    if root.is_file():
        root = root.parent

    @lru_cache(maxsize=None)
    def unit_file(unit):
        info = loader.convert_module_id_to_module_info(unit)
        return Path(info.original_path).resolve() if info is not None else None

    @lru_cache(maxsize=None)
    def location(stmt_id):
        if stmt_id <= 0:
            return None
        statement = loader.get_stmt_gir(stmt_id)
        row = getattr(statement, "start_row", None)
        if row is None or not math.isfinite(row) or row < 0:
            return None
        file = unit_file(loader.convert_stmt_id_to_unit_id(stmt_id))
        if file is None:
            return None
        return {
            "file": os.path.relpath(file, root).replace(os.sep, "/"),
            "line": int(row) + 1,
            "operation": statement.operation,
        }

    return location


def node_order(node):
    return node.def_stmt_id, node.context_id, node.node_id, node.index


def matches(location, endpoint):
    return location is not None and location["file"] == endpoint["file"] and location["line"] == endpoint["line"]


def _match_use_nodes(symbols, use_edges, use, location):
    """Match read/use sites, falling back to any matching DEF symbol node on the anchor line."""
    use_nodes = set()
    use_stmt_ids = defaultdict(list)
    for start, stmt_id in use_edges:
        if start.name == use["symbol"] and matches(location(stmt_id), use):
            use_nodes.add(start)
            use_stmt_ids[start].append(stmt_id)
    if not use_nodes:
        for node in symbols:
            if node.name != use["symbol"]:
                continue
            pos = location(node.def_stmt_id)
            if pos and matches(pos, use):
                use_nodes.add(node)
    return use_nodes, use_stmt_ids


def _forward_bfs(source_nodes, outgoing, up_edges, down_edges):
    """Two-state BFS that prevents traversing down into sibling fields after walking up to a container."""
    parents = {}
    queue = deque()
    for node in sorted(source_nodes, key=node_order):
        state = (node, True)
        if state not in parents:
            parents[state] = (None, ())
            queue.append(state)
    while queue:
        current, is_full = queue.popleft()
        for neighbor, stmts in sorted(outgoing[current].items(), key=lambda kv: node_order(kv[0])):
            nxt_state = (neighbor, is_full)
            if nxt_state not in parents:
                parents[nxt_state] = ((current, is_full), stmts)
                queue.append(nxt_state)
        if is_full:
            for neighbor, stmts in sorted(down_edges[current].items(), key=lambda kv: node_order(kv[0])):
                nxt_state = (neighbor, True)
                if nxt_state not in parents:
                    parents[nxt_state] = ((current, is_full), stmts)
                    queue.append(nxt_state)
        for neighbor, stmts in sorted(up_edges[current].items(), key=lambda kv: node_order(kv[0])):
            nxt_state = (neighbor, False)
            if nxt_state not in parents:
                parents[nxt_state] = ((current, is_full), stmts)
                queue.append(nxt_state)
    return parents


def _pick_reached_state(node, parents):
    if (node, True) in parents:
        return (node, True)
    if (node, False) in parents:
        return (node, False)
    return None


def _reconstruct_forward_stmts(state, parents, trailing_ids=()):
    steps = []
    cur = state
    while parents[cur][0] is not None:
        prev, edge_stmts = parents[cur]
        steps.extend(reversed(edge_stmts))
        cur = prev
    return [cur[0].def_stmt_id, *reversed(steps), *trailing_ids]


def trace_entry(graph, source, use, location, call_sites):
    symbols, outgoing, up_edges, down_edges, use_edges = _build_symbol_maps(graph, location, call_sites)
    source_nodes = [
        node for node in symbols
        if node.name == source["symbol"] and matches(location(node.def_stmt_id), source)
    ]
    use_nodes, _ = _match_use_nodes(symbols, use_edges, use, location)
    parents = _forward_bfs(source_nodes, outgoing, up_edges, down_edges)

    paths = []
    for target in sorted(use_nodes, key=node_order):
        reached = _pick_reached_state(target, parents)
        if reached is not None:
            paths.append(_reconstruct_forward_stmts(reached, parents))
    return bool(source_nodes), use_nodes, paths


def trace_graphs(loader, root, source, use):
    """Return observed paths and use-site definitions, keeping missing evidence explicit."""
    location = evidence_locations(loader, root)
    call_sites = {site.call_stmt_id for path in loader.get_call_paths_p3() for site in path}
    found_source = False
    definitions = set()
    paths = []
    seen_paths = set()
    for entry in sorted(loader.get_entry_points()):
        graph = loader.get_global_sfg_by_entry_point(entry)
        if not graph:
            continue
        has_source, use_nodes, entry_paths = trace_entry(graph, source, use, location, call_sites)
        found_source |= has_source
        definitions.update(node.def_stmt_id for node in use_nodes if node.def_stmt_id > 0)
        for path in entry_paths:
            steps = []
            for statement in path:
                position = location(statement)
                if position and (not steps or steps[-1] != position):
                    steps.append(position)
            key = tuple((step["file"], step["line"], step["operation"]) for step in steps)
            if key not in seen_paths:
                paths.append(steps)
                seen_paths.add(key)

    if paths:
        status = "observed"
    elif found_source and definitions:
        status = "no_path_observed"
    else:
        status = "insufficient_evidence"
    return {
        "status": status,
        "source_found": found_source,
        "source": source,
        "use": use,
        "paths": paths[:12],
        "paths_omitted": max(0, len(paths) - 12),
        "reaching_definitions": [position for stmt in sorted(definitions) if (position := location(stmt))],
    }


CONTAINER_WRITE_OPS = {
    "field_write", "array_write", "record_write",
    "array_append", "array_extend", "array_insert", "record_extend",
}
CONTAINER_READ_OPS = {"field_read", "array_read", "slice_read"}
EXPR_PROPAGATION_OPS = {"assign_stmt", "type_cast_stmt", "await_stmt", "forin_stmt", "new_object", "new_array", "new_record"} | CONTAINER_WRITE_OPS | CONTAINER_READ_OPS


def _build_symbol_maps(graph, location, call_sites):
    """Shared symbol-level edges (forward propagation) and statement reads."""
    from lian.config.constants import SFG_EDGE_KIND as edge_kind, SFG_NODE_KIND as node_kind
    symbols = []
    symbols_by_site = defaultdict(list)
    states = defaultdict(set)
    state_to_symbols = defaultdict(list)
    state_children = defaultdict(set)
    state_parents = defaultdict(set)
    returned = defaultdict(set)
    outgoing = defaultdict(dict)
    up_edges = defaultdict(dict)
    down_edges = defaultdict(dict)
    use_edges = []
    stmt_defined = defaultdict(list)
    stmt_used = defaultdict(list)
    ext_call_used = defaultdict(list)
    for node in graph.nodes():
        if node.node_type == node_kind.SYMBOL:
            symbols.append(node)
            symbols_by_site[node.def_stmt_id].append(node)
    for start, end, edge in graph.edges(data="weight"):
        if edge is None:
            continue
        if (start.node_type == node_kind.STMT and end.node_type == node_kind.SYMBOL
                and edge.edge_type == edge_kind.SYMBOL_IS_DEFINED):
            stmt_defined[(start.def_stmt_id, start.context_id)].append(end)
            continue
        if (start.node_type == node_kind.STATE and end.node_type == node_kind.STATE
                and edge.edge_type in (edge_kind.STATE_INCLUSION, edge_kind.INDIRECT_STATE_INCLUSION)):
            state_children[start.node_id].add(end.node_id)
            state_parents[end.node_id].add(start.node_id)
            continue
        if start.node_type != node_kind.SYMBOL:
            continue
        if end.node_type == node_kind.SYMBOL and edge.edge_type in (
            edge_kind.SYMBOL_FLOW, edge_kind.INDIRECT_SYMBOL_FLOW, edge_kind.CALL_RETURN,
        ):
            statements = (edge.stmt_id, end.def_stmt_id)
            if (edge.stmt_id == end.def_stmt_id and start.context_id != end.context_id
                    and end.context_id in call_sites):
                statements = (end.context_id, *statements)
            outgoing[start][end] = statements
        elif end.node_type == node_kind.STATE and edge.edge_type == edge_kind.SYMBOL_STATE:
            states[start].add(end.node_id)
            state_to_symbols[end.node_id].append(start)
        elif end.node_type == node_kind.STMT and edge.edge_type == edge_kind.SYMBOL_IS_USED:
            use_edges.append((start, end.def_stmt_id))
            use_location = location(end.def_stmt_id)
            if use_location:
                op = use_location["operation"]
                if op == "return_stmt":
                    returned[end.context_id].add((start, end.def_stmt_id))
                elif op in EXPR_PROPAGATION_OPS:
                    stmt_used[(end.def_stmt_id, end.context_id)].append((start, op, getattr(edge, "pos", -1)))
                elif op == "call_stmt" and end.def_stmt_id not in call_sites:
                    if getattr(edge, "pos", -1) != 0:
                        ext_call_used[(end.def_stmt_id, end.context_id)].append(start)
                elif op == "object_call_stmt" and end.def_stmt_id not in call_sites:
                    ext_call_used[(end.def_stmt_id, end.context_id)].append(start)
    for (stmt_id, ctx_id), used_items in stmt_used.items():
        for src_sym, op, pos in used_items:
            for dst_sym in stmt_defined.get((stmt_id, ctx_id), ()):
                if src_sym == dst_sym:
                    continue
                edge_stmts = (stmt_id, dst_sym.def_stmt_id)
                if op in CONTAINER_WRITE_OPS:
                    if pos == 0:
                        outgoing[src_sym].setdefault(dst_sym, edge_stmts)
                    else:
                        up_edges[src_sym].setdefault(dst_sym, edge_stmts)
                elif op in CONTAINER_READ_OPS:
                    down_edges[src_sym].setdefault(dst_sym, edge_stmts)
                else:
                    outgoing[src_sym].setdefault(dst_sym, edge_stmts)
    for (stmt_id, ctx_id), used_syms in ext_call_used.items():
        for src_sym in used_syms:
            for dst_sym in stmt_defined.get((stmt_id, ctx_id), ()):
                if src_sym != dst_sym and dst_sym not in outgoing[src_sym]:
                    outgoing[src_sym][dst_sym] = (stmt_id, dst_sym.def_stmt_id)
    for call_id in call_sites:
        for returned_symbol, return_id in returned.get(call_id, ()):
            for result in symbols_by_site[call_id]:
                if result.context_id != call_id and states[returned_symbol] & states[result]:
                    outgoing[returned_symbol][result] = (return_id, call_id)

    def _walk_hops(start_id, adj, max_hops=2):
        found = set()
        frontier = {start_id}
        seen = {start_id}
        for _ in range(max_hops):
            nxt = set()
            for cur in frontier:
                for nb in adj.get(cur, ()):
                    if nb not in seen:
                        seen.add(nb)
                        found.add(nb)
                        nxt.add(nb)
            if not nxt:
                break
            frontier = nxt
        return found

    by_sym_id = defaultdict(list)
    for sym in symbols:
        if sym.node_id > 0:
            by_sym_id[(sym.node_id, sym.context_id, sym.name)].append(sym)
    for family in by_sym_id.values():
        if len(family) < 2:
            continue
        family.sort(key=lambda s: s.def_stmt_id)
        for i, sym in enumerate(family):
            sym_loc = location(sym.def_stmt_id)
            if not sym_loc:
                continue
            for other in family[i + 1:]:
                if other.def_stmt_id <= sym.def_stmt_id:
                    continue
                other_loc = location(other.def_stmt_id)
                if (
                    other_loc
                    and other_loc["operation"] == "variable_decl"
                    and other_loc["file"] == sym_loc["file"]
                    and other_loc["line"] == sym_loc["line"]
                    and other not in outgoing[sym]
                ):
                    outgoing[sym][other] = (sym.def_stmt_id, other.def_stmt_id)

    for sym in symbols:
        sym_states = states.get(sym)
        if not sym_states:
            continue
        for st_id in sym_states:
            for other in state_to_symbols.get(st_id, ()):
                if other != sym and (other.def_stmt_id > sym.def_stmt_id or other.context_id != sym.context_id):
                    if other not in outgoing[sym]:
                        outgoing[sym][other] = (sym.def_stmt_id, other.def_stmt_id)
            for p_id in _walk_hops(st_id, state_parents):
                for p_sym in state_to_symbols.get(p_id, ()):
                    if p_sym != sym and (p_sym.def_stmt_id >= sym.def_stmt_id or p_sym.context_id != sym.context_id):
                        if p_sym not in outgoing[sym] and p_sym not in up_edges[sym]:
                            up_edges[sym][p_sym] = (sym.def_stmt_id, p_sym.def_stmt_id)
            for c_id in _walk_hops(st_id, state_children):
                for c_sym in state_to_symbols.get(c_id, ()):
                    if c_sym != sym and (c_sym.def_stmt_id > sym.def_stmt_id or c_sym.context_id != sym.context_id):
                        if c_sym not in outgoing[sym] and c_sym not in down_edges[sym]:
                            down_edges[sym][c_sym] = (sym.def_stmt_id, c_sym.def_stmt_id)
    return symbols, outgoing, up_edges, down_edges, use_edges


def _forward_entry_from_maps(symbols, outgoing, up_edges, down_edges, use_edges, source, location):
    source_nodes = [node for node in symbols
                    if node.name == source["symbol"] and matches(location(node.def_stmt_id), source)]
    anchor_use_stmts = set()
    if not source_nodes:
        for start, stmt_id in use_edges:
            if start.name == source["symbol"] and matches(location(stmt_id), source):
                source_nodes.append(start)
                anchor_use_stmts.add(stmt_id)
    parents = _forward_bfs(source_nodes, outgoing, up_edges, down_edges)
    uses = []
    paths = []
    seen_uses = set()
    seen_paths = set()
    for start, stmt_id in use_edges:
        if stmt_id in anchor_use_stmts:
            continue
        reached = _pick_reached_state(start, parents)
        if reached is None:
            continue
        if str(start.name).startswith("%"):
            continue
        position = location(stmt_id)
        if not position:
            continue
        key = (position["file"], position["line"], start.name, position["operation"])
        if key not in seen_uses:
            seen_uses.add(key)
            uses.append({"file": position["file"], "line": position["line"],
                         "symbol": start.name, "operation": position["operation"]})
        raw_ids = _reconstruct_forward_stmts(reached, parents, trailing_ids=(stmt_id,))
        steps = []
        for sid in raw_ids:
            pos = location(sid)
            if pos and (not steps or steps[-1] != pos):
                steps.append(pos)
        path_key = tuple((s["file"], s["line"], s["operation"]) for s in steps)
        if path_key not in seen_paths:
            seen_paths.add(path_key)
            paths.append(steps)
    return bool(source_nodes), uses, paths


def forward_entry(graph, source, location, call_sites):
    """All read sites reachable from a source definition (or use fallback) inside one entry graph."""
    symbols, outgoing, up_edges, down_edges, use_edges = _build_symbol_maps(graph, location, call_sites)
    return _forward_entry_from_maps(symbols, outgoing, up_edges, down_edges, use_edges, source, location)


def _backward_entry_from_maps(symbols, outgoing, up_edges, down_edges, use_edges, use, location):
    use_nodes, use_stmt_ids = _match_use_nodes(symbols, use_edges, use, location)
    rev_out = defaultdict(list)
    rev_up = defaultdict(list)
    rev_down = defaultdict(list)
    for start, targets in outgoing.items():
        for end, stmts in targets.items():
            rev_out[end].append((start, stmts))
    for start, targets in up_edges.items():
        for end, stmts in targets.items():
            rev_up[end].append((start, stmts))
    for start, targets in down_edges.items():
        for end, stmts in targets.items():
            rev_down[end].append((start, stmts))

    visited = {}
    queue = deque()
    for node in sorted(use_nodes, key=node_order):
        state = (node, False)
        if state not in visited:
            visited[state] = (None, ())
            queue.append(state)
    while queue:
        current, came_from_down = queue.popleft()
        for prev, stmts in sorted(rev_out[current], key=lambda kv: node_order(kv[0])):
            prev_state = (prev, came_from_down)
            if prev_state not in visited:
                visited[prev_state] = ((current, came_from_down), stmts)
                queue.append(prev_state)
        for prev, stmts in sorted(rev_down[current], key=lambda kv: node_order(kv[0])):
            prev_state = (prev, True)
            if prev_state not in visited:
                visited[prev_state] = ((current, came_from_down), stmts)
                queue.append(prev_state)
        if not came_from_down:
            for prev, stmts in sorted(rev_up[current], key=lambda kv: node_order(kv[0])):
                prev_state = (prev, False)
                if prev_state not in visited:
                    visited[prev_state] = ((current, came_from_down), stmts)
                    queue.append(prev_state)

    visited_nodes = {state[0] for state in visited}
    sources = []
    seen_sources = set()
    paths = []
    seen_paths = set()
    for node in sorted(visited_nodes, key=node_order):
        if str(node.name).startswith("%"):
            continue
        # Do not echo a DEF/parameter anchor back as its own upstream source when it had no read edges.
        if node in use_nodes and node not in use_stmt_ids:
            continue
        position = location(node.def_stmt_id)
        if not position:
            continue
        key = (position["file"], position["line"], node.name, position["operation"])
        if key not in seen_sources:
            seen_sources.add(key)
            sources.append({"file": position["file"], "line": position["line"],
                            "symbol": node.name, "operation": position["operation"]})
        if node in use_nodes:
            continue
        cur = (node, False) if (node, False) in visited else (node, True)
        raw_ids = [node.def_stmt_id]
        guard = 0
        while visited[cur][0] is not None and guard < 200:
            guard += 1
            nxt_state, edge_stmts = visited[cur]
            raw_ids.extend(edge_stmts)
            cur = nxt_state
        if cur[0] in use_nodes:
            raw_ids.extend(use_stmt_ids.get(cur[0], ()))
        steps = []
        for sid in raw_ids:
            pos = location(sid)
            if pos and (not steps or steps[-1] != pos):
                steps.append(pos)
        path_key = tuple((s["file"], s["line"], s["operation"]) for s in steps)
        if path_key not in seen_paths:
            seen_paths.add(path_key)
            paths.append(steps)
    return bool(use_nodes), sources, paths


def backward_entry(graph, use, location, call_sites):
    """All definition sites that can reach a use (or DEF fallback) inside one entry graph."""
    symbols, outgoing, up_edges, down_edges, use_edges = _build_symbol_maps(graph, location, call_sites)
    return _backward_entry_from_maps(symbols, outgoing, up_edges, down_edges, use_edges, use, location)


def _merge_flow_items(dest, seen, items):
    for item in items:
        key = (item["file"], item["line"], item["symbol"], item["operation"])
        if key not in seen:
            seen.add(key)
            dest.append(item)


def _merge_flow_paths(paths, seen_paths, entry_paths):
    for path in entry_paths:
        key = tuple((step["file"], step["line"], step["operation"]) for step in path)
        if key not in seen_paths:
            seen_paths.add(key)
            paths.append(path)


def _build_flow_result(found, anchor, items, paths, *, is_forward):
    items.sort(key=lambda item: (item["file"], item["line"], item["symbol"]))
    item_key, flag_key, anchor_key = ("uses", "source_found", "source") if is_forward else ("sources", "use_found", "use")
    return {
        "status": "observed" if items else ("no_path_observed" if found else "insufficient_evidence"),
        flag_key: found,
        anchor_key: anchor,
        item_key: items[:100],
        f"{item_key}_omitted": max(0, len(items) - 100),
        "paths": paths[:20],
        "paths_omitted": max(0, len(paths) - 20),
    }


def _run_flow_graphs(loader, root, anchor, *, want_fwd=True, want_bwd=True):
    """Run forward and/or backward reachability over one shared SFG symbol-map pass per entry."""
    location = evidence_locations(loader, root)
    call_sites = {site.call_stmt_id for path in loader.get_call_paths_p3() for site in path}
    found_src = found_use = False
    uses, seen_uses, fpaths, seen_fpaths = [], set(), [], set()
    sources, seen_sources, bpaths, seen_bpaths = [], set(), [], set()
    for entry in sorted(loader.get_entry_points()):
        graph = loader.get_global_sfg_by_entry_point(entry)
        if not graph:
            continue
        maps = _build_symbol_maps(graph, location, call_sites)
        if want_fwd:
            hs, e_uses, e_fp = _forward_entry_from_maps(*maps, anchor, location)
            found_src |= hs
            _merge_flow_items(uses, seen_uses, e_uses)
            _merge_flow_paths(fpaths, seen_fpaths, e_fp)
        if want_bwd:
            hu, e_srcs, e_bp = _backward_entry_from_maps(*maps, anchor, location)
            found_use |= hu
            _merge_flow_items(sources, seen_sources, e_srcs)
            _merge_flow_paths(bpaths, seen_bpaths, e_bp)
    fwd = _build_flow_result(found_src, anchor, uses, fpaths, is_forward=True) if want_fwd else None
    bwd = _build_flow_result(found_use, anchor, sources, bpaths, is_forward=False) if want_bwd else None
    return fwd, bwd


def trace_both_graphs(loader, root, anchor):
    """Compute forward and backward reachability over one shared SFG symbol-map pass per entry."""
    return _run_flow_graphs(loader, root, anchor, want_fwd=True, want_bwd=True)


def flows_from_graphs(loader, root, source):
    """Forward reachability: where a defined value can be read."""
    return _run_flow_graphs(loader, root, source, want_fwd=True, want_bwd=False)[0]


def flows_to_graphs(loader, root, use):
    """Backward reachability: definitions that can reach a use."""
    return _run_flow_graphs(loader, root, use, want_fwd=False, want_bwd=True)[1]
