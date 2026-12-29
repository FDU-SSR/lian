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
    """Match read/use sites, falling back to a function parameter_decl line if no read matched."""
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
            if pos and pos["operation"] == "parameter_decl" and matches(pos, use):
                use_nodes.add(node)
    return use_nodes, use_stmt_ids


def trace_entry(graph, source, use, location, call_sites):
    symbols, outgoing, use_edges = _build_symbol_maps(graph, location, call_sites)
    source_nodes = [
        node for node in symbols
        if node.name == source["symbol"] and matches(location(node.def_stmt_id), source)
    ]
    use_nodes, _ = _match_use_nodes(symbols, use_edges, use, location)

    parents = {node: None for node in source_nodes}
    queue = deque(sorted(source_nodes, key=node_order))
    while queue:
        current = queue.popleft()
        for neighbor in sorted(outgoing[current], key=node_order):
            if neighbor not in parents:
                parents[neighbor] = current
                queue.append(neighbor)

    paths = []
    for target in sorted(use_nodes & parents.keys(), key=node_order):
        steps = []
        node = target
        while parents[node] is not None:
            parent = parents[node]
            steps.extend(reversed(outgoing[parent][node]))
            node = parent
        steps = [node.def_stmt_id, *reversed(steps)]
        paths.append(steps)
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


EXPR_PROPAGATION_OPS = {
    "assign_stmt", "type_cast_stmt", "array_read", "field_read", "slice_read",
    "field_write", "array_write", "record_write", "array_append", "array_extend",
    "array_insert", "record_extend", "await_stmt",
}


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
                    stmt_used[(end.def_stmt_id, end.context_id)].append(start)
                elif op == "call_stmt" and end.def_stmt_id not in call_sites:
                    if getattr(edge, "pos", -1) != 0:
                        ext_call_used[(end.def_stmt_id, end.context_id)].append(start)
                elif op == "object_call_stmt" and end.def_stmt_id not in call_sites:
                    ext_call_used[(end.def_stmt_id, end.context_id)].append(start)
    for (stmt_id, ctx_id), used_syms in stmt_used.items():
        for src_sym in used_syms:
            for dst_sym in stmt_defined.get((stmt_id, ctx_id), ()):
                if src_sym != dst_sym and dst_sym not in outgoing[src_sym]:
                    outgoing[src_sym][dst_sym] = (stmt_id, dst_sym.def_stmt_id)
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
        for sym in family:
            for other in family:
                if other != sym and other not in outgoing[sym]:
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
                        if p_sym not in outgoing[sym]:
                            outgoing[sym][p_sym] = (sym.def_stmt_id, p_sym.def_stmt_id)
            for c_id in _walk_hops(st_id, state_children):
                for c_sym in state_to_symbols.get(c_id, ()):
                    if c_sym != sym and (c_sym.def_stmt_id > sym.def_stmt_id or c_sym.context_id != sym.context_id):
                        if c_sym not in outgoing[sym]:
                            outgoing[sym][c_sym] = (sym.def_stmt_id, c_sym.def_stmt_id)
    return symbols, outgoing, use_edges


def _edge_path_steps(chain, outgoing, trailing_ids, location):
    if not chain:
        return []
    stmt_ids = [chain[0].def_stmt_id]
    for prev, curr in zip(chain, chain[1:]):
        stmt_ids.extend(outgoing[prev].get(curr, (curr.def_stmt_id,)))
    stmt_ids.extend(trailing_ids)
    steps = []
    for stmt_id in stmt_ids:
        position = location(stmt_id)
        if position and (not steps or steps[-1] != position):
            steps.append(position)
    return steps


def forward_entry(graph, source, location, call_sites):
    """All read sites reachable from a source definition inside one entry graph."""
    symbols, outgoing, use_edges = _build_symbol_maps(graph, location, call_sites)
    source_nodes = [node for node in symbols
                    if node.name == source["symbol"] and matches(location(node.def_stmt_id), source)]
    parents = {node: None for node in source_nodes}
    queue = deque(sorted(source_nodes, key=node_order))
    while queue:
        current = queue.popleft()
        for neighbor in sorted(outgoing[current], key=node_order):
            if neighbor not in parents:
                parents[neighbor] = current
                queue.append(neighbor)
    uses = []
    paths = []
    seen_uses = set()
    seen_paths = set()
    for start, stmt_id in use_edges:
        if start not in parents:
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
        chain = []
        node = start
        while node is not None:
            chain.append(node)
            node = parents[node]
        chain.reverse()
        steps = _edge_path_steps(chain, outgoing, [stmt_id], location)
        path_key = tuple((s["file"], s["line"], s["operation"]) for s in steps)
        if path_key not in seen_paths:
            seen_paths.add(path_key)
            paths.append(steps)
    return bool(source_nodes), uses, paths


def backward_entry(graph, use, location, call_sites):
    """All definition sites that can reach a use inside one entry graph."""
    symbols, outgoing, use_edges = _build_symbol_maps(graph, location, call_sites)
    use_nodes, use_stmt_ids = _match_use_nodes(symbols, use_edges, use, location)
    incoming = defaultdict(set)
    for start, targets in outgoing.items():
        for end in targets:
            incoming[end].add(start)
    visited = set(use_nodes)
    nxt = {}
    queue = deque(sorted(use_nodes, key=node_order))
    while queue:
        current = queue.popleft()
        for predecessor in sorted(incoming[current], key=node_order):
            if predecessor not in visited:
                visited.add(predecessor)
                nxt[predecessor] = current
                queue.append(predecessor)
    sources = []
    seen_sources = set()
    paths = []
    seen_paths = set()
    for node in sorted(visited, key=node_order):
        if str(node.name).startswith("%"):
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
        chain = [node]
        current = node
        guard = 0
        while current not in use_nodes and current in nxt and guard < 200:
            guard += 1
            following = nxt[current]
            chain.append(following)
            current = following
        trailing = use_stmt_ids.get(current, []) if current in use_nodes else []
        steps = _edge_path_steps(chain, outgoing, trailing, location)
        path_key = tuple((s["file"], s["line"], s["operation"]) for s in steps)
        if path_key not in seen_paths:
            seen_paths.add(path_key)
            paths.append(steps)
    return bool(use_nodes), sources, paths


def _merge_flow_paths(paths, seen_paths, entry_paths):
    for path in entry_paths:
        key = tuple((step["file"], step["line"], step["operation"]) for step in path)
        if key not in seen_paths:
            seen_paths.add(key)
            paths.append(path)


def flows_from_graphs(loader, root, source):
    """Forward reachability: where a defined value can be read."""
    location = evidence_locations(loader, root)
    call_sites = {site.call_stmt_id for path in loader.get_call_paths_p3() for site in path}
    found_source = False
    uses = []
    seen_uses = set()
    paths = []
    seen_paths = set()
    for entry in sorted(loader.get_entry_points()):
        graph = loader.get_global_sfg_by_entry_point(entry)
        if not graph:
            continue
        has_source, entry_uses, entry_paths = forward_entry(graph, source, location, call_sites)
        found_source |= has_source
        for item in entry_uses:
            key = (item["file"], item["line"], item["symbol"], item["operation"])
            if key not in seen_uses:
                seen_uses.add(key)
                uses.append(item)
        _merge_flow_paths(paths, seen_paths, entry_paths)
    if uses:
        status = "observed"
    elif found_source:
        status = "no_path_observed"
    else:
        status = "insufficient_evidence"
    uses.sort(key=lambda item: (item["file"], item["line"], item["symbol"]))
    return {
        "status": status,
        "source_found": found_source,
        "source": source,
        "uses": uses[:100],
        "uses_omitted": max(0, len(uses) - 100),
        "paths": paths[:20],
        "paths_omitted": max(0, len(paths) - 20),
    }


def flows_to_graphs(loader, root, use):
    """Backward reachability: definitions that can reach a use."""
    location = evidence_locations(loader, root)
    call_sites = {site.call_stmt_id for path in loader.get_call_paths_p3() for site in path}
    use_found = False
    sources = []
    seen_sources = set()
    paths = []
    seen_paths = set()
    for entry in sorted(loader.get_entry_points()):
        graph = loader.get_global_sfg_by_entry_point(entry)
        if not graph:
            continue
        has_use, entry_sources, entry_paths = backward_entry(graph, use, location, call_sites)
        use_found |= has_use
        for item in entry_sources:
            key = (item["file"], item["line"], item["symbol"], item["operation"])
            if key not in seen_sources:
                seen_sources.add(key)
                sources.append(item)
        _merge_flow_paths(paths, seen_paths, entry_paths)
    if sources:
        status = "observed"
    elif use_found:
        status = "no_path_observed"
    else:
        status = "insufficient_evidence"
    sources.sort(key=lambda item: (item["file"], item["line"], item["symbol"]))
    return {
        "status": status,
        "use_found": use_found,
        "use": use,
        "sources": sources[:100],
        "sources_omitted": max(0, len(sources) - 100),
        "paths": paths[:20],
        "paths_omitted": max(0, len(paths) - 20),
    }
