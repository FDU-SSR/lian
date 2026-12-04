#!/usr/bin/env python3

import copy
import dataclasses
import numpy

from lian.util import util
from lian.common_structs.graph import BasicGraph
from lian.common_structs.state_space import AccessPoint

class MethodCall:
    def __init__(self, unit_id, stmt_id, name, method_state = None):
        self.unit_id = unit_id
        self.stmt_id = stmt_id
        self.name = name
        self.method_state = method_state

class BasicCallGraph(BasicGraph):
    pass

class CallGraph(BasicGraph):
    def add_edge(self, caller_id, callee_id, call_stmt_id = None):
        if not self.graph.has_edge(caller_id, callee_id):
            super().add_edge(caller_id, callee_id, weight=call_stmt_id)
        else:
            has_weight = False
            for w in self.graph[caller_id][callee_id].values():
                if w.get('weight') == call_stmt_id:
                    has_weight = True
            if not has_weight:
                super().add_edge(caller_id, callee_id, weight=call_stmt_id)

    def has_specific_weight(self, caller_id, callee_id, call_stmt_id):
        if self.graph.has_edge(caller_id, callee_id):
            edge_data = self.graph[caller_id][callee_id]
            return any(attr.get("weight") == call_stmt_id for attr in edge_data.values())
        return False

    def find_paths(self, start_node):
        all_paths = []

        def dfs(current_node, current_path: list, visited: set):
            current_path.append(current_node)
            visited.add(current_node)

            for succ in self.graph.successors(current_node):
                if succ not in visited:
                    edge_data = self.graph.get_edge_data(current_node, succ) or {}
                    for attr in edge_data.values():
                        dfs(succ, current_path + [attr.get("weight")], visited)

            if not list(self.graph.successors(current_node)):
                all_paths.append(tuple(current_path.copy()))

            elif len(current_path) > 1:
                all_paths.append(tuple(current_path.copy()))

            current_path.pop()
            visited.remove(current_node)

        dfs(start_node, [], set())

        return all_paths

    def _add_one_edge(self, src_stmt_id, dst_stmt_id, weight):
        def _norm_id(x):
            if isinstance(x, (int, numpy.int64)):
                return int(x)
            if isinstance(x, (float, numpy.floating)):
                if util.is_empty(x):
                    return None
                if float(x).is_integer():
                    return int(x)
                return None
            if isinstance(x, str):
                s = x.strip()
                if not s:
                    return None
                if s.lstrip('-').isdigit():
                    return int(s)
                return None
            return None

        src_id = _norm_id(src_stmt_id)
        dst_id = _norm_id(dst_stmt_id)
        if src_id is None or dst_id is None:
            return
        if src_id < 0:
            return
        self.graph.add_edge(src_id, dst_id, weight = weight)

    def export(self):
        pass

@dataclasses.dataclass
class CGNode:
    def __init__(self, method_id):
        self.method_id = method_id

@dataclasses.dataclass
class MethodCallArguments:
    positional_args: list = dataclasses.field(default_factory=list)
    named_args: dict = dataclasses.field(default_factory=dict)

@dataclasses.dataclass
class MethodDeclParameters:
    positional_parameters: list = dataclasses.field(default_factory=list)
    keyword_parameters: list = dataclasses.field(default_factory=list)
    packed_positional_parameter: object = None
    packed_named_parameter: object = None
    all_parameters: set = dataclasses.field(default_factory=set)

    def copy(self):
        return copy.deepcopy(self)

@dataclasses.dataclass
class Argument:
    state_id: int = -1
    call_stmt_id: int = -1
    position: int = -1
    name: str = ""
    source_symbol_id: int = -1
    access_path: list[AccessPoint] = dataclasses.field(default_factory=list)
    states: set[int] = dataclasses.field(default_factory=set)
    index_in_space: int = -1

    def __hash__(self):
        return hash((self.position, self.name, self.index_in_space))

@dataclasses.dataclass
class Parameter:
    method_id: int = -1
    position: int = -1
    name: str = ""
    # default_value:
    symbol_id: int = -1
    packed_content: list = dataclasses.field(default_factory=list)

    def __hash__(self) -> int:
        return hash((self.method_id, self.position, self.name, self.symbol_id))

class CallSite:
    __slots__ = ("caller_id", "call_stmt_id", "callee_id")

    def __init__(self, caller_id, call_stmt_id, callee_id):
        self.caller_id = caller_id
        self.call_stmt_id = call_stmt_id
        self.callee_id = callee_id

    def __eq__(self, other):
        if not isinstance(other, CallSite):
            return False
        return (self.caller_id == other.caller_id and
                self.call_stmt_id == other.call_stmt_id and
                self.callee_id == other.callee_id)

    def __lt__(self, other):
        if not isinstance(other, CallSite):
            return NotImplemented
        return (self.caller_id, self.call_stmt_id) < (other.caller_id, other.call_stmt_id)

    def __hash__(self):
        return hash((self.caller_id, self.call_stmt_id, self.callee_id))

    def __repr__(self):
        return f"CallSite({self.caller_id}, {self.call_stmt_id}, {self.callee_id})"

    def to_tuple(self):
        """Convert the core attributes of the CallSite object to a tuple"""
        return (self.caller_id, self.call_stmt_id, self.callee_id)

    def has_negative(self):
        return self.caller_id < 0 or self.call_stmt_id < 0 or self.callee_id < 0

    def is_entry_point(self):
        return self.caller_id > 0 and self.call_stmt_id == 0 and self.callee_id == 0

    def hash(self):
        return self.__hash__()

@dataclasses.dataclass(frozen=True, slots=True)  # frozen=True Make it immutable
class CallPath:
    path: tuple = dataclasses.field(default_factory=tuple)

    def __len__(self):
        return len(self.path)

    def get_length(self):
        return len(self.path)

    def __iter__(self):
        for item in self.path:
            yield item

    def __contains__(self, item):
        return item in self.path

    def __getitem__(self, index):
        return self.path[index]

    # Remove __hash__ and __eq__ as they are auto-generated by dataclass

    def to_tuple(self):
        return self.path  # Already a tuple

    def has_any_negative(self):
        for item in self.path:
            if item and item.has_negative():
                return True
        return False

    def add_call(self, caller_id, call_stmt_id, callee_id):
        return self.add_callsite(CallSite(caller_id, call_stmt_id, callee_id))

    def add_callsite(self, callsite: CallSite):
        # Return a new object instead of modifying the existing one
        return CallPath(self.path + (callsite,))

    def count_cycles(self):
        visited = set()
        cycle_count = 0

        for callsite in self.path:
            caller_id = callsite.caller_id
            callee_id = callsite.callee_id

            visited.add(caller_id)
            if callee_id in visited:
                cycle_count += 1
            visited.add(callee_id)

        return cycle_count

class TrieNode:
    def __init__(self):
        self.children = {}
        self.is_terminal = False

class PathTrie:
    def __init__(self):
        self.root = TrieNode()

    def iter_paths(self):
        """Yield terminal call paths without retaining full paths in the trie."""
        if self.root.is_terminal:
            yield CallPath()

        path = []
        stack = [(self.root, iter(self.root.children.items()))]
        while stack:
            _, children = stack[-1]
            try:
                callsite, child = next(children)
            except StopIteration:
                stack.pop()
                if stack:
                    path.pop()
                continue

            path.append(callsite)
            if child.is_terminal:
                yield CallPath(tuple(path))
            stack.append((child, iter(child.children.items())))

    @property
    def paths(self):
        """Materialize terminal paths only for callers that need a set."""
        return set(self.iter_paths())

    def add_path(self, path):
        """
        添加路径的规则（长路径优先，但不同分支可共存）：
        1. 如果新路径与已存在路径完全一致 -> 拒绝
        2. 如果新路径是已存在某条路径的严格前缀 -> 拒绝
        3. 如果某条已存在路径是新路径的严格前缀 -> 删除旧路径，添加新路径
        4. 如果新路径与已存在路径只是部分重叠（不同分支）-> 都保留
        """

        # Step 1: Traverse the new path to check for conflicts with existing paths
        node = self.root
        terminal_prefixes = []
        for i, elem in enumerate(path.path):
            if elem not in node.children:
                # The new path diverges here; no conflicts, so it can be added
                break
            node = node.children[elem]

            # Check if the current node is a terminating node
            if node.is_terminal:
                # A prefix path exists
                if i + 1 == len(path.path):
                    # The new path is identical to an existing path
                    return False
                else:
                    # The new path is longer, and the existing path is its prefix
                    # Clear the old terminal marker after the new path is accepted.
                    terminal_prefixes.append(node)
        else:
            # Completed traversal of all elements in the new path
            # Check if the current node is a terminating node
            if node.is_terminal:
                # Path already exists
                return False

            # Check if the current node has child nodes (i.e., a longer path exists)
            if node.children:
                # A longer path with the new path as a prefix exists; reject the new path
                return False

        # Step 2: Insert the new path and remove strict-prefix terminal markers.
        node = self.root
        for elem in path.path:
            if elem not in node.children:
                node.children[elem] = TrieNode()
            node = node.children[elem]

        for prefix in terminal_prefixes:
            prefix.is_terminal = False
        node.is_terminal = True
        return True

    def _mark_non_terminal(self, path):
        """
        将路径标记为非终端并修剪空的非终端祖先节点
        """
        node = self.root
        ancestors = []
        for elem in path.path:
            if elem not in node.children:
                return
            ancestors.append((node, elem))
            node = node.children[elem]

        node.is_terminal = False
        while ancestors:
            parent, elem = ancestors.pop()
            child = parent.children[elem]
            if not child.is_terminal and not child.children:
                del parent.children[elem]
            else:
                break

    def path_exists(self, path):
        node = self.root
        for elem in path.path:
            if elem not in node.children:
                return False
            node = node.children[elem]
        return node.is_terminal

    def remove_path(self, path):
        if not self.path_exists(path):
            return False
        self._mark_non_terminal(path)
        return True

class PathManager:
    def __init__(self):
        self.trie = PathTrie()

    @property
    def paths(self):
        return self.trie.paths

    def iter_paths(self):
        return self.trie.iter_paths()

    def add_path(self, new_path: CallPath):
        # Retain type checking and business logic
        if not isinstance(new_path, CallPath):
            util.error("@PathManager: Invalid path type", str(new_path))
            return False

        if new_path.has_any_negative():
            return False

        # Use Trie for prefix matching
        return self.trie.add_path(new_path)

    def remove_path(self, removed_path):
        return self.trie.remove_path(removed_path)

    def path_exists(self, path):
        return self.trie.path_exists(path)
