#!/usr/bin/env python3

import dataclasses
import lian.config.config as config

@dataclasses.dataclass
class Flow:
    parent_to_source:list = dataclasses.field(default_factory=list)
    parent_to_sink:list = dataclasses.field(default_factory=list)
    source_stmt_id=-1
    sink_stmt_id=-1
    vuln_type: str = ""

class TaintEnv:
    def __init__(self):
        self.states_to_bv = {} # state_id -> tagbitvector
        self.symbols_to_bv = {} # symbol_id -> tagbitvector
        self.symbol_defs_to_bv = {} # (def_stmt_id, symbol_id) -> tagbitvector
        self._def_tracked_symbol_ids = set()
        self.bit_vector_manager = TagBitVectorManager()
        self.tag_info_hash_to_data = {}
        # 记录“本次污点传播过程中实际出队处理过”的节点，用于图可视化染色（与是否 tainted 无关）。
        # 存储为 node.to_tuple() 的结果，避免直接持有图节点对象导致跨图/跨进程不一致。
        self.processed_nodes = set()

    @staticmethod
    def symbol_node_key(node):
        return (getattr(node, "def_stmt_id", -1), getattr(node, "node_id", -1))

    def set_symbol_node_tag(self, node, tag):
        key = self.symbol_node_key(node)
        self.symbol_defs_to_bv[key] = tag
        self._def_tracked_symbol_ids.add(key[1])
        if tag == 0:
            agg = 0
            for (_sid, nid), val in self.symbol_defs_to_bv.items():
                if nid == key[1]:
                    agg |= val
            self.symbols_to_bv[key[1]] = agg
        else:
            self.symbols_to_bv[key[1]] = self.symbols_to_bv.get(key[1], 0) | tag

    def get_symbol_node_tag(self, node):
        key = self.symbol_node_key(node)
        if key in self.symbol_defs_to_bv:
            return self.symbol_defs_to_bv[key]
        if key[1] in self._def_tracked_symbol_ids:
            return 0
        return self.symbols_to_bv.get(key[1], 0)

    @staticmethod
    def _node_key(node):
        return (
            getattr(node, "node_type", None),
            getattr(node, "def_stmt_id", None),
            getattr(node, "index", None),
            getattr(node, "node_id", None),
            getattr(node, "context_id", None),
        )

    def mark_processed_node(self, node):
        """
        标记一个 SFGNode 在传播过程中被处理过（出队并执行传播逻辑）。
        该标记仅用于可视化染色，不参与 taint tag 计算。
        """
        if node is None:
            return
        self.processed_nodes.add(self._node_key(node))

    def is_processed_node(self, node) -> bool:
        if node is None:
            return False
        return self._node_key(node) in self.processed_nodes

    def add_and_update_tag_bv(self, tag_info, current_taint):
        """添加一位新tag到tag_bv, 并更新当前bv"""
        # 添加新tag_info
        tag_hash = hash(str(tag_info.to_dict()))
        self.tag_info_hash_to_data[tag_hash] = tag_info
        new_bit_pos = self.bit_vector_manager.add_tag(tag_hash)
        # 更新tag_bv
        if new_bit_pos > 0:
           return self.bit_vector_manager.gen(current_taint, [new_bit_pos])

    def set_symbols_tag(self, symbol_ids, tag):
        for id in symbol_ids:
            self.symbols_to_bv[id] = tag

    def set_symbol_tag(self, symbol_id, tag):
        self.symbols_to_bv[symbol_id] = tag

    def get_symbol_tag(self, symbol_id):
        return self.symbols_to_bv.get(symbol_id, 0)

    def set_states_tag(self, state_ids, tag):
        for id in state_ids:
            self.states_to_bv[id] = tag

    def get_state_tag(self, state_id):
        return self.states_to_bv.get(state_id, 0)


class TagBitVectorManager:
    def __init__(self):
        self.bit_vector_id = 0
        self.bit_pos_to_tag_info = {}
        self.tag_info_to_bit_pos = {}
        self.counter = 1

    def init(self, tag_list: set):
        for tag_info in tag_list:
            self.add_tag(tag_info)

    def add_tag(self, tag_info):
        """添加新tag, 并分配其在tag_bv中的bit_pos。返回bit_pos"""
        if tag_info in self.tag_info_to_bit_pos:
            return self.tag_info_to_bit_pos.get(tag_info, -1)
        bit_pos = self.counter
        self.tag_info_to_bit_pos[tag_info] = bit_pos
        self.bit_pos_to_tag_info[bit_pos] = tag_info
        self.counter += 1
        return bit_pos

    def explain(self, bit_vector):
        results = set()
        # still remain 1
        while bit_vector:
            # Brian Kernighan algorithm to find all 1
            next_bit_vector = bit_vector & (bit_vector - 1)
            rightmost_1_vector = bit_vector ^ next_bit_vector
            bit_pos = rightmost_1_vector.bit_length() - 1
            tag_info = self.bit_pos_to_tag_info[bit_pos]
            results.add(tag_info)
            bit_vector = next_bit_vector
        return results

    def gen(self, bit_vector, bit_pos_list):
        for bit_pos in bit_pos_list:
            if bit_pos and bit_pos > 0:
                bit_vector |= (1 << bit_pos)
        return bit_vector

    def kill(self, bit_vector, bit_pos_list):
        for bit_id in bit_pos_list:
            if isinstance(bit_id, int):
                bit_pos = bit_id if bit_id > 0 else None
            else:
                bit_pos = self.tag_info_to_bit_pos.get(bit_id)
            if bit_pos is not None:
                target_mask = (1 << bit_pos)
                bit_vector &= ~target_mask
        return bit_vector

    def copy(self):
        bit_vector_manager = TagBitVectorManager()
        bit_vector_manager.bit_vector_id = self.bit_vector_id
        bit_vector_manager.counter = self.counter
        bit_vector_manager.tag_info_to_bit_pos = self.tag_info_to_bit_pos.copy()
        bit_vector_manager.bit_pos_to_tag_info = self.bit_pos_to_tag_info.copy()
        return bit_vector_manager
