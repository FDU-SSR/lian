from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from lian.util import util
from lian.util.data_model import Row

@dataclass(frozen=True)
class _BlockFrame:
    block_id: int
    start_index: int

class BlockRange:
    """
    半开区间 (start, end)
    可见 stmt 满足 start < index < end
    """
    def __init__(self, start: int, end: int):
        if start >= end:
            raise ValueError("invalid block range")
        self.start = start
        self.end = end

    def contains_index(self, index: int) -> bool:
        return self.start < index < self.end

    def contains_range(self, other: "BlockRange") -> bool:
        # 使用严格不等式：
        # 子 block 必须完全嵌套在父区间内部，
        # block_start/block_end 本身不属于内部可见 stmt。
        return self.start < other.start and other.end < self.end

    def size(self) -> int:
        return max(0, self.end - self.start - 1)

    def iter_indices(self):
        for i in range(self.start + 1, self.end):
            yield i

    def __repr__(self):
        return f"BlockRange({self.start}, {self.end})"
    
    def get_real_start_index(self):
        return self.start + 1


class GIRBlockViewer:
    @classmethod
    def from_parts(cls, *parts):
        """Build one viewer from ordered GIR parts with a single index scan."""
        combined = []
        for part in parts:
            if part is None:
                continue
            combined.extend(part)
        return cls(unit_gir=combined)

    @classmethod
    def from_split_parts(cls, part_a, part_b):
        """Build a combined viewer and two slice views in a single index scan."""
        items_a = list(part_a) if not util.is_empty(part_a) else []
        items_b = list(part_b) if not util.is_empty(part_b) else []
        p = len(items_a)
        m = len(items_b)
        if p == 0 and m == 0:
            empty = cls()
            return empty, empty, empty
        viewer = cls(unit_gir=items_a + items_b)
        view_a = cls(parent=viewer, scope_range=BlockRange(-1, p)) if p > 0 else cls()
        view_b = cls(parent=viewer, scope_range=BlockRange(p - 1, p + m)) if m > 0 else cls()
        return viewer, view_a, view_b

    def __init__(self, unit_gir=None, parent=None, scope_range: BlockRange = None):
        # --------------------------
        # 子 block 视图构造
        # --------------------------
        if parent is not None:
            self._stmt_collection = parent._stmt_collection
            self._stmt_id_to_index = parent._stmt_id_to_index
            self._index_to_stmt_id = parent._index_to_stmt_id
            self._block_id_to_range = parent._block_id_to_range
            self._operation_to_indices = parent._operation_to_indices
            self._range = scope_range
            return

        self._stmt_collection = []
        self._stmt_id_to_index = {}
        self._index_to_stmt_id = []
        self._block_id_to_range = {}
        self._operation_to_indices = {}
        self._range = BlockRange(-1, 0)

        if util.is_empty(unit_gir):
            return None
        
        if isinstance(unit_gir, GIRBlockViewer):
            self._stmt_collection = unit_gir._stmt_collection
            self._stmt_id_to_index = unit_gir._stmt_id_to_index
            self._index_to_stmt_id = unit_gir._index_to_stmt_id
            self._block_id_to_range = unit_gir._block_id_to_range
            self._operation_to_indices = unit_gir._operation_to_indices
            self._range = unit_gir._range
            return
        
        index = -1
        block_stack = []
        block_stack_append = block_stack.append
        block_stack_pop = block_stack.pop
        stmt_collection = self._stmt_collection
        stmt_collection_append = stmt_collection.append
        index_to_stmt_id_append = self._index_to_stmt_id.append
        stmt_id_to_index = self._stmt_id_to_index
        op_to_indices = self._operation_to_indices
        block_id_to_range = self._block_id_to_range
        row_cls = Row
        last_schema = None
        stmt_id_pos = -1
        op_pos = -1

        for stmt in unit_gir:
            if type(stmt) is row_cls:
                schema = stmt._schema
                if schema is not last_schema:
                    last_schema = schema
                    stmt_id_pos = schema.get("stmt_id", -1)
                    op_pos = schema.get("operation", -1)
                raw = stmt._row
                stmt_id = raw[stmt_id_pos] if stmt_id_pos != -1 else None
                op = raw[op_pos] if op_pos != -1 else None
            else:
                stmt_id = stmt.stmt_id
                op = stmt.operation

            # --------------------------
            # duplicate 检测（允许 block_start/block_end 成对）
            # --------------------------

            index += 1
            index_to_stmt_id_append(stmt_id)
            stmt_collection_append(stmt)

            if stmt_id not in stmt_id_to_index:
                stmt_id_to_index[stmt_id] = index
            else:
                existing_index = stmt_id_to_index[stmt_id]
                existing_stmt = stmt_collection[existing_index]
                existing_op = (
                    existing_stmt._row[op_pos]
                    if (type(existing_stmt) is row_cls and existing_stmt._schema is last_schema and op_pos != -1)
                    else existing_stmt.operation
                )
                # 仅允许：
                #   已存在 block_start
                #   当前为 block_end
                if not (
                    existing_op == "block_start"
                    and op == "block_end"
                ):
                    raise RuntimeError("duplicate stmt_id detected")

            # operation 索引
            op_list = op_to_indices.get(op)
            if op_list is None:
                op_to_indices[op] = [index]
            else:
                op_list.append(index)

            # --------------------------
            # block 几何处理
            # --------------------------
            if op == "block_start":
                block_stack_append(_BlockFrame(stmt_id, index))

            elif op == "block_end":
                if not block_stack:
                    print(unit_gir)
                    raise RuntimeError("block_end without block_start")

                top_block = block_stack_pop()
                if top_block.block_id != stmt_id:
                    raise RuntimeError("block nesting mismatch")

                block_id_to_range[stmt_id] = BlockRange(
                    top_block.start_index,
                    index
                )

        if block_stack:
            print(unit_gir)
            raise RuntimeError("unclosed block detected")

        # 根范围
        self._range = BlockRange(-1, len(stmt_collection))

    def __len__(self):
        return self._range.size()

    def __getitem__(self, index):
        if isinstance(index, slice):
            return list(self)[index]

        real_len = len(self)

        if index < 0:
            index += real_len

        if index < 0 or index >= real_len:
            raise IndexError

        real_index = self._range.start + 1 + index
        return self._stmt_collection[real_index]
    
    def __iter__(self):
        """
        按当前可见范围的真实 index 顺序迭代。
        """
        for i in self._range.iter_indices():
            yield self._stmt_collection[i]

    def __contains__(self, stmt):
        """
        判断 stmt 是否属于当前可见范围。
        """

        if util.is_empty(stmt):
            return False

        stmt_id = stmt.stmt_id
        index = self._stmt_id_to_index.get(stmt_id)
        if index is None:
            return False

        # 必须 index 在当前 scope 内
        if not self._range.contains_index(index):
            return False

        # 防止不同对象但 id 相同
        return self._stmt_collection[index] is stmt
    
    def __repr__(self):
        """
        打印当前 viewer 可见范围内的所有指令。
        按真实 index 顺序展开。
        """

        lines = []

        header = (
            f"<GIRBlockViewer "
            f"range={self._range} "
            f"size={len(self)}>"
        )

        lines.append(header)

        for i in self._range.iter_indices():
            stmt = self._stmt_collection[i]
            lines.append(f"  [{i}] {stmt!r}")

        lines.append("</GIRBlockViewer>")

        return "\n".join(lines)
    
    def get_range(self) -> BlockRange:
        return self._range
    
    def get_all_stmt_ids(self):
        if self._range.start == -1 and self._range.end == len(self._stmt_collection):
            return sorted(self._stmt_id_to_index)
        start = self._range.start + 1
        end = self._range.end
        if start >= end:
            return []
        return sorted(set(self._index_to_stmt_id[start:end]))

    def read_block(self, block_id):
        if util.is_empty(block_id):
            return None
        
        target_range = self._block_id_to_range.get(block_id)
        if target_range is None:
            return None

        # 基于几何包含做访问控制
        if not self._range.contains_range(target_range):
            return None

        return GIRBlockViewer(
            parent=self,
            scope_range=target_range
        )
    
    def get_block_stmt_ids(self, block_id):
        if util.is_empty(block_id):
            return []
        
        target_range = self._block_id_to_range.get(block_id)
        if target_range is None:
            return []
        
        return self._index_to_stmt_id[target_range.start + 1 : target_range.end]

    def get_stmt_by_id(self, stmt_id):
        idx = self._stmt_id_to_index.get(stmt_id)
        if idx is None:
            return None

        if not self._range.contains_index(idx):
            return None

        return self._stmt_collection[idx]
    
    def get_stmt_by_pos(self, index):
        if not self._range.contains_index(index):
            return None
        return self._stmt_collection[index]

    def get_pos_by_stmt_id(self, stmt_id):
        idx = self._stmt_id_to_index.get(stmt_id)
        if idx is None or not self._range.contains_index(idx):
            return -1
        return idx

    def query_operation(self, operation):
        """
        基于预建索引的 operation 查询。
        返回结果保持 IR 原始顺序。
        """
        indices = self._operation_to_indices.get(operation)
        if not indices:
            return []
        lo = bisect_left(indices, self._range.start + 1)
        hi = bisect_right(indices, self._range.end - 1)
        if lo >= hi:
            return []
        stmt_collection = self._stmt_collection
        return [stmt_collection[indices[k]] for k in range(lo, hi)]

    def query_field(self, field, value):
        """
        线性扫描字段查询。
        不做任何隐藏索引优化。
        """
        result = []

        for stmt in self:
            if (field in stmt if type(stmt) is Row else hasattr(stmt, field)):
                if getattr(stmt, field) == value:
                    result.append(stmt)

        return result
    
    def boundary_of_multi_blocks(self, multi_block_ids):
        """
        给定多个 block_id，
        返回这些 block 对应的最大真实 index。
        不做可见性和几何检查。

        若没有任何有效 block，返回 -1。
        """
        max_index = -1
        for block_id in multi_block_ids:
            block_range = self._block_id_to_range.get(block_id)
            if block_range is None:
                continue

            if block_range.end > max_index:
                max_index = block_range.end

        return max_index
