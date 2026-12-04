#!/usr/bin/env python3

import os
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.feather as paf

from lian.config import config
from lian.util import util


def _dict_rows_to_columns(rows, columns=None, missing=np.nan):
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        return None
    n = len(rows)
    first = rows[0]
    kv = first.keys()
    if columns is not None and len(columns) != 0:
        cols = list(columns.keys()) if isinstance(columns, dict) else list(columns)
        if type(first) is dict and len(first) == len(cols) and set(cols) == set(kv) and all(type(d) is dict and d.keys() == kv for d in rows):
            return {k: [d[k] for d in rows] for k in cols}
        cols_map = {k: [missing] * n for k in cols}
        for i, d in enumerate(rows):
            if not isinstance(d, dict):
                return None
            for k, v in d.items():
                col = cols_map.get(k)
                if col is not None:
                    col[i] = v
        return cols_map

    if type(first) is dict and all(type(d) is dict and d.keys() == kv for d in rows):
        return {k: [d[k] for d in rows] for k in kv}
    cols_map = {}
    for i, d in enumerate(rows):
        if not isinstance(d, dict):
            return None
        for k, v in d.items():
            col = cols_map.get(k)
            if col is None:
                col = [missing] * n
                cols_map[k] = col
            col[i] = v
    return cols_map


class DataModel:
    def __init__(self, data = None, columns = None, reset_index = False, is_copy = False):
        self._raw_data = None
        self._lazy_slice = None
        self._col_arrays = None
        self._slice_len = 0
        self._reset_index = reset_index
        self._schema = {}

        self._need_refresh_rows = True
        self._rows = None
        self._iter_rows = None
        self._iter_indices = None
        self._column_indexer = {}

        if data is None:
            return

        if isinstance(data, pd.DataFrame):
            if is_copy:
                self._data = data.copy(deep=False)
            else:
                self._data = data

        elif isinstance(data, DataModel):
            self._data = data._data
            self._rows = data._rows
            self._iter_rows = data._iter_rows
            self._iter_indices = data._iter_indices
            self._column_indexer = data._column_indexer

        else:
            cols_map = _dict_rows_to_columns(data, columns=columns)
            if cols_map is not None:
                self._data = pd.DataFrame(cols_map)
            elif columns is not None and len(columns) != 0:
                cols = list(columns.keys()) if isinstance(columns, dict) else list(columns)
                self._data = pd.DataFrame(data, columns=cols)
            else:
                self._data = pd.DataFrame(data)

        if self._raw_data is not None:
            self.refresh_schema()
            if reset_index:
                self.reset_index()

    @property
    def _data(self):
        if self._raw_data is None and self._lazy_slice is not None:
            base_df, s, e = self._lazy_slice
            self._raw_data = base_df.iloc[s:e]
        return self._raw_data

    @_data.setter
    def _data(self, value):
        self._raw_data = value
        self._lazy_slice = None
        self._col_arrays = None
        self._slice_len = 0

    def clone(self):
        return DataModel(self._data, is_copy=True)

    def set_refresh_flag(self):
        self._need_refresh_rows = True
        self._rows = None
        self._col_arrays = None
        self._iter_rows = None
        self._iter_indices = None
        self._column_indexer = {}
        if self._raw_data is not None or self._lazy_slice is not None:
            self.refresh_schema()

    def __getitem__(self, item):
        # treat item as a column name if item is string
        if isinstance(item, str):
            return self.access_column(item)
        # item is a row index if item is a integer or a list
        return self.access(item)

    def __getattr__(self, column_name):
        return self.access_column(column_name)

    def _ensure_col_arrays(self):
        if self._col_arrays is None:
            df = self._data
            self._col_arrays = [df[col].to_numpy(copy=False) for col in df.columns]
        return self._col_arrays

    def _ensure_iter_rows(self):
        if self._iter_rows is None:
            if self._raw_data is None and self._col_arrays is not None:
                if self._slice_len == 0:
                    self._iter_rows = []
                else:
                    self._iter_rows = [
                        list(row) for row in zip(*(col.tolist() for col in self._col_arrays))
                    ]
            else:
                self._iter_rows = self._data.to_numpy(dtype=object)

    def _ensure_iter_cache(self):
        self._ensure_iter_rows()
        if self._iter_indices is None:
            if self._raw_data is None and self._lazy_slice is not None:
                base_df, s, e = self._lazy_slice
                idx = base_df.index
                if isinstance(idx, pd.RangeIndex):
                    self._iter_indices = range(idx.start + s * idx.step, idx.start + e * idx.step, idx.step)
                else:
                    self._iter_indices = idx[s:e].tolist()
            else:
                idx = self._data.index
                if isinstance(idx, pd.RangeIndex):
                    self._iter_indices = range(idx.start, idx.stop, idx.step)
                else:
                    self._iter_indices = idx.tolist()

    def __iter__(self):
        if len(self) == 0:
            return
        self._ensure_iter_cache()
        schema = self._schema
        for index, row in zip(self._iter_indices, self._iter_rows):
            yield Row(row, schema, index)

    def __len__(self):
        if self._raw_data is None:
            if self._lazy_slice is not None:
                return self._slice_len
            return 0
        return len(self._data)

    def __repr__(self):
        if self._raw_data is None and self._lazy_slice is None:
            return "DataModel(length=0, _schema=[], _rows=[])"
        self.refresh_rows()

        row_str = []
        for row in self._rows:
            row_str.append("  " + str(list(row)).replace("None,", "").replace("nan,", ""))
        result = "\n".join(row_str)
        return f'DataModel(length={len(self._data)}, _schema={str(self._schema.keys())},\n _rows = [\n{result}\n])'

    def is_empty(self):
        if self._raw_data is None:
            if self._lazy_slice is not None:
                return self._slice_len == 0
            return True
        return len(self._raw_data) == 0

    def is_available(self):
        return not self.is_empty()

    def refresh_schema(self):
        self._schema = util.list_to_dict_with_index(self._data.columns)

    def refresh_rows(self):
        if not self._need_refresh_rows:
            return
        self._need_refresh_rows = False

        # refresh the row content
        self._rows = self._data.values
        # reset indexer
        self._column_indexer = {}

    def get_rows(self):
        self.refresh_rows()
        return self._rows

    def set_columns(self, columns):
        self._data.columns = columns
        self.set_refresh_flag()

    def unique_values_of_column(self, column):
        s = set(self._data[column])
        s.discard(None)
        s.discard(np.nan)
        s.discard(float("nan"))
        return s

    def load(self, path):
        self._data = pd.read_feather(path)
        self.set_refresh_flag()
        return self

    @staticmethod
    def save_columns_direct(cols_map, path) -> bool:
        """Write a dict of column lists directly to feather via PyArrow; return False on fallback cases."""
        if not cols_map:
            return False
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        try:
            table = pa.Table.from_pydict(cols_map)
            paf.write_feather(table, path)
            return True
        except Exception:
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
            return False

    @staticmethod
    def save_rows_direct(rows, path, columns=None) -> bool:
        """Write homogeneous or sparse list-of-dicts rows directly to feather via PyArrow."""
        if not rows:
            if columns:
                cols = list(columns.keys()) if isinstance(columns, dict) else list(columns)
                return DataModel.save_columns_direct({k: [] for k in cols}, path)
            return False
        cols_map = _dict_rows_to_columns(rows, columns=columns, missing=None)
        if cols_map is None:
            return False
        return DataModel.save_columns_direct(cols_map, path)

    def save(self, path):
        data = self.reset_index()._data
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        try:
            data.to_feather(path)
            return self
        except Exception as e:
            if isinstance(e, UnicodeEncodeError):
                try:
                    sanitized = data.copy(deep=False)
                    for column in sanitized.select_dtypes(include=["object", "string"]).columns:
                        sanitized[column] = sanitized[column].map(self._sanitize_utf8_value)
                    sanitized.to_feather(path)
                    return self
                except Exception:
                    pass
            try:
                data = data.copy(deep=False)
                for column in data.select_dtypes(include=["object", "string"]).columns:
                    data[column] = data[column].map(self.normalize_object_value)
                data.to_feather(path)
                return self
            except Exception as e2:
                print(e2 if e2 else e)
                if os.path.exists(path):
                    os.remove(path)
                return None

    def _sanitize_utf8_value(self, value):
        if isinstance(value, str):
            try:
                value.encode("utf-8")
                return value
            except UnicodeEncodeError:
                return value.encode("utf-8", errors="replace").decode("utf-8")
        if isinstance(value, list):
            return [self._sanitize_utf8_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self._sanitize_utf8_value(item) for item in value)
        return value

    def normalize_object_value(self, value):
        if value is None:
            return None

        try:
            if pd.isna(value):
                return None
        except (TypeError, ValueError):
            pass

        return self._sanitize_utf8_value(str(value))

    def access(self, row_index, column_name = ""):
        if len(column_name) != 0:
            return self._data.loc[row_index, column_name]

        self.refresh_rows()
        if isinstance(row_index, (int, np.int64)):
            if row_index >= 0 and row_index < len(self._rows):
                return Row(self._rows[row_index], self._schema, self._data.index[row_index])
            return None

        if isinstance(row_index, (list, set)):
            results = []
            for item in row_index:
                results.append(self.access(item))
            return results

        return None

    def access_column(self, column_name):
        # pos = self._schema.get(column_name, -1)
        # if pos == -1:
        #     return None

        # data = None
        # if self._rows is not None:
        #     data = self._rows[:, pos]
        # else:
        #     data = self._data.values[:, pos]

        data = self._data[column_name].values
        column = Column(self._data[column_name])
        column._parent_data_model = self
        column._column_name = column_name
        column._column_data = data
        return column

    def _slice_view(self, start, end):
        s, e, _ = slice(start, end).indices(len(self))
        parent_cols = self._ensure_col_arrays()
        if self._raw_data is None and self._lazy_slice is not None:
            base_df, base_s, _ = self._lazy_slice
            lazy = (base_df, base_s + s, base_s + e)
        else:
            lazy = (self._raw_data, s, e)
        result = DataModel.__new__(DataModel)
        result._raw_data = None
        result._lazy_slice = lazy
        result._slice_len = e - s
        result._col_arrays = [col[s:e] for col in parent_cols]
        result._reset_index = False
        result._schema = self._schema
        result._need_refresh_rows = True
        result._rows = None
        result._iter_rows = self._iter_rows[s:e] if self._iter_rows is not None else None
        result._iter_indices = None
        result._column_indexer = {}
        return result

    def slice(self, start_index, end_index):
        return self._slice_view(start_index, end_index)

    def append_data_model(self, extra_data):
        target_to_be_merged = extra_data
        if isinstance(extra_data, DataModel):
            target_to_be_merged = extra_data._data
        self._data = pd.concat([self._data, target_to_be_merged], ignore_index=True, copy = False)
        self.set_refresh_flag()

    def modify_row(self, row_index, new_row):
        self._data.iloc[row_index] = new_row
        self.set_refresh_flag()

    def modify_column(self, column_name, value):
        self._data[column_name] = value
        self.set_refresh_flag()

    def rename_column(self, columns):
        self._data.rename(columns=columns, inplace=True, copy = False)
        self.set_refresh_flag()

    def modify_element(self, row_index, column_name, value):
        self._data.loc[row_index, column_name] = value
        self.set_refresh_flag()

    def slow_query(self, condition_or_index, column_name = "", reset_index:bool = True):
        if isinstance(condition_or_index, set):
            condition_or_index = list(condition_or_index)

        if len(column_name) != 0:
            return self._data.loc[condition_or_index, column_name]

        df = self._data.loc[condition_or_index]
        return DataModel(df, columns = self._schema, reset_index = reset_index)
    
    def _convert_bool_list_to_index_list(self, bool_list):
        return np.where(bool_list)[0]

    def slow_query_first(self, mask):
        self.refresh_rows()
        index = None
        if isinstance(mask, (int, np.integer)):
            index = int(mask)
        else:
            if isinstance(mask, set):
                if not mask:
                    return None
                index = sorted(mask)[0]
            else:
                arr = np.asarray(mask)
                if arr.dtype == bool:
                    indices = self._convert_bool_list_to_index_list(arr)
                else:
                    indices = arr
                if len(indices) == 0:
                    return None
                index = int(indices[0])
        row = self._rows[index]
        return Row(row, self._schema, index)
    
    def _get_index_column_positions(self, column_name, value):
        if util.isna(value):
            return []

        if column_name not in self._schema:
            util.error_and_quit(f"Failed to find column \"{column_name}\"")

        if column_name not in self._column_indexer:
            self._indexing_column(column_name)

        return self._column_indexer[column_name].get(value, [])

    def query_index_column_value_indices(self, column_name, value) -> list:
        positions = self._get_index_column_positions(column_name, value)
        return list(positions) if positions else []

    def query_index_column_value(self, column_name, value) -> "DataModel":
        index_list = self._get_index_column_positions(column_name, value)
        if len(index_list) == 0:
            if self._raw_data is not None or self._lazy_slice is not None:
                return self._slice_view(0, 0)
            return DataModel([], columns=list(self._schema.keys()) if self._schema else None)
        start = int(index_list[0])
        end = int(index_list[-1]) + 1
        if end - start == len(index_list):
            return self._slice_view(start, end)
        return DataModel(self._data.iloc[index_list], columns=self._schema)

    def query_index_column_value_first(self, column_name, value) -> "Row":
        index_list = self._get_index_column_positions(column_name, value)
        if len(index_list) == 0:
            return None
        pos = index_list[0]  # 这就是位置！
        if self._iter_rows is not None:
            row = self._iter_rows[pos]
        else:
            col_arrays = self._ensure_col_arrays()
            vals = [col[pos:pos + 1].tolist()[0] for col in col_arrays]
            row = np.empty(len(vals), dtype=object)
            row[:] = vals
        return Row(row, self._schema, pos)

    def fillna(self, value):
        self._data.fillna(value, inplace = True)
        self.set_refresh_flag()

    def reset_index(self, move_index_to_column = False, directly_modify_current_dataframe = True):
        new_data = self._data.reset_index(
            drop=(not move_index_to_column),
            inplace = directly_modify_current_dataframe
        )
        if not directly_modify_current_dataframe:
            self._data = new_data
        self.set_refresh_flag()
        return self

    def _indexing_column(self, column_name, column_data = None):
        if column_data is None:
            pos = self._schema.get(column_name)
            if pos is not None and (self._col_arrays is not None or self._lazy_slice is not None):
                arr = self._ensure_col_arrays()[pos]
            else:
                arr = self._data[column_name].to_numpy(copy=False)
        else:
            arr = column_data.to_numpy(copy=False) if hasattr(column_data, "to_numpy") else column_data
        n = len(arr)
        indexer = {}
        if n == 0:
            self._column_indexer[column_name] = indexer
            return

        if hasattr(arr, "dtype") and np.issubdtype(arr.dtype, np.integer):
            splits = np.flatnonzero(arr[1:] != arr[:-1]) + 1
            if len(splits) * 4 < n:
                starts = np.concatenate(([0], splits))
                ends = np.concatenate((splits, [n]))
                for val, s, e in zip(arr[starts].tolist(), starts.tolist(), ends.tolist()):
                    run = list(range(s, e))
                    existing = indexer.get(val)
                    if existing is None:
                        indexer[val] = run
                    else:
                        existing.extend(run)
            else:
                for pos, val in enumerate(arr.tolist()):
                    existing = indexer.get(val)
                    if existing is None:
                        indexer[val] = [pos]
                    else:
                        existing.append(pos)
        else:
            na = pd.NA
            nat = pd.NaT
            for pos, val in enumerate(arr):
                if isinstance(val, np.generic):
                    val = val.item()
                if val is None or val is na or val is nat or (isinstance(val, float) and val != val):
                    continue
                existing = indexer.get(val)
                if existing is None:
                    indexer[val] = [pos]
                else:
                    existing.append(pos)
        self._column_indexer[column_name] = indexer

    def search_block_start_end_indices(self, block_id):
        if util.isna(block_id):
            return None

        if isinstance(block_id, str) and block_id.isdigit():
            block_id = int(block_id)

        return list(self._get_index_column_positions("stmt_id", block_id))

    search_block_start_end_indics = search_block_start_end_indices

    def read_block(self, block_id, reset_index = False):
        block_start_end = self.search_block_start_end_indices(block_id)
        if block_start_end is None:
            return []
        if len(block_start_end) != 2:
            util.error_and_quit(f"Failed to find block \"{block_id}\"")
            return []

        block = self.slice(block_start_end[0] + 1, block_start_end[1])
        if reset_index:
            block.reset_index()
        return block

    def read_block_with_block_stmts(self, block_id, reset_index = False):
        block_start_end = self.search_block_start_end_indices(block_id)
        if block_start_end is None:
            return []
        if len(block_start_end) < 2:
            return []

        block = self.slice(block_start_end[0], block_start_end[1] + 1)
        if reset_index:
            block.reset_index()
        return block

    def boundary_of_multi_blocks(self, multi_block_ids):
        ids = [-1]
        for block_id in multi_block_ids:
            if not util.isna(block_id):
                block_start_end = self.search_block_start_end_indices(block_id)
                if block_start_end is not None:
                    ids.extend(block_start_end)
        return max(ids)

    def display(self):
        self.refresh_schema()
        self.refresh_rows()
        if config.DEBUG_FLAG:
            util.debug(self._rows)

    def convert_to_dict_list(self):
        df = self._data
        records = df.to_dict(orient="records")
        cleaned_records = []
        for row in records:
            cleaned_row = {}
            for key, value in row.items():
                if isinstance(value, (list, tuple, dict, set, np.ndarray)) or pd.notnull(value):
                    cleaned_row[key] = value
            cleaned_records.append(cleaned_row)
        return cleaned_records

    def get_schema(self):
        return self._data.columns

    def get_data(self):
        return self._data

    def remove_rows(self, column_name, value):
        self._data = self._data[self._data[column_name] != value]
        self.set_refresh_flag()

class Row:
    __slots__ = ("_row", "_schema", "_index", "_gir_str")

    def __init__(self, row, schema, index):
        object.__setattr__(self, "_row", row)
        object.__setattr__(self, "_schema", schema)
        object.__setattr__(self, "_index", index)
        object.__setattr__(self, "_gir_str", None)

    def __copy__(self):
        new_row = self._row
        new_schema = self._schema
        new_index = self._index
        return Row(new_row, new_schema, new_index)

    copy = __copy__
    clone = __copy__

    def __getattr__(self, item):
        pos = self._schema.get(item)
        if pos is not None:
            return self._row[pos]
        #util.error(f"Failed to obtain key <{item}> from the dataframe row{self._row}")
        return None
    
    def get_whole_str(self):
        results = {}
        for schema_name, pos in self._schema.items():
            if pos != -1:
                results[schema_name] = self._row[pos]
        return str(results)

    def to_dict(self):
        row = self._row
        return {key: row[pos] for key, pos in self._schema.items()}

    def __setattr__(self, name, value):
        if name.startswith("_"):
            object.__setattr__(self, name, value)
        else:
            if name in self._schema:
                pos = self._schema[name]
                self._row[pos] = value
            else:
                new_schema = self._schema.copy()
                if isinstance(self._row, np.ndarray):
                    new_row = list(self._row)
                    new_row.append(value)
                    new_arr = np.empty(len(new_row), dtype=object)
                    new_arr[:] = new_row
                    object.__setattr__(self, "_row", new_arr)
                else:
                    self._row.append(value)
                new_schema[name] = len(self._row) - 1
                object.__setattr__(self, "_schema", new_schema)
                #raise AttributeError(f"Unable to set properties '{name}'")
            object.__setattr__(self, "_gir_str", None)

    def add_new_column(self, column_name, column_data):
        if column_name in self._schema:
            pos = self._schema[column_name]
            self._row[pos] = column_data
        else:
            new_schema = self._schema.copy()
            new_row = list(self._row)
            new_row.append(column_data)
            new_arr = np.empty(len(new_row), dtype=object)
            new_arr[:] = new_row
            object.__setattr__(self, "_row", new_arr)
            new_schema[column_name] = len(new_arr) - 1
            object.__setattr__(self, "_schema", new_schema)
        object.__setattr__(self, "_gir_str", None)

    def __repr__(self):
        return f"Row({self._row})"

    def get_index(self):
        return self._index

    def __len__(self):
        return len(self._row)

    def raw_data(self):
        return self._row

    def __contains__(self, item):
        return item in self._schema

    def __iter__(self):
        return iter(self._row)

    def __eq__(self, other: object) -> bool:
        """定义两个Row实例的相等性：所有核心属性完全一致才视为相等"""
        if not isinstance(other, Row):
            return False  # 非Row实例直接不相等
        if self._index != other._index:
            return False
        if self._schema != other._schema:
            return False
        if isinstance(self._row, np.ndarray) or isinstance(other._row, np.ndarray):
            return np.array_equal(self._row, other._row)
        return self._row == other._row

    def __hash__(self) -> int:
        schema_tuple = tuple(sorted(self._schema.items()))
        if isinstance(self._row, np.ndarray):
            row_tuple = tuple(self._row.tolist())
        else:
            row_tuple = tuple(self._row)
        return hash((self._index, schema_tuple, row_tuple))

class Column(pd.Series):
    def __repr__(self):
        return f"Column(name:{self._column_name}, data:{self._column_data})"

    # def __len__(self):
    #     return len(self._column_data)

    def is_empty(self):
        return len(self) == 0

    def is_available(self):
        return not self.is_empty()

    def isin(self, target_list: list):
        return np.isin(self, target_list)

    def bundle_search(self, value):
        # use it as eq() when the line number exceeds 100,000 lines
        target = self._parent_data_model._column_indexer
        if self._column_name not in target:
            self._parent_data_model._indexing_column(
                self._column_name, self._column_data
            )

        return target[self._column_name].get(value, set())
