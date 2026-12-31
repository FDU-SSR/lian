#!/usr/bin/env python3

from contextlib import contextmanager
import json
import math
import os
import sqlite3
import threading

import numpy

from lian.util import util


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS kv_store (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS module_symbols (
    module_id INTEGER PRIMARY KEY,
    unit_id INTEGER,
    symbol_name TEXT,
    unit_ext TEXT,
    lang TEXT,
    parent_module_id INTEGER,
    symbol_type INTEGER,
    unit_path TEXT,
    original_path TEXT,
    is_extern INTEGER,
    exported_name TEXT,
    hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_module_symbols_type ON module_symbols(symbol_type);
CREATE INDEX IF NOT EXISTS idx_module_symbols_parent ON module_symbols(parent_module_id);
CREATE INDEX IF NOT EXISTS idx_module_symbols_hash ON module_symbols(hash);

CREATE TABLE IF NOT EXISTS stmt_to_scope (
    stmt_id INTEGER PRIMARY KEY,
    scope_id INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS unit_stmt_ranges (
    unit_id INTEGER PRIMARY KEY,
    min_stmt_id INTEGER NOT NULL,
    max_stmt_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_unit_stmt_ranges_bounds ON unit_stmt_ranges(min_stmt_id, max_stmt_id);

CREATE TABLE IF NOT EXISTS one_to_many_int (
    map_name TEXT NOT NULL,
    one_id INTEGER NOT NULL,
    many_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_o2m_int_one ON one_to_many_int(map_name, one_id);
CREATE INDEX IF NOT EXISTS idx_o2m_int_many ON one_to_many_int(map_name, many_id);

CREATE TABLE IF NOT EXISTS name_to_id_map (
    map_name TEXT NOT NULL,
    name TEXT NOT NULL,
    item_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_name_id_name ON name_to_id_map(map_name, name);
CREATE INDEX IF NOT EXISTS idx_name_id_item ON name_to_id_map(map_name, item_id);

CREATE TABLE IF NOT EXISTS class_methods (
    unit_id INTEGER NOT NULL,
    class_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    stmt_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_class_methods_class ON class_methods(class_id);
CREATE INDEX IF NOT EXISTS idx_class_methods_stmt ON class_methods(stmt_id);

CREATE TABLE IF NOT EXISTS entry_points (
    method_id INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS call_graph_edges (
    phase TEXT NOT NULL,
    source_method_id INTEGER NOT NULL,
    target_method_id INTEGER NOT NULL,
    stmt_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cg_src ON call_graph_edges(phase, source_method_id);
CREATE INDEX IF NOT EXISTS idx_cg_dst ON call_graph_edges(phase, target_method_id);

CREATE TABLE IF NOT EXISTS call_paths_p3 (
    path_id INTEGER PRIMARY KEY,
    entry_point_id INTEGER NOT NULL,
    path_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_call_paths_entry ON call_paths_p3(entry_point_id);

CREATE TABLE IF NOT EXISTS call_path_sites (
    path_id INTEGER NOT NULL,
    step_idx INTEGER NOT NULL,
    entry_point_id INTEGER NOT NULL,
    caller_id INTEGER NOT NULL,
    call_stmt_id INTEGER NOT NULL,
    callee_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cp_sites_caller ON call_path_sites(caller_id);
CREATE INDEX IF NOT EXISTS idx_cp_sites_callee ON call_path_sites(callee_id);
CREATE INDEX IF NOT EXISTS idx_cp_sites_entry ON call_path_sites(entry_point_id);

CREATE TABLE IF NOT EXISTS import_graph_edges (
    parent_node INTEGER NOT NULL,
    child_node INTEGER NOT NULL,
    edge_type INTEGER,
    real_name TEXT,
    site INTEGER,
    symbol_type INTEGER
);
CREATE INDEX IF NOT EXISTS idx_imp_edges_parent ON import_graph_edges(parent_node);

CREATE TABLE IF NOT EXISTS import_graph_nodes (
    symbol_id INTEGER PRIMARY KEY,
    unit_id INTEGER,
    scope_id INTEGER,
    symbol_type INTEGER,
    symbol_name TEXT
);

CREATE TABLE IF NOT EXISTS import_deps (
    unit_id INTEGER NOT NULL,
    imported_unit_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_imp_deps_unit ON import_deps(unit_id);

CREATE TABLE IF NOT EXISTS type_graph_edges (
    type_id INTEGER NOT NULL,
    parent_type_id INTEGER NOT NULL,
    name TEXT,
    parent_pos INTEGER,
    parent_name TEXT
);
CREATE INDEX IF NOT EXISTS idx_type_edges_name ON type_graph_edges(name);
CREATE INDEX IF NOT EXISTS idx_type_edges_parent_name ON type_graph_edges(parent_name);

CREATE TABLE IF NOT EXISTS method_internal_callees (
    method_id INTEGER NOT NULL,
    callee_type INTEGER NOT NULL,
    stmt_id INTEGER NOT NULL,
    callee_symbol_id INTEGER NOT NULL,
    callee_symbol_index INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_internal_callees_method ON method_internal_callees(method_id);

CREATE TABLE IF NOT EXISTS method_def_use_summary (
    method_id INTEGER PRIMARY KEY,
    parameter_symbol_ids TEXT NOT NULL,
    local_symbol_ids TEXT NOT NULL,
    defined_external_symbol_ids TEXT NOT NULL,
    used_external_symbol_ids TEXT NOT NULL,
    return_symbol_ids TEXT NOT NULL,
    this_symbol_id INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS method_summaries (
    kind TEXT NOT NULL,
    record_key TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (kind, record_key)
);

CREATE TABLE IF NOT EXISTS loader_bundle_index (
    loader_name TEXT NOT NULL,
    key_kind INTEGER NOT NULL,
    item_key TEXT NOT NULL,
    bundle_id INTEGER NOT NULL,
    PRIMARY KEY (loader_name, key_kind, item_key)
) WITHOUT ROWID;
"""


def clean_val(v):
    if v is None:
        return None
    if isinstance(v, str):
        return v
    if isinstance(v, (bool, numpy.bool_)):
        return bool(v)
    if isinstance(v, (int, numpy.integer)):
        return int(v)
    if isinstance(v, (float, numpy.floating)):
        fv = float(v)
        return None if math.isnan(fv) else fv
    if isinstance(v, numpy.ndarray):
        return v.tolist()
    if util.isna(v):
        return None
    return v


def to_int(v, default=-1):
    cv = clean_val(v)
    if cv is None or cv == "":
        return default
    return int(cv)


def to_json_safe(value):
    if value is None:
        return None
    if isinstance(value, (bool, numpy.bool_)):
        return bool(value)
    if isinstance(value, (int, numpy.integer)):
        return int(value)
    if isinstance(value, (float, numpy.floating)):
        fv = float(value)
        return None if (math.isnan(fv) or math.isinf(fv)) else fv
    if isinstance(value, numpy.ndarray):
        return [to_json_safe(x) for x in value.tolist()]
    if isinstance(value, (set, frozenset, tuple)):
        return [to_json_safe(x) for x in value]
    if isinstance(value, list):
        return [to_json_safe(x) for x in value]
    if isinstance(value, dict):
        return {str(k): to_json_safe(v) for k, v in value.items()}
    return str(value)


def dumps_json(value) -> str:
    return json.dumps(to_json_safe(value), separators=(",", ":"))


class _WriteSession:
    def __init__(self, store: "MetadataStore"):
        self._store = store

    def conn(self) -> sqlite3.Connection:
        return self._store.get_write_conn()


class MetadataStore:
    """Fork-safe SQLite store for workspace metadata and loader bundle indexes."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._active_conn = None
        self._active_pid = None
        self._active_tid = None
        self._active_readonly = False
        self._session_depth = 0
        self._schema_ready = False
        self._local = threading.local()
        self._conn_list: list[sqlite3.Connection] = []
        self._conn_gen = 0
        self._lazy_read_pid = None
        self._conn_lock = threading.Lock()
        self._session_lock = threading.RLock()
        self._write_lock = threading.RLock()

    def __del__(self):
        try:
            self.close()
        except (sqlite3.Error, AttributeError, TypeError):
            pass

    def close(self):
        lock = getattr(self, "_conn_lock", None)
        if lock is None:
            return
        with lock:
            conns = list(self._conn_list)
            pid = self._lazy_read_pid
            self._conn_list.clear()
            self._conn_gen += 1
            self._lazy_read_pid = None
        if pid == os.getpid():
            for conn in conns:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

    def exists(self) -> bool:
        return os.path.isfile(self.db_path)

    def _reset_if_forked(self):
        cur_pid = os.getpid()
        if self._active_pid is not None and self._active_pid != cur_pid:
            self._active_conn = None
            self._active_pid = None
            self._active_tid = None
            self._active_readonly = False
            self._session_depth = 0
        if self._lazy_read_pid is not None and self._lazy_read_pid != cur_pid:
            self._local = threading.local()
            self._conn_list = []
            self._conn_gen += 1
            self._lazy_read_pid = None
            self._conn_lock = threading.Lock()
            self._session_lock = threading.RLock()
            self._write_lock = threading.RLock()

    def _ensure_schema(self, conn: sqlite3.Connection):
        conn.executescript(_SCHEMA_SQL)
        self._schema_ready = True

    def _open_write_conn(self) -> sqlite3.Connection:
        self.close()
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            self._ensure_schema(conn)
            conn.execute("BEGIN IMMEDIATE")
        except BaseException:
            conn.close()
            raise
        self._active_conn = conn
        self._active_pid = os.getpid()
        self._active_tid = threading.get_ident()
        self._active_readonly = False
        return conn

    def get_write_conn(self) -> sqlite3.Connection:
        self._reset_if_forked()
        cur_pid = os.getpid()
        tid = threading.get_ident()
        with self._session_lock:
            is_owner = (
                self._active_conn is not None
                and self._active_pid == cur_pid
                and self._active_tid == tid
            )
            if is_owner and not self._active_readonly:
                return self._active_conn
            return self._open_write_conn()

    @contextmanager
    def write_session(self):
        self._reset_if_forked()
        cur_pid = os.getpid()
        tid = threading.get_ident()
        with self._write_lock:
            with self._session_lock:
                is_owner = (
                    self._active_pid == cur_pid
                    and self._active_tid == tid
                )
                if self._session_depth > 0 and not self._active_readonly and is_owner:
                    self._session_depth += 1
                    reentered = True
                else:
                    if self._active_conn is not None and self._active_readonly and is_owner:
                        raise RuntimeError("Cannot start write_session inside an active read_session")
                    if self._session_depth > 0 and not is_owner:
                        raise RuntimeError("Cannot start write_session while another thread owns an active session")
                    self._active_pid = cur_pid
                    self._active_tid = tid
                    self._active_readonly = False
                    self._session_depth = 1
                    reentered = False
            if reentered:
                try:
                    yield _WriteSession(self)
                finally:
                    with self._session_lock:
                        self._session_depth -= 1
                return

            exc_occurred = False
            try:
                yield _WriteSession(self)
            except BaseException:
                exc_occurred = True
                raise
            finally:
                with self._session_lock:
                    conn = self._active_conn
                    self._active_conn = None
                    self._active_pid = None
                    self._active_tid = None
                    self._active_readonly = False
                    self._session_depth = 0
                if conn is not None:
                    try:
                        if exc_occurred:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                        elif conn.in_transaction:
                            conn.execute("COMMIT")
                    finally:
                        conn.close()

    @contextmanager
    def read_session(self):
        self._reset_if_forked()
        cur_pid = os.getpid()
        tid = threading.get_ident()
        isolated_conn = None
        conn = None
        with self._session_lock:
            is_owner = (
                self._active_conn is not None
                and self._active_pid == cur_pid
                and self._active_tid == tid
            )
            if self._session_depth > 0 and is_owner:
                self._session_depth += 1
                mode = "reenter"
                conn = self._active_conn
            elif not self.exists():
                mode = "none"
            elif self._session_depth > 0 or self._active_conn is not None:
                mode = "isolated"
            else:
                mode = "primary"
                conn = sqlite3.connect(self.db_path, timeout=30.0)
                self._active_conn = conn
                self._active_pid = cur_pid
                self._active_tid = tid
                self._active_readonly = True
                self._session_depth = 1

        if mode == "reenter":
            try:
                yield conn
            finally:
                with self._session_lock:
                    self._session_depth -= 1
            return
        if mode == "none":
            yield None
            return
        if mode == "isolated":
            isolated_conn = sqlite3.connect(self.db_path, timeout=30.0)
            try:
                isolated_conn.execute("PRAGMA query_only=ON")
                yield isolated_conn
            finally:
                isolated_conn.close()
            return
        try:
            yield conn
        finally:
            with self._session_lock:
                self._active_conn = None
                self._active_pid = None
                self._active_tid = None
                self._active_readonly = False
                self._session_depth = 0
            conn.close()

    def query_conn(self):
        """Return a fork- and thread-safe cached read-only SQLite connection for lazy point queries."""
        self._reset_if_forked()
        cur_pid = os.getpid()
        tid = threading.get_ident()
        with self._session_lock:
            if (
                self._active_conn is not None
                and self._active_pid == cur_pid
                and self._active_tid == tid
            ):
                return self._active_conn
        local = self._local
        with self._conn_lock:
            gen = self._conn_gen
            existing = getattr(local, "conn", None)
            if existing is not None and getattr(local, "gen", -1) == gen:
                return existing
            if not self.exists():
                return None
            conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
            try:
                conn.execute("PRAGMA query_only=ON")
            except BaseException:
                conn.close()
                raise
            local.conn = conn
            local.gen = gen
            self._conn_list.append(conn)
            self._lazy_read_pid = cur_pid
            return conn

    def get_read_conn(self):
        return self.query_conn()

    def get_kv(self, key: str):
        with self.read_session() as conn:
            if conn is None:
                return None
            row = conn.execute("SELECT value FROM kv_store WHERE key = ?", (key,)).fetchone()
            return json.loads(row[0]) if row is not None else None

    def set_kv(self, key: str, value):
        with self.write_session() as sess:
            conn = sess.conn()
            conn.execute(
                "INSERT OR REPLACE INTO kv_store(key, value) VALUES (?, ?)",
                (key, dumps_json(value)),
            )
