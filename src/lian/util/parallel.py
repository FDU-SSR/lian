#!/usr/bin/env python3

import gc
import multiprocessing
import os


_FORK_STATE = None
_FORK_WORKER_FN = None


def can_fork_parallel(cores: int, item_count: int) -> int:
    """Return effective Linux fork worker count for parallel work, or 1 if disabled/unavailable."""
    try:
        req_cores = int(cores or 1)
    except (TypeError, ValueError):
        req_cores = 1
    if (
        os.name != "posix"
        or "fork" not in multiprocessing.get_all_start_methods()
        or req_cores <= 1
        or item_count < 2
    ):
        return 1
    return min(req_cores, item_count)


def partition_lpt(items, weight_fn, num_buckets: int) -> list[list]:
    """Partition items into non-empty buckets balanced by descending weight (Longest-Processing-Time-First)."""
    bucket_count = max(1, int(num_buckets))
    weighted = [(weight_fn(item), idx, item) for idx, item in enumerate(items)]
    weighted.sort(key=lambda entry: (-entry[0], entry[1]))
    bucket_weights = [0] * bucket_count
    buckets = [[] for _ in range(bucket_count)]
    for weight, _, item in weighted:
        target_idx = min(range(bucket_count), key=lambda i: (bucket_weights[i], i))
        buckets[target_idx].append(item)
        bucket_weights[target_idx] += weight
    return [bucket for bucket in buckets if bucket]


def _fork_worker_entry(args):
    worker_idx, num_workers, payload = args
    try:
        import pyarrow as pa
        pa.set_cpu_count(1)
        pa.set_io_thread_count(1)
    except ImportError:
        pass
    return _FORK_WORKER_FN(_FORK_STATE, worker_idx, num_workers, payload)


def run_fork_workers(state, worker_fn, worker_payloads) -> list:
    """Execute worker_fn across Linux fork processes inheriting CoW-frozen read-only state."""
    global _FORK_STATE, _FORK_WORKER_FN
    _FORK_STATE = state
    _FORK_WORKER_FN = worker_fn
    gc.collect()
    gc.freeze()
    try:
        ctx = multiprocessing.get_context("fork")
        args = [
            (idx, len(worker_payloads), payload)
            for idx, payload in enumerate(worker_payloads)
        ]
        with ctx.Pool(processes=len(worker_payloads)) as pool:
            return pool.map(_fork_worker_entry, args)
    finally:
        _FORK_STATE = None
        _FORK_WORKER_FN = None
        gc.unfreeze()


def _dynamic_worker_wrapper(state, worker_idx, num_workers, _payload):
    user_state, items, cursor, user_fn = state
    total = len(items)

    def _iter_items():
        while True:
            with cursor.get_lock():
                idx = cursor.value
                if idx >= total:
                    break
                cursor.value = idx + 1
            yield items[idx]

    return user_fn(user_state, worker_idx, num_workers, _iter_items())


def run_fork_dynamic(state, items, worker_fn, num_workers: int) -> list:
    """Execute worker_fn across num_workers forked workers pulling items dynamically."""
    ctx = multiprocessing.get_context("fork")
    cursor = ctx.Value("i", 0)
    wrapped_state = (state, items, cursor, worker_fn)
    return run_fork_workers(
        wrapped_state,
        _dynamic_worker_wrapper,
        [None] * num_workers,
    )
