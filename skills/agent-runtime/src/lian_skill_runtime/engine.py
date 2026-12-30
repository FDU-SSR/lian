"""Run the unmodified Lian engine and adapt its inputs and output paths."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

_BUNDLED_ENGINE_ROOT = Path(__file__).resolve().parent / "engine"
_PARENTS = Path(__file__).resolve().parents
_CHECKOUT_ENGINE_ROOT = _PARENTS[4] if len(_PARENTS) > 4 else _BUNDLED_ENGINE_ROOT
ENGINE_ROOT = (
    _BUNDLED_ENGINE_ROOT
    if (_BUNDLED_ENGINE_ROOT / "src" / "lian" / "__init__.py").is_file()
    else (
        _CHECKOUT_ENGINE_ROOT
        if (_CHECKOUT_ENGINE_ROOT / "src" / "lian" / "__init__.py").is_file()
        else _BUNDLED_ENGINE_ROOT
    )
)


def load_engine() -> None:
    """Load the bundled engine under the namespace its own modules use."""
    location = ENGINE_ROOT / "src" / "lian" / "__init__.py"
    existing = sys.modules.get("lian")
    if existing is not None:
        if getattr(existing, "__file__", None) != str(location):
            raise ImportError("A different Lian engine is already loaded in this process.")
        return
    spec = spec_from_file_location("lian", location)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load the bundled Lian engine from {location}.")
    engine = module_from_spec(spec)
    sys.modules["lian"] = engine
    try:
        spec.loader.exec_module(engine)
    except BaseException:
        del sys.modules["lian"]
        raise


def engine_main_path(root: Path = ENGINE_ROOT) -> Path:
    return root / "src" / "lian" / "main.py"


def _engine_python(root: Path = ENGINE_ROOT) -> str:
    venv_py = root / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if venv_py.is_file() and os.access(venv_py, os.X_OK):
        return str(venv_py)
    return sys.executable


def engine_environment(root: Path = ENGINE_ROOT) -> dict[str, str]:
    # Use the selected checkout even when the caller has a different Lian on PYTHONPATH.
    env = dict(os.environ, PYTHONPATH=str(root / "src"), PYTHONUTF8="1")
    for var in (
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "MKL_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
        "VECLIB_MAXIMUM_THREADS",
        "ARROW_NUM_THREADS",
        "ARROW_IO_THREADS",
    ):
        env.setdefault(var, "1")
    env.setdefault("LIAN_MAX_GLOBAL_SECONDS", "45")
    return env


def is_parser_available(language: str, key: str | None = None) -> bool:
    load_engine()
    from lian.config import config, lang_config
    from lian_skill_runtime.platform_rules import parser_path

    so_file = str(parser_path(Path(config.LANG_SO_DIR), language, key))
    return bool(lang_config.is_language_available(language, so_path=so_file))


def _stage_input(path: Path, directory: Path, language: str, scan: dict) -> dict[str, str]:
    from lian_skill_runtime.agent.languages import extensions_for, scan_files

    files = scan_files(path, extensions_for(language), include=scan.get("include"),
                       respect_gitignore=scan.get("respect_gitignore", True))
    if not files:
        raise ValueError(f"No {language} source files selected in {path}.")
    originals = {}
    for source in files:
        target = directory / source.relative_to(path) if path.is_dir() else directory
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        originals[str(target.resolve())] = str(source.resolve())
    return originals


def _settings(options: dict, scratch: Path, originals: dict[str, str]) -> tuple[Path, Path | None]:
    default = options.get("default_settings")
    baseline = Path(default).expanduser().resolve() if default else ENGINE_ROOT / "default_settings"
    extra = options.get("additional_settings")
    if not extra:
        return ENGINE_ROOT, baseline if default else None

    import yaml

    additional = Path(extra).expanduser().resolve()
    settings = shutil.copytree(baseline, scratch / "settings")
    staged_paths = {original: staged for staged, original in originals.items()}

    def merge(filename: str, target: Path) -> None:
        base = yaml.safe_load(target.read_text(encoding="utf-8")) if target.is_file() else []
        injected = yaml.safe_load((additional / filename).read_text(encoding="utf-8")) or []
        for group in injected:
            if not isinstance(group, dict):
                continue
            for rule in group.get("rules") or []:
                original = rule.get("unit_path")
                if original in staged_paths:
                    rule["unit_path"] = staged_paths[original]
        target.write_text(yaml.safe_dump([*(base or []), *injected], sort_keys=False),
                          encoding="utf-8")

    for filename in (
        "source.yaml",
        "sink.yaml",
        "propagation.yaml",
        "entry.yaml",
        "icall.yaml",
        "source_from_code.yaml",
        "sink_from_code.yaml",
    ):
        if (additional / filename).is_file():
            merge(filename, settings / filename)
    return ENGINE_ROOT, settings


def _restore_original_paths(results: Path, originals: dict[str, str]) -> None:
    # Direct-source mode can store the staged path in both columns.
    import sqlite3
    load_engine()
    from lian.config.config import FRONTEND_DIR, METADATA_DB_PATH, MODULE_SYMBOLS_PATH

    path_map = dict(originals)

    def _resolve_original(value):
        if not isinstance(value, str) or not value:
            return value
        if value in originals:
            return originals[value]
        return originals.get(str(Path(value).resolve()), value)

    def _record_alias(alias_path, target_path) -> None:
        if (
            isinstance(alias_path, str) and alias_path
            and isinstance(target_path, str) and target_path
            and alias_path != target_path
        ):
            path_map[alias_path] = target_path
            path_map[str(Path(alias_path).resolve())] = target_path

    db_path = results / METADATA_DB_PATH
    if db_path.is_file():
        conn = sqlite3.connect(str(db_path), timeout=30.0)
        try:
            rows = conn.execute(
                "SELECT module_id, original_path, unit_path FROM module_symbols"
            ).fetchall()
            updates = []
            for module_id, orig_path, unit_path in rows:
                new_orig = _resolve_original(orig_path)
                new_unit = _resolve_original(unit_path)
                _record_alias(orig_path, new_orig)
                _record_alias(unit_path, new_orig)
                if new_orig != orig_path or new_unit != unit_path:
                    updates.append((new_orig, new_unit, module_id))
            if updates:
                conn.executemany(
                    "UPDATE module_symbols SET original_path = ?, unit_path = ? WHERE module_id = ?",
                    updates,
                )
                conn.commit()
        finally:
            conn.close()
    else:
        import pandas as pd
        table = results / FRONTEND_DIR / MODULE_SYMBOLS_PATH
        frame = pd.read_feather(table)
        orig_col = frame["original_path"] if "original_path" in frame else ()
        unit_col = frame["unit_path"] if "unit_path" in frame else ()
        for orig_path, unit_path in zip(orig_col, unit_col):
            new_orig = _resolve_original(orig_path)
            _record_alias(orig_path, new_orig)
            _record_alias(unit_path, new_orig)
        for column in ("original_path", "unit_path"):
            if column in frame:
                frame[column] = frame[column].map(_resolve_original)
        frame.to_feather(table)

    taint_json = results / "taint" / "taint_data_flow.json"
    if taint_json.is_file():
        import json

        def _map_path(value):
            if not isinstance(value, str) or not value:
                return value
            if value in path_map:
                return path_map[value]
            resolved = str(Path(value).resolve())
            return path_map.get(resolved, value)

        flows = json.loads(taint_json.read_text(encoding="utf-8"))
        changed = False
        for flow in flows if isinstance(flows, list) else ():
            if not isinstance(flow, dict):
                continue
            for key in ("source_file_path", "sink_file_path"):
                old_val = flow.get(key)
                new_val = _map_path(old_val)
                if new_val != old_val:
                    flow[key] = new_val
                    changed = True
            for step in flow.get("data_flow") or ():
                if not isinstance(step, dict):
                    continue
                old_val = step.get("file_path")
                new_val = _map_path(old_val)
                if new_val != old_val:
                    step["file_path"] = new_val
                    changed = True
            for guard in flow.get("guards_on_path") or ():
                if not isinstance(guard, dict):
                    continue
                old_val = guard.get("file_path")
                new_val = _map_path(old_val)
                if new_val != old_val:
                    guard["file_path"] = new_val
                    changed = True
        if changed:
            taint_json.write_text(json.dumps(flows, ensure_ascii=False, indent=2), encoding="utf-8")


def run_analysis(path: str, language: str, results: str, options: dict, scan: dict,
                 timeout: int, *, log_stream=None) -> subprocess.CompletedProcess:
    # The legacy engine skips inputs whose absolute path contains "lian_workspace".
    # Use system scratch space independently of the user's saved results directory.
    with tempfile.TemporaryDirectory(prefix="lian-input-") as directory:
        scratch = Path(directory)
        original = Path(path).resolve()
        scope_files = [str(p).strip() for p in (options.get("scope_files") or []) if str(p).strip()]
        entry_methods = [str(m).strip() for m in (options.get("entry_methods") or []) if str(m).strip()]
        use_zero_copy = bool(
            scope_files and original.is_dir() and "lian_workspace" not in original.parts
        )
        if use_zero_copy:
            target_input = original
            originals: dict[str, str] = {}
        else:
            staged = scratch / "input" / (original.name or "project")
            originals = _stage_input(original, staged, language, scan)
            target_input = staged
        root, settings = _settings(options, scratch, originals)
        use_incremental = bool(
            options.get("incremental") and (Path(results) / "frontend").is_dir()
        )
        command = [_engine_python(root), str(engine_main_path(root)), "run", "-l", language]
        if not options.get("enable_extern_mocks"):
            command.append("--nomock")
        if log_stream is None:
            command.append("-q")
        command.extend(["--incremental", "-w", results] if use_incremental else ["-f", "-w", results])
        if settings:
            command.extend(("--default-settings", str(settings)))
        if options.get("enable_p2"):
            command.append("--enable-p2")
        max_es = int(options.get("max_entry_seconds", 0) or 0)
        max_tc = int(options.get("max_total_context", 0) or 0)
        if options.get("enable_context_budget") or max_es > 0 or max_tc > 0:
            command.append("--enable-context-budget")
        if options.get("cores", 1) != 1:
            command.extend(("-c", str(options["cores"])))
        for sf in scope_files:
            command.extend(("--scope-files", sf))
        if scope_files:
            command.extend(("--scope-hops", str(max(0, int(options.get("scope_hops", 1))))))
            command.extend(("--max-scope-files", str(max(1, int(options.get("max_scope_files", 60))))))
            inc_sibs = int(options.get("include_sibling_files", 0) or 0)
            if inc_sibs > 0:
                command.extend(("--include-sibling-files", str(inc_sibs)))
        for em in entry_methods:
            command.extend(("--entry-methods", em))
        if options.get("auto_entry_on_scope"):
            command.append("--auto-entry-on-scope")
        max_auto = options.get("max_auto_entries")
        if max_auto is not None and int(max_auto) >= 0:
            command.extend(("--max-auto-entries", str(int(max_auto))))
        if max_es > 0:
            command.extend(("--max-entry-seconds", str(max_es)))
        max_gs = int(options.get("max_global_seconds", 0) or 0)
        if max_gs > 0:
            command.extend(("--max-global-seconds", str(max_gs)))
        if max_tc > 0:
            command.extend(("--max-total-context", str(max_tc)))
        if options.get("taint_entry_params"):
            command.append("--taint-entry-params")
        command.append(str(target_input))
        output = ({"stdout": log_stream, "stderr": subprocess.STDOUT}
                  if log_stream is not None else {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE})
        popen_kwargs: dict = {"cwd": root, "env": engine_environment(root), "text": True, **output}
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(command, **popen_kwargs)
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name != "nt":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                proc.kill()
            proc.communicate()
            raise
        completed = subprocess.CompletedProcess(command, proc.returncode, stdout, stderr)
        if completed.returncode == 0 and originals:
            _restore_original_paths(Path(results), originals)
        return completed
