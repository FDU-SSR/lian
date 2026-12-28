"""Background runner for `lian analyze --async`.

Runs the engine as a child process, captures its output in a log file, and writes a
small completion file when it finishes so `lian status` can publish or report the result.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from lian_skill_runtime.engine import run_analysis


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("job", type=Path)
    args = parser.parse_args()
    job = json.loads(args.job.read_text(encoding="utf-8"))
    started = time.time()
    with open(job["log"], "w", encoding="utf-8") as log:
        try:
            process = run_analysis(job["path"], job["language"], job["results"], job["options"],
                                   job["scan"], job["timeout"], log_stream=log)
            returncode = process.returncode
            error = ""
        except Exception as exc:  # noqa: BLE001 - always record why the job ended
            returncode = 1
            error = str(exc)
    done = {"returncode": returncode, "finished": time.strftime("%Y-%m-%d %H:%M:%S"),
            "seconds": round(time.time() - started, 1), "error": error}
    done_path = Path(job["done"])
    tmp = done_path.with_name(done_path.name + ".tmp")
    tmp.write_text(json.dumps(done, indent=2), encoding="utf-8")
    tmp.replace(done_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
