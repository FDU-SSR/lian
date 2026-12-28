"""Background runner for `lian analyze --async`.

Runs the engine as a child process, captures its output in a log file, and writes a
small completion file when it finishes so `lian status` can publish or report the result.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--done", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("no engine command given", file=sys.stderr)
        return 2
    started = time.time()
    with open(args.log, "w", encoding="utf-8") as log:
        try:
            process = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=24 * 3600)
            returncode = process.returncode
            error = ""
        except Exception as exc:  # noqa: BLE001 - always record why the job ended
            returncode = 1
            error = str(exc)
    done = {"returncode": returncode, "finished": time.strftime("%Y-%m-%d %H:%M:%S"),
            "seconds": round(time.time() - started, 1), "error": error}
    done_path = Path(args.done)
    tmp = done_path.with_name(done_path.name + ".tmp")
    tmp.write_text(json.dumps(done, indent=2), encoding="utf-8")
    tmp.replace(done_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
