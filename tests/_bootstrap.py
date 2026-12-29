#!/usr/bin/env python3
import builtins
import os
import sys
import tempfile
from pathlib import Path

if not hasattr(builtins, "profile"):
    builtins.profile = lambda func: func

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_PATH = str(REPO_ROOT / "src")
if SRC_PATH not in sys.path:
    sys.path.insert(0, SRC_PATH)

TEST_DIR = str(REPO_ROOT / "tests")
FIXTURES_DIR = str(REPO_ROOT / "tests" / "fixtures")
SAMPLES_DIR = str(REPO_ROOT / "tests" / "samples")
TMP_DIR = tempfile.gettempdir()
OUTPUT_DIR = os.path.join(TMP_DIR, "lian_workspace")
