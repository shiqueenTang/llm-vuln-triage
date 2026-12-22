"""Run a vulntriage module in Python's isolated mode with src/ on sys.path.

    .venv/bin/python -I scripts/isolated.py vulntriage.kb

`python -I` ignores PYTHON* environment variables and user site-packages and
does not put the script's folder on sys.path. We use it for every step that
parses downloaded data. This launcher adds only the repo's src/ folder, so it
works even when the editable-install .pth file is skipped (Python 3.13 on
macOS ignores .pth files that carry the "hidden" file flag).
"""
import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
module = sys.argv[1]
sys.argv = [module] + sys.argv[2:]
runpy.run_module(module, run_name="__main__", alter_sys=True)
