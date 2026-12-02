"""Launcher shim for Mühür (autofill_bridge)."""
from pathlib import Path
import sys

_SRC = str(Path(__file__).resolve().parent / "muhur")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from muhur.autofill_bridge import *  # noqa: E402, F403
from muhur.autofill_bridge import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
