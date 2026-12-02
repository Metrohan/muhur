import sys
from pathlib import Path

_MUHUR = str(Path(__file__).resolve().parent.parent / "muhur")
if _MUHUR not in sys.path:
    sys.path.insert(0, _MUHUR)
