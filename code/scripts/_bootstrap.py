"""Put the vendored pipeline on sys.path.

The pipeline modules are vendored byte-identical to the commit that produced
the reported verdicts, so they use flat imports (``from config import ...``)
exactly as they did on the cluster. Importing this module makes those work
without editing any of them.
"""
import sys
from pathlib import Path

PIPELINE = Path(__file__).resolve().parents[1] / "pipeline"
if str(PIPELINE) not in sys.path:
    sys.path.insert(0, str(PIPELINE))

COMMIT = (PIPELINE / "COMMIT").read_text().strip()
