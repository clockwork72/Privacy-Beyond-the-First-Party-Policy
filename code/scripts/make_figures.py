#!/usr/bin/env python3
"""Regenerate the Section 6 figures from the matrices in out/numbers_archived.json.

    python code/scripts/compute_numbers.py          # writes out/numbers_archived.json
    python code/scripts/make_figures.py             # writes out/figures/*.pdf

The two figure scripts were written to read one JSON per matrix from a
directory, so this exports the matrices in that shape and then runs them
unmodified, which keeps them identical to the scripts that drew the figures
in the paper.
"""
from __future__ import annotations

import json
import os
import runpy
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NUMBERS = REPO / "out" / "numbers_archived.json"
FIGDIR = REPO / "out" / "figures"
MATRIX_DIR = FIGDIR / "deepdive-20260827"  # name the figure scripts expect


def main() -> int:
    if not NUMBERS.exists():
        raise SystemExit("run code/scripts/compute_numbers.py first")
    matrices = json.loads(NUMBERS.read_text())["_matrices"]
    MATRIX_DIR.mkdir(parents=True, exist_ok=True)
    for name, payload in matrices.items():
        (MATRIX_DIR / f"{name}.json").write_text(json.dumps(payload, ensure_ascii=False))
        print(f"  exported {name}.json")

    os.environ.setdefault("MPLBACKEND", "Agg")
    here = REPO / "code" / "figures"
    for script in ("fig_objects_v3.py", "fig_categories_combined.py"):
        src = here / script
        staged = FIGDIR / script
        shutil.copy(src, staged)  # the scripts write next to themselves
        print(f"running {script} ...")
        sys.argv = [str(staged)]
        runpy.run_path(str(staged), run_name="__main__")
        staged.unlink()

    produced = sorted(p.name for p in FIGDIR.glob("*.pdf"))
    print("\nfigures written to", FIGDIR)
    for p in produced:
        print("  ", p)
    if not produced:
        print("  (none — check matplotlib is installed)")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
