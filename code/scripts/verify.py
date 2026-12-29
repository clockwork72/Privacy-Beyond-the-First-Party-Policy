"""Run the CPU review from the release root or any working directory."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]


def run(*args):
    command = "python " + " ".join(args)
    print(f"Running {command}", flush=True)
    log = ROOT / "out/verification.log"
    with log.open("a", encoding="utf-8") as stream:
        stream.write(f"\n$ {command}\n")
        stream.flush()
        result = subprocess.run([sys.executable, *args], cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT)
    if result.returncode:
        print("\n".join(log.read_text(errors="replace").splitlines()[-20:]), file=sys.stderr)
        raise SystemExit(f"Failed at {args[0]}. See {log}")
    if args[0].endswith("check_numbers.py"):
        for line in log.read_text(errors="replace").splitlines():
            if "values match (" in line or "sensitivity including" in line:
                print(line, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--notebooks", action="store_true", help="execute the three notebooks as well")
    args = parser.parse_args()
    start = time.monotonic()
    (ROOT / "out").mkdir(exist_ok=True)
    (ROOT / "out/verification.log").write_text("")
    os.environ["MPLBACKEND"] = "Agg"
    os.environ["PATH"] = str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]
    run("code/scripts/extract_data.py")
    run("code/scripts/compute_numbers.py")
    run("code/scripts/check_numbers.py")
    run("code/scripts/make_figures.py")
    for stem in ("fig_objects_semantic", "fig_categories_semantic"):
        if not (ROOT / f"out/figures/{stem}.pdf").read_bytes().startswith(b"%PDF-"):
            raise ValueError("Invalid PDF " + stem)
    run("code/prompts/unified_prompts.py")
    run("code/scripts/run_pipeline.py", "eval", "--output", "out/regression.json")
    run("code/scripts/synthetic_demo.py")
    run("code/scripts/thresholds.py")
    run("code/scripts/run_benchmark.py", "list")
    run("-m", "unittest", "discover", "-s", "tests", "-v")
    if args.notebooks:
        run("-m", "nbconvert", "--to", "notebook", "--execute", "--output-dir", "out/notebooks",
            *(f"notebooks/RQ{i}.ipynb" for i in (1, 2, 3)))
    print(f"CPU verification passed in {time.monotonic()-start:.1f} s")


if __name__ == "__main__":
    main()
