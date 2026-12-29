#!/usr/bin/env python3
"""Inspect benchmark summaries or call an optional model on a local manifest."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DATA = REPO / "data" / "raw"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _bootstrap  # noqa: E402,F401  (puts code/pipeline on sys.path)

PUBLISHED = {
    "A1": ("complete pipeline, 20 constructed pairs", {"recall": 93.1, "precision": 98.9, "f1": 0.959}),
    "A4": ("extraction + patterns only", {"f1": 0.887}),
    "A6a": ("PoliGraph-er extractor", {"recall": 13.2, "f1": 0.231}),
    "A7-gemma-4-31b": ("Gemma 4 31B, LLM only", {"f1": 0.901}),
    "A7-qwen3-vl-32b": ("Qwen3-VL-32B, LLM only", {"f1": 0.858}),
    "A7-gpt-oss-20b": ("GPT-OSS-20B, LLM only", {"f1": 0.757}),
    "A7-gpt-oss-120b": ("GPT-OSS-120B, LLM only", {"f1": 0.930}),
    "A8-gpt-oss-20b": ("GPT-OSS-20B as verifier", {"f1": 0.942}),
    "A8-gpt-oss-120b": ("GPT-OSS-120B as verifier", {"f1": 0.962}),
    "A8-qwen3-vl-32b": ("Qwen3-VL-32B as verifier", {"f1": 0.959}),
}


def cmd_list() -> int:
    bench = json.loads((DATA / "benchmark_table.json").read_text())["halves"]["ALL"]["metrics"]
    print(f"{'row':22s}{'what it is':40s}{'published F1':>13}")
    for row, (desc, vals) in PUBLISHED.items():
        got = bench.get(row, {}).get("f1")
        print(f"{row:22s}{desc:40s}{(vals.get('f1') or '-'):>13}"
              + ("" if got is None else f"   (in shipped table: {got:.4f})"))
    for path in sorted((DATA / "stage11").glob("*/scores.json")):
        scores = json.loads(path.read_text())
        count = sum(run != "missing" for row in scores for run in row["runs"])
        print(f"{path.parent.name} recorded {count} of 48 requests in the shortest and longest bins.")
    return 0


def cmd_long(a: argparse.Namespace) -> int:
    import direct as D  # the Stage-3 prompt and parser, vendored

    pairs = json.loads(a.manifest.read_text())["pairs"]
    if not pairs or a.runs < 1 or a.max_tokens < 1:
        raise SystemExit("Expected at least one pair, run and output token")
    if len({p["pair_id"] for p in pairs}) != len(pairs):
        raise SystemExit("Each pair needs a unique pair_id")
    import hashlib
    identity = hashlib.sha256(a.manifest.read_bytes())
    for pair in pairs:
        for side in ("fp", "tp"):
            identity.update(Path(pair[side]["file"]).read_bytes())
    identity.update(str((D.PROMPT, a.base_url, a.max_tokens, a.model)).encode())
    out = a.out / (a.model.replace("/", "_").strip(".") or "model") / identity.hexdigest()[:12]
    out.mkdir(parents=True, exist_ok=True)
    resf = out / "outputs.jsonl"
    done = set()
    if resf.exists():
        for line in resf.read_text().splitlines():
            r = json.loads(line)
            if not r.get("error") and r.get("parse_ok"):
                done.add((r["pair_id"], r["run"]))
    failed = 0

    def call(prompt: str) -> dict:
        body = json.dumps({"model": a.model, "messages": [{"role": "user", "content": prompt}],
                           "temperature": 0.0, "max_tokens": a.max_tokens}).encode()
        req = urllib.request.Request(a.base_url.rstrip("/") + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=1800) as fh:
            return json.loads(fh.read())

    todo = [(p, r) for r in range(a.runs) for p in pairs if (p["pair_id"], r) not in done]
    print(f"{len(todo)} requests ({len(pairs)} pairs x {a.runs} runs) -> {resf}")
    with resf.open("a") as fh:
        for i, (p, run) in enumerate(todo, 1):
            prompt = D.PROMPT.format(site=p["site"], vendor=p["vendor_name"],
                                     fp_text=Path(p["fp"]["file"]).read_text().strip(),
                                     tp_text=Path(p["tp"]["file"]).read_text().strip())
            t0 = time.time()
            content, err = "", None
            try:
                resp = call(prompt)
                choice = resp["choices"][0]
                if choice.get("finish_reason") == "length":
                    err = "truncated"
                content = choice["message"].get("content") or ""
            except Exception as exc:  # noqa: BLE001 - recorded, not raised
                err = type(exc).__name__
            found = None if err else D.parse(content)
            failed += int(found is None)
            fh.write(json.dumps({"pair_id": p["pair_id"], "run": run, "model": a.model,
                                 "prompt_version": D.PROMPT_VERSION, "error": err,
                                 "parse_ok": found is not None, "findings": found or [],
                                 "latency_s": round(time.time() - t0, 2)}) + "\n")
            fh.flush()
            print(f"  [{i}/{len(todo)}] {p['pair_id']} run={run} "
                  f"{'ok' if err is None and found is not None else 'FAILED'}")
    print("Run log", resf)
    return int(failed > 0)


def cmd_score(a):
    latest = {}
    for line in (a.run / "outputs.jsonl").read_text().splitlines():
        row = json.loads(line)
        latest[row["pair_id"], row["run"]] = row
    ok = sum(not r["error"] and r["parse_ok"] for r in latest.values())
    print(f"{ok}/{len(latest)} requests parsed. This checks completion only.")
    return int(not latest or ok != len(latest))


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    lg = sub.add_parser("long")
    lg.add_argument("--model", required=True)
    lg.add_argument("--base-url", default=os.environ.get("LLM_BASE_URL", "http://127.0.0.1:8080/v1"))
    lg.add_argument("--runs", type=int, default=3)
    lg.add_argument("--max-tokens", type=int, default=16384)
    lg.add_argument("--manifest", type=Path, default=REPO / "out/synthetic.json")
    lg.add_argument("--out", type=Path, default=REPO / "out" / "bench")
    sc = sub.add_parser("score")
    sc.add_argument("--run", type=Path, required=True)
    a = ap.parse_args()
    if a.cmd == "list":
        return cmd_list()
    if a.cmd == "long":
        return cmd_long(a)
    return cmd_score(a)


if __name__ == "__main__":
    raise SystemExit(main())
