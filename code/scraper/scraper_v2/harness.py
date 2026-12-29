"""
scraper_v2.harness - site-sharded Slurm-array runner with idempotent resume.

One invocation = one array task = one shard. Reads a site manifest, selects this
shard's sites, SKIPS any site already completed in a prior run (resume, no
re-fetch), processes the rest through ``pipeline.process_site``, and appends each
validated SiteRecord to this shard's JSONL via ``io.ShardWriter``.

Resume contract (FND-2 criterion 1/3): completed sites are read from the run
output directory (io.completed_sites) BEFORE any fetch. A site already present
with a terminal status is logged "skip-resume" and NEVER re-fetched. This is the
property the adversarial verifier kills mid-run to refute.

CLI:
  python -m scraper_v2.harness --manifest M.json --out OUT --shard K --nshards N
      [--quarantine quarantine.json] [--vantage ...] [--slurm-job ID] [--node H]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

try:
    from scraper_v2 import engines, io, pipeline, schema
except ImportError:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import engines, io, pipeline, schema  # type: ignore


def _log(shard: int, msg: str) -> None:
    """Structured per-task log line (stdout -> Slurm per-task log file)."""
    print(f"[shard {shard:03d}] {schema.utc_now_iso()} {msg}", flush=True)


def _engine_config_snapshot(cfg: engines.EngineConfig, *, consent_capture: bool) -> dict:
    """A reproducible snapshot of the run config (P1-6 criterion 1: config snapshot, F34/F35).

    Renders the (frozen) EngineConfig + the harness-level toggles to plain JSON-able values
    so the run manifest records EXACTLY which knobs produced the records. Goes INTO the
    manifest identity, so two runs with different config get different run_ids.
    """
    from dataclasses import asdict, is_dataclass  # noqa: PLC0415
    snap: dict = {}
    try:
        snap["engine"] = asdict(cfg) if is_dataclass(cfg) else dict(getattr(cfg, "__dict__", {}))
        # asdict renders tuples as lists; canonicalise tuples -> lists for stable JSON.
        snap["engine"] = json.loads(json.dumps(snap["engine"], default=list))
    except Exception as exc:  # pragma: no cover
        snap["engine_error"] = f"{type(exc).__name__}: {exc}"
    snap["consent_capture"] = bool(consent_capture)
    return snap


def run_shard(
    manifest_path: Path,
    out_dir: Path,
    shard: int,
    n_shards: int,
    *,
    quarantine_path: Path,
    vantage: str = "eu-datacenter",
    slurm_job: str = None,
    node: str = None,
    cfg: engines.EngineConfig = engines.DEFAULT_CONFIG,
    consent_capture: bool = False,
) -> dict:
    """Run one shard. ``consent_capture`` defaults to False here so the harness
    preserves the FND-2 PLAIN-fetch path unchanged (regression criterion 5); the
    P0-2 capture is driven by scripts/p02_capture_demo.py which sets it True."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # --- run manifest (idempotent: preserved across resubmission) ----------- #
    # build_run_manifest derives a run_id that is DETERMINISTIC across shards
    # (identity-only hash, no wall-clock), so concurrent array tasks agree. We
    # still write-if-absent, and then RE-READ the on-disk manifest so every shard
    # adopts the single persisted identity even under a write race.
    manifest = io.build_run_manifest(
        vantage=vantage, manifest_name="fnd2_demo",
        config_snapshot=_engine_config_snapshot(cfg, consent_capture=consent_capture),
        extra={"site_manifest": str(manifest_path)})
    io.write_run_manifest(out_dir, manifest)
    persisted = io.load_run_manifest(out_dir) or manifest
    run_id = persisted["run_id"]
    manifest = persisted
    _log(shard, f"run_id={run_id} manifest_hash={manifest['manifest_hash'][:16]} "
                f"pkg_hash={manifest['package_content_hash'][:16]}")

    # --- shard selection ---------------------------------------------------- #
    specs = pipeline.load_site_manifest(manifest_path)
    mine = pipeline.sites_for_shard(specs, shard, n_shards)
    _log(shard, f"manifest sites={len(specs)} this-shard={len(mine)} "
                f"sites={[s.get('site') for s in mine]}")

    # --- RESUME: read completed sites BEFORE any fetch ---------------------- #
    done = io.completed_sites(out_dir)
    _log(shard, f"resume: {len(done)} completed sites already on disk")

    quarantine = pipeline.load_quarantine(quarantine_path)
    _log(shard, f"quarantine: {len(quarantine)} sites loaded (read-only)")

    processed = skipped = 0
    with io.ShardWriter(out_dir, shard) as writer:
        for spec in mine:
            site = (spec.get("site") or "").strip().lower()
            if site in done:
                skipped += 1
                _log(shard, f"skip-resume site={site} (already complete, NO re-fetch)")
                continue
            _log(shard, f"process site={site} ...")
            try:
                rec = pipeline.process_site(
                    spec, run_id=run_id, quarantine=quarantine, cfg=cfg,
                    vantage=vantage, shard=shard, node=node, slurm_job=slurm_job,
                    consent_capture=consent_capture,
                )
            except Exception as e:  # never let one site kill the shard
                _log(shard, f"ERROR site={site}: {type(e).__name__}: {e}")
                rec = schema.SiteRecord(
                    schema_version=schema.SCHEMA_VERSION, site=site, run_id=run_id,
                    crawl_vantage=vantage, status=schema.STATUS_FAILED,
                    failure_class=schema.FAILURE_ERROR, shard=shard, node=node,
                    slurm_job=slurm_job, started_ts=schema.utc_now_iso(),
                    finished_ts=schema.utc_now_iso(),
                    stratum=spec.get("stratum"),
                )
            writer.write(rec)
            processed += 1
            fb = []
            for d in rec.documents:
                fb += [f"{t.from_engine}->{t.to_engine}({t.trigger})"
                       for t in d.provenance.fallback_transitions]
            _log(shard, f"done site={site} status={rec.status} "
                        f"quarantined={rec.quarantined} "
                        f"engine={rec.documents[0].provenance.engine_used if rec.documents else None} "
                        f"fallbacks={fb or '[]'}")

    _log(shard, f"shard complete: processed={processed} skipped_resume={skipped} "
                f"total_on_disk={len(io.completed_sites(out_dir))}")
    return {"run_id": run_id, "processed": processed, "skipped": skipped}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="scraper_v2 sharded harness")
    p.add_argument("--manifest", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--shard", type=int, required=True)
    p.add_argument("--nshards", type=int, required=True)
    p.add_argument("--quarantine", default=None)
    p.add_argument("--vantage", default="eu-datacenter")
    p.add_argument("--slurm-job", default=os.environ.get("SLURM_ARRAY_JOB_ID")
                   or os.environ.get("SLURM_JOB_ID"))
    p.add_argument("--node", default=os.environ.get("SLURMD_NODENAME"))
    p.add_argument("--consent-capture", action="store_true",
                   help="enable P0-2 two-phase consent capture (default OFF in the "
                        "harness so the FND-2 plain-fetch path stays unchanged)")
    args = p.parse_args(argv)

    qpath = Path(args.quarantine) if args.quarantine else \
        Path(__file__).resolve().parent.parent.parent / "quarantine.json"
    res = run_shard(
        Path(args.manifest), Path(args.out), args.shard, args.nshards,
        quarantine_path=qpath, vantage=args.vantage,
        slurm_job=args.slurm_job, node=args.node,
        consent_capture=args.consent_capture,
    )
    print(f"RESULT {res}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
