"""
scraper_v2.io - durable output: atomic JSONL, run manifest, resume index.

Owns three things, all of which are FND-2 acceptance gates:

  1. Atomic JSONL append (F34/F37 + matrix caveat-8): never leave a half-written
     line; never lose a completed record on a crash. We append-with-flush+fsync
     to a per-SHARD file (one writer per file => no interleave, no lock needed),
     so a killed task leaves only WHOLE prior lines.

  2. run_manifest.json (F61/F62 reproducibility): content hash of the package
     source, dependency versions, the manifest's own hash, vantage, timestamp.
     Written once per run; the run_id is its manifest hash so every record can
     be tied back to the exact code+deps that produced it.

  3. Resume index (criterion 1/3): scan already-written shard files, collect the
     set of completed sites, and let the pipeline SKIP them WITHOUT re-fetching.
     Resume is keyed on (site) within a run_id directory.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import random
import sys
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

# Alias for clarity in the decompression error handler (FIX 5)
zlib_error = zlib.error

try:
    from scraper_v2 import schema
except ImportError:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import schema  # type: ignore


# --------------------------------------------------------------------------- #
# Content hashing - the reproducibility substrate (F61/F62)
# --------------------------------------------------------------------------- #

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8", "replace"))


# --------------------------------------------------------------------------- #
# Content-addressed archival store (P0-9 / F33) - the audit substrate v1 lacked.
#
# v1 kept NO archival copy of what it fetched, so the dataset was neither
# re-derivable nor auditable. The archive persists the RAW bytes of every fetched
# document, content-addressed by sha256, so:
#   * cleaned_text can be RE-DERIVED from the archived bytes (round-trip proof);
#   * an auditor can verify any record's raw_sha256 against the stored bytes;
#   * identical bytes are stored ONCE (hash dedup) - re-fetches don't bloat the store.
#
# LAYOUT (lustre-friendly two-level prefix dirs, DESIGN guidance):
#   <root>/<aa>/<bb>/<sha256>[.gz]          aa,bb = first 2 + next 2 hex of sha256
# ATOMICITY: write tmp + fsync + os.replace (same primitive as the shard writer).
# ENCODING:  HTML/text may be gzip-compressed (record encoding="gzip"); the stored
#            object's NAME is always the sha256 of the *uncompressed RAW bytes*, so
#            the archive_ref (= sha256) verifies the original content regardless of
#            on-disk compression. A small CONFIG CAP bounds total growth.
# --------------------------------------------------------------------------- #

# default gzip threshold: compress text/html bodies above this many bytes.
ARCHIVE_GZIP_MIN_BYTES = 2048
# magic-byte sniff: never gzip something already binary-compressed (PDF/png/zip…).
_ALREADY_COMPRESSED_MAGICS = (b"%PDF", b"\x1f\x8b", b"PK\x03\x04", b"\x89PNG",
                              b"GIF8", b"\xff\xd8\xff")


@dataclass
class ArchiveConfig:
    """Config for the content-addressed archive (P0-9 criterion 1)."""
    root: Path
    gzip_text: bool = True                 # gzip large text/html bodies
    gzip_min_bytes: int = ARCHIVE_GZIP_MIN_BYTES
    cap_bytes: Optional[int] = None        # soft cap on total on-disk archive size
    enabled: bool = True

    def __post_init__(self):
        self.root = Path(self.root)


@dataclass
class ArchiveResult:
    """Outcome of an archive_bytes call - persisted into DocumentRecord.archive_ref."""
    archive_ref: Optional[str]             # the sha256 (== raw_sha256); None if skipped
    stored_path: Optional[str] = None      # relative path under the archive root
    encoding: str = "identity"             # identity | gzip
    deduped: bool = False                  # bytes already present (not re-written)
    bytes_on_disk: int = 0                 # size of the stored object (compressed if gz)
    raw_bytes: int = 0                     # size of the ORIGINAL raw bytes
    skipped_reason: Optional[str] = None   # set when not stored (disabled / cap / empty)


def _archive_rel_path(sha: str, encoding: str) -> str:
    suffix = ".gz" if encoding == "gzip" else ""
    return f"{sha[:2]}/{sha[2:4]}/{sha}{suffix}"


def _looks_already_compressed(data: bytes) -> bool:
    head = data[:8]
    return any(head.startswith(m) for m in _ALREADY_COMPRESSED_MAGICS)


def archive_dir_size_bytes(root: Path) -> int:
    """Total on-disk size of the archive tree (for growth/cap accounting)."""
    root = Path(root)
    if not root.exists():
        return 0
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            try:
                total += (Path(dirpath) / f).stat().st_size
            except OSError:
                continue
    return total


def archive_bytes(data: bytes, cfg: ArchiveConfig,
                  *, content_type: Optional[str] = None) -> ArchiveResult:
    """Persist RAW bytes content-addressed; return the archive_ref (sha256).

    Idempotent + hash-deduplicated: if the object already exists, we DO NOT
    re-write it (``deduped=True``). Atomic: tmp + fsync + os.replace. The
    archive_ref is ALWAYS the sha256 of the *uncompressed* ``data`` so verify-on-read
    is independent of whether the stored object is gzip-compressed.
    """
    if not cfg.enabled:
        return ArchiveResult(archive_ref=None, skipped_reason="archive_disabled")
    if not data:
        return ArchiveResult(archive_ref=None, skipped_reason="empty_bytes")

    sha = sha256_bytes(data)  # over the ORIGINAL bytes (== raw_sha256)
    raw_n = len(data)

    # decide encoding
    is_text = bool(content_type and any(
        t in content_type.lower() for t in ("html", "text", "xml", "json")))
    do_gzip = (cfg.gzip_text and is_text and raw_n >= cfg.gzip_min_bytes
               and not _looks_already_compressed(data))
    encoding = "gzip" if do_gzip else "identity"

    rel = _archive_rel_path(sha, encoding)
    path = cfg.root / rel
    # also consider an existing identity copy if we now want gzip (and vice-versa):
    alt_rel = _archive_rel_path(sha, "identity" if encoding == "gzip" else "gzip")
    alt_path = cfg.root / alt_rel

    if path.exists():
        return ArchiveResult(archive_ref=sha, stored_path=rel, encoding=encoding,
                             deduped=True, bytes_on_disk=_safe_size(path), raw_bytes=raw_n)
    if alt_path.exists():
        # same content already stored under the other encoding - dedup, don't duplicate.
        alt_enc = "identity" if encoding == "gzip" else "gzip"
        return ArchiveResult(archive_ref=sha, stored_path=alt_rel, encoding=alt_enc,
                             deduped=True, bytes_on_disk=_safe_size(alt_path),
                             raw_bytes=raw_n)

    # cap check (soft): refuse new writes once over the cap, but always allow dedup hits.
    if cfg.cap_bytes is not None:
        if archive_dir_size_bytes(cfg.root) >= cfg.cap_bytes:
            return ArchiveResult(archive_ref=sha, stored_path=None, encoding=encoding,
                                 deduped=False, raw_bytes=raw_n,
                                 skipped_reason="archive_cap_reached")

    payload = gzip.compress(data, mtime=0) if do_gzip else data
    _atomic_write_bytes(path, payload)
    return ArchiveResult(archive_ref=sha, stored_path=rel, encoding=encoding,
                         deduped=False, bytes_on_disk=len(payload), raw_bytes=raw_n)


def _safe_size(p: Path) -> int:
    try:
        return p.stat().st_size
    except OSError:
        return 0


def read_archived_bytes(archive_ref: str, cfg: ArchiveConfig) -> bytes:
    """Read RAW bytes back out of the archive, VERIFYING the sha256 (criterion 1).

    Tries both encodings (gzip first if present). Raises ValueError if the stored
    bytes do not hash back to ``archive_ref`` (corruption detection - the adversarial
    corrupted-archive attack must be caught here, not silently passed downstream).
    """
    for enc in ("gzip", "identity"):
        rel = _archive_rel_path(archive_ref, enc)
        path = cfg.root / rel
        if not path.exists():
            continue
        blob = path.read_bytes()
        # FIX 5: gzip.decompress raises gzip.BadGzipFile (subclass of OSError) on a
        # tampered/corrupt object, but the documented contract is ValueError. Wrap any
        # decompression error into ValueError so callers have one exception to handle.
        if enc == "gzip":
            try:
                data = gzip.decompress(blob)
            except (gzip.BadGzipFile, OSError, EOFError, zlib_error) as exc:
                raise ValueError(
                    f"archive corruption: {rel} failed to decompress: {exc}") from exc
        else:
            data = blob
        actual = sha256_bytes(data)
        if actual != archive_ref:
            raise ValueError(
                f"archive corruption: {rel} hashes to {actual[:12]} "
                f"!= ref {archive_ref[:12]}")
        return data
    raise FileNotFoundError(f"archive_ref {archive_ref[:12]} not found under {cfg.root}")


def verify_archive_ref(archive_ref: str, cfg: ArchiveConfig) -> bool:
    """True iff the stored object exists AND hashes back to archive_ref."""
    try:
        read_archived_bytes(archive_ref, cfg)
        return True
    except (FileNotFoundError, ValueError):
        return False


def package_content_hash() -> str:
    """Hash of the scraper_v2 package source (deterministic, sorted by name).

    A git SHA would be ideal but the deployed tree may not be a checkout; a
    content hash of the .py sources is an equally reproducible identity and
    needs no git. (F61: 'no run manifest'; F62: 'no index version recorded'.)
    """
    pkg_dir = Path(__file__).resolve().parent
    h = hashlib.sha256()
    for py in sorted(pkg_dir.glob("*.py")):
        h.update(py.name.encode())
        h.update(py.read_bytes())
    return h.hexdigest()


def dependency_versions() -> Dict[str, Optional[str]]:
    """Resolved versions of the load-bearing deps (F37: floating pins were a defect).

    Prefers importlib.metadata (the installed dist version, always present) and
    falls back to a module ``__version__`` attribute - some packages (patchright)
    expose no ``__version__`` but DO have dist metadata.

    ``tldextract`` is recorded with its STATUS (P1-6 criterion 1 names "tldextract
    status"): as of P2-2 v2 does NOT use tldextract - it reduces hosts to eTLD+1 with a
    COMMITTED Public Suffix List + an in-repo loader (``scraper_v2.psl``, backed by
    ``data/public_suffix_list.dat``; see ``public_suffix_version()``). The value is the
    installed tldextract version when present, else the literal "not_installed" (NOT None,
    so the absence is an explicit, audited fact rather than a missing key).
    """
    from importlib import metadata as _md  # noqa: PLC0415
    # module import name -> distribution name (where they differ)
    dist_names = {"curl_cffi": "curl_cffi", "msgspec": "msgspec",
                  "scrapling": "scrapling", "patchright": "patchright", "lxml": "lxml",
                  "pdfminer": "pdfminer.six", "pypdf": "pypdf"}
    out: Dict[str, Optional[str]] = {"python": sys.version.split()[0]}
    for mod, dist in dist_names.items():
        ver = None
        try:
            ver = _md.version(dist)
        except Exception:
            try:
                ver = getattr(__import__(mod), "__version__", None)
            except Exception:
                ver = None
        out[mod] = ver
    # tldextract STATUS (criterion 1): explicit "not_installed" when absent (the v2 default -
    # the embedded PSL is used instead; see public_suffix_version()).
    try:
        out["tldextract"] = _md.version("tldextract")
    except Exception:
        out["tldextract"] = "not_installed"
    return out


def public_suffix_version() -> Dict[str, object]:
    """PSL version the run used (P1-6 criterion 1: 'PSL version (record current)').

    As of P2-2 (F65 fix) v2 pins a REAL Public Suffix List: a committed
    ``data/public_suffix_list.dat`` loaded by ``scraper_v2.psl``. The provenance recorded
    here is the upstream PSL VERSION + COMMIT (from the file header), the on-disk SHA256
    (the pin), the parsed-rule SHA256, and the rule/exception counts - so the exact
    boundary set is reproducible and any change is detectable run-to-run (ties P1-6
    determinism). FAIL-LOUD: if the committed PSL cannot load, ``psl.psl_provenance()``
    raises and this surfaces the error rather than silently recording an embedded set.
    """
    from scraper_v2 import psl as _psl  # noqa: PLC0415
    prov = _psl.psl_provenance()  # raises PSLUnavailableError if the PSL is missing/empty
    info: Dict[str, object] = {
        "kind": prov.get("kind", "committed_psl_dat"),
        "library": "scraper_v2.psl",
        "library_version": None,
        "psl_version": prov.get("version"),
        "psl_commit": prov.get("commit"),
        "version": prov.get("version"),          # canonical "PSL version" key (P1-6)
        "sha256": prov.get("sha256"),            # on-disk .dat pin
        "rules_sha256": prov.get("rules_sha256"),
        "n_rules": prov.get("n_rules"),
        "n_exceptions": prov.get("n_exceptions"),
        "n_total": prov.get("n_total"),
        "source": prov.get("source"),
        "path": prov.get("path"),
    }
    # record an external tldextract version ONLY if installed (v2 no longer uses it).
    from importlib import metadata as _md  # noqa: PLC0415
    try:
        info["tldextract_version"] = _md.version("tldextract")
    except Exception:
        info["tldextract_version"] = "not_installed"
    return info


def git_sha(repo_root: Optional[Path] = None) -> Optional[str]:
    """Best-effort git SHA of the deployed tree (None if not a checkout)."""
    root = repo_root or Path(__file__).resolve().parent.parent
    head = root / ".git" / "HEAD"
    try:
        ref = head.read_text().strip()
        if ref.startswith("ref:"):
            ref_path = root / ".git" / ref.split(" ", 1)[1].strip()
            return ref_path.read_text().strip()
        return ref
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Run manifest
# --------------------------------------------------------------------------- #

# The CANONICAL run seeds (P1-6 criterion 1: "seeds"). v2's determinism levers are these
# named seeds: the pair-sample draw (P0-8), the eval/held-out draws, and the vendor mapper's
# deterministic seed. Recording them in the manifest is what makes a re-run reproducible
# (F36). Override via build_run_manifest(seeds=...) for a run that uses non-default seeds.
DEFAULT_RUN_SEEDS: Dict[str, int] = {
    "pairsample": 0,        # P0-8 pair-sample draw seed
    "eval_draw": 0,         # eval/held-out deterministic draw seed
    "global": 0,            # any module-level random.seed() the run sets
}


# The tracker indexes whose provenance the run records (P1-5 names; F52). Upstream repos are
# recorded so a re-derivation knows the source even when the embedded version is absent.
_INDEX_UPSTREAM = {
    "tracker_radar_index": "duckduckgo/tracker-radar",
    "trackerdb_index": "duckduckgo/tracker-blocklists",
}


def _index_root() -> Optional[Path]:
    """Where the tracker index JSONs live. ``V2_INDEX_ROOT`` env wins; else the repo root."""
    env = os.environ.get("V2_INDEX_ROOT")
    if env:
        return Path(env)
    # repo root is the parent of the scraper_v2 package dir.
    return Path(__file__).resolve().parent.parent


def index_provenance_snapshot(root: Optional[Path] = None) -> list:
    """Tracker-index provenance for the manifest (P1-6 criterion 1: index versions+dates).

    Records, per index, the DETERMINISTIC LOCAL provenance the file itself carries (path/
    size/entries/mtime + any embedded version + the F52 absence note) via the verified P1-5
    ``vendorlookup.index_provenance``. The network REFRESH (current upstream commit/date) is
    deliberately NOT done here - it is non-deterministic and vantage-dependent, so the manifest
    records the on-disk baseline (reproducible) and the P1-5 refresh job records the upstream
    delta separately. Best-effort: a missing index records exists=False (honest), never fails.
    """
    base = Path(root) if root is not None else _index_root()
    out = []
    try:
        from scraper_v2 import vendorlookup  # noqa: PLC0415
    except Exception:
        return out
    for name, src in _INDEX_UPSTREAM.items():
        path = str(base / f"{name}.json") if base else f"{name}.json"
        try:
            p = vendorlookup.index_provenance(path, name, upstream_source=src)
            if hasattr(p, "__dict__"):
                out.append(dict(vars(p)))
            elif hasattr(p, "__struct_fields__"):
                out.append({f: getattr(p, f) for f in p.__struct_fields__})
        except Exception as exc:  # pragma: no cover
            out.append({"name": name, "path": path, "exists": False,
                        "error": f"{type(exc).__name__}: {exc}"})
    return out


def fixed_environment_snapshot() -> dict:
    """The FIXED, RECORDED capture environment per device profile (v19 / P2-3 F71).

    v1 recorded NO viewport and never fixed locale/timezone - the observation was un-
    reproducible AND the environment could drift. v2 FIXES viewport+locale+timezone to recorded
    constants per device profile (desktop + mobile) and puts them in the run manifest IDENTITY,
    so a change to the environment changes the run_id (two runs with different env are DISTINCT
    runs by construction). Reads the shipped DeviceProfiles so the manifest mirrors exactly what
    the capture launched. Pure (no I/O); safe to call even where capture's browser deps are absent.
    """
    try:
        from scraper_v2 import capture as _capture  # noqa: PLC0415
        profs = _capture.DEVICE_PROFILES
    except Exception:
        return {}
    out = {}
    for name, p in profs.items():
        out[name] = {
            "viewport": f"{p.viewport_width}x{p.viewport_height}",
            "device_scale_factor": p.device_scale_factor,
            "is_mobile": p.is_mobile,
            "has_touch": p.has_touch,
            "locale": p.locale,
            "timezone": p.timezone,
            "user_agent": p.user_agent,
        }
    return out


def build_run_manifest(
    *,
    vantage: str = "eu-datacenter",
    manifest_name: str = "fnd2_demo",
    seeds: Optional[Dict[str, int]] = None,
    config_snapshot: Optional[dict] = None,
    index_provenance: Optional[list] = None,
    environment: Optional[dict] = None,
    extra: Optional[dict] = None,
) -> dict:
    """Assemble the COMPLETE run manifest and derive run_id = manifest content hash.

    run_id is the sha256 of the canonicalised manifest MINUS the run_id field -
    so the id deterministically identifies (code, deps, PSL, seeds, config, vantage,
    indexes, manifest).

    CRITICAL: the run_id hash is computed over the IDENTITY fields ONLY and
    deliberately EXCLUDES ``created_ts``. A Slurm array starts N shard tasks
    concurrently; each builds its own manifest. If the wall-clock timestamp were
    in the hash, every shard would derive a DIFFERENT run_id and stamp its
    records with it (the file-existence race only fixes the on-disk file, not the
    in-memory id the other tasks already used). Excluding ``created_ts`` makes
    every shard arrive at the SAME run_id deterministically, so all records of a
    run share one id that ties back to one run_manifest.json (F61/F62).

    P1-6 criterion 1 completeness - the manifest now also records:
      * ``public_suffix`` - the PSL version (embedded suffix-set hash + count, F37).
      * ``seeds`` - the named determinism seeds (pairsample/eval_draw/global, F36).
      * ``config_snapshot`` - a snapshot of the run config (the caller passes the
        engine/companion/filter config it ran with - F34/F35).
      * ``index_provenance`` - the tracker-index versions+dates used (P1-5, F52).
    All are INSIDE ``identity`` so a change to any of them changes the run_id - two runs
    with different seeds/config/indexes are DISTINCT runs by construction.
    """
    identity = {
        "manifest_name": manifest_name,
        "schema_version": schema.SCHEMA_VERSION,
        "vantage": vantage,
        "git_sha": git_sha(),
        "package_content_hash": package_content_hash(),
        "dependency_versions": dependency_versions(),
        "public_suffix": public_suffix_version(),
        "seeds": dict(seeds) if seeds is not None else dict(DEFAULT_RUN_SEEDS),
        "config_snapshot": config_snapshot if config_snapshot is not None else {},
        "index_provenance": index_provenance if index_provenance is not None
        else index_provenance_snapshot(),
        # v19/P2-3 (F71): the FIXED capture environment (viewport+locale+timezone per device
        # profile) is part of the run IDENTITY - held constant, recorded, and a change to it
        # changes the run_id. Two runs with different env are DISTINCT runs by construction.
        "environment": environment if environment is not None else fixed_environment_snapshot(),
    }
    if extra:
        identity["extra"] = extra
    canon = json.dumps(identity, sort_keys=True, separators=(",", ":"),
                       default=str).encode()
    manifest_hash = sha256_bytes(canon)   # identity-only hash => stable across shards
    body = dict(identity)
    body["created_ts"] = schema.utc_now_iso()   # recorded, but NOT in the id hash
    body["manifest_hash"] = manifest_hash
    body["run_id"] = manifest_hash[:16]
    return body


# --------------------------------------------------------------------------- #
# Manifest completeness audit (P1-6 criterion 1) - a verifier can check ONE list.
# --------------------------------------------------------------------------- #

# The REQUIRED keys a complete run manifest must carry (criterion 1, verbatim mapping).
REQUIRED_MANIFEST_KEYS = (
    "manifest_name", "schema_version", "vantage", "package_content_hash",
    "dependency_versions", "public_suffix", "seeds", "config_snapshot",
    "index_provenance", "environment", "created_ts", "manifest_hash", "run_id",
)
# Every dependency the criterion names explicitly (must be PRESENT as a key - a None
# value is allowed only for a genuinely-absent optional, but the KEY must exist).
REQUIRED_DEP_KEYS = (
    "pdfminer", "pypdf", "tldextract", "scrapling", "patchright",
    "curl_cffi", "msgspec", "lxml", "python",
)


def audit_manifest_completeness(manifest: dict) -> Dict[str, object]:
    """Return {complete: bool, missing: [...], present: [...]} for a run manifest.

    The single check a verifier (or the pytest gate) runs to prove criterion 1: the
    manifest carries git SHA *or* package_content_hash, ALL named deps, PSL, indexes,
    schema_version, vantage, config snapshot, seeds, and a timestamp.
    """
    missing: list = []
    for k in REQUIRED_MANIFEST_KEYS:
        if k not in manifest:
            missing.append(k)
    # identity anchor: at least one of git_sha / package_content_hash must be present+truthy.
    if not (manifest.get("git_sha") or manifest.get("package_content_hash")):
        missing.append("git_sha|package_content_hash")
    deps = manifest.get("dependency_versions") or {}
    for dk in REQUIRED_DEP_KEYS:
        if dk not in deps:
            missing.append(f"dependency_versions.{dk}")
    psl = manifest.get("public_suffix") or {}
    # P2-2: a pinned REAL PSL records version + on-disk sha256 (committed_psl_dat). Accept
    # either the new committed-PSL provenance (version + sha256) or, for forward/backward
    # compatibility, a recorded external library_version.
    has_committed_psl = bool(psl.get("version")) and bool(psl.get("sha256"))
    if not has_committed_psl and not psl.get("library_version"):
        missing.append("public_suffix.version")
    return {
        "complete": not missing,
        "missing": missing,
        "present": [k for k in REQUIRED_MANIFEST_KEYS if k in manifest],
    }


def write_run_manifest(out_dir: Path, manifest: dict) -> Path:
    """Atomically write run_manifest.json into ``out_dir`` (idempotent on resume).

    If a manifest already exists (resume), we KEEP the original - the run_id must
    not change across resubmissions of the same run.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "run_manifest.json"
    if path.exists():
        try:
            return path  # preserve the original run identity on resume
        except Exception:
            pass
    _atomic_write_bytes(path, json.dumps(manifest, indent=2, sort_keys=True).encode())
    return path


def load_run_manifest(out_dir: Path) -> Optional[dict]:
    path = Path(out_dir) / "run_manifest.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Dependency lock - reproduce-from-lock check (P1-6 criterion 5).
# --------------------------------------------------------------------------- #

def parse_requirements_lock(text: str) -> Dict[str, str]:
    """Parse a pip-freeze-style lock into {dist_name_lower: version}.

    Accepts ``name==version`` lines; ignores comments/blank lines and any non-pinned
    line (e.g. a bare ``name`` or a VCS/url install) - those are returned by
    ``unpinned_lock_lines`` so the criterion-5 'flag unpinned deps' gate can report them.
    """
    out: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "==" in line:
            name, _, ver = line.partition("==")
            name = name.strip().lower().replace("_", "-")
            ver = ver.split(";")[0].split()[0].strip() if ver else ""
            if name and ver:
                out[name] = ver
    return out


def unpinned_lock_lines(text: str) -> list:
    """Lines in a lock that are NOT exact-pinned (criterion 5: flag unpinned deps)."""
    bad = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "==" not in line:
            bad.append(line)
    return bad


def installed_versions() -> Dict[str, str]:
    """Every installed distribution -> version (the running venv state, criterion 5)."""
    from importlib import metadata as _md  # noqa: PLC0415
    out: Dict[str, str] = {}
    for dist in _md.distributions():
        try:
            name = (dist.metadata["Name"] or "").strip().lower().replace("_", "-")
            ver = dist.version
            if name and ver:
                out[name] = ver
        except Exception:
            continue
    return out


def verify_lock_against_venv(lock_text: str) -> Dict[str, object]:
    """Reproduce-from-lock check: does the committed lock match the running venv?

    Returns {matches: bool, mismatched: {name:{lock,installed}}, missing_in_venv: [...],
    unpinned: [...]}. ``matches`` is True iff every pinned lock line is installed at the
    EXACT pinned version (extra venv packages are allowed - the lock is the floor of what
    the run needs, not a forbid-list). This is criterion 5's 'the lock matches the running
    venv' gate; ``unpinned`` surfaces any non-exact lock line (criterion 5's flag).
    """
    lock = parse_requirements_lock(lock_text)
    venv = installed_versions()
    mismatched: Dict[str, dict] = {}
    missing: list = []
    for name, ver in lock.items():
        have = venv.get(name)
        if have is None:
            missing.append(name)
        elif have != ver:
            mismatched[name] = {"lock": ver, "installed": have}
    return {
        "matches": not mismatched and not missing,
        "mismatched": mismatched,
        "missing_in_venv": sorted(missing),
        "unpinned": unpinned_lock_lines(lock_text),
        "n_locked": len(lock),
    }


# --------------------------------------------------------------------------- #
# No in-place mutation (P1-6 criterion 3) - dated output dirs + a guard.
# --------------------------------------------------------------------------- #

def dated_run_dir(base: Path, *, label: str = "run", now: Optional[str] = None) -> Path:
    """A NEW dated output dir under ``base`` (criterion 3: never mutate a prior run).

    The dir name is ``<label>-<YYYYMMDDTHHMMSSZ>`` so each invocation gets a fresh
    directory and a re-run can NEVER overwrite a prior run's records. ``now`` is injectable
    for deterministic tests. The dir is NOT created here (the writer creates it on first
    write) so a caller can compute the path without side effects.
    """
    import datetime as _dt
    if now is None:
        now = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe = "".join(c if (c.isalnum() or c in "-_") else "-" for c in label)
    return Path(base) / f"{safe}-{now}"


def dir_state_fingerprint(out_dir: Path) -> Dict[str, dict]:
    """Map every file under ``out_dir`` -> {sha256, size, mtime_ns} (the mutation witness).

    The no-mutation guard snapshots this BEFORE a re-run and compares AFTER: any changed
    hash/mtime on a prior run's file is an in-place mutation (F62). Sorted, relative paths
    so the fingerprint is stable + diffable.
    """
    out_dir = Path(out_dir)
    state: Dict[str, dict] = {}
    if not out_dir.exists():
        return state
    for dirpath, _dirs, files in os.walk(out_dir):
        for f in sorted(files):
            fp = Path(dirpath) / f
            rel = str(fp.relative_to(out_dir))
            try:
                st = fp.stat()
                state[rel] = {
                    "sha256": sha256_bytes(fp.read_bytes()),
                    "size": st.st_size,
                    "mtime_ns": st.st_mtime_ns,
                }
            except OSError:
                continue
    return state


def diff_dir_state(before: Dict[str, dict], after: Dict[str, dict]) -> Dict[str, object]:
    """Compare two ``dir_state_fingerprint`` snapshots (criterion 3 proof).

    Returns {mutated: [...], removed: [...], added: [...], unchanged_n: int,
    no_mutation: bool}. ``mutated`` lists files whose sha256 CHANGED (the real F62
    violation); ``removed`` lists files that vanished. ``added`` is NOT a violation (a new
    dated dir adds files). ``no_mutation`` is True iff nothing prior was mutated or removed.
    """
    mutated, removed = [], []
    for rel, b in before.items():
        a = after.get(rel)
        if a is None:
            removed.append(rel)
        elif a["sha256"] != b["sha256"]:
            mutated.append(rel)
    added = [rel for rel in after if rel not in before]
    return {
        "mutated": sorted(mutated),
        "removed": sorted(removed),
        "added": sorted(added),
        "unchanged_n": sum(1 for rel, b in before.items()
                           if after.get(rel, {}).get("sha256") == b["sha256"]),
        "no_mutation": not mutated and not removed,
    }


def copy_then_write_merge(src_dirs: list, dest_dir: Path, *,
                          now: Optional[str] = None) -> Dict[str, object]:
    """Merge prior run dirs into a NEW dest dir WITHOUT mutating any source (criterion 3).

    The committed merge/rediscovery primitive: it COPIES each source shard JSONL into a
    fresh ``dest_dir`` (created dated if it does not exist), never opening a source for
    write. Returns {dest, copied: [...], sources_fingerprint_before/after} so a caller can
    PROVE (via diff_dir_state) the sources are byte-identical after the merge. A re-run that
    merges leaves every prior run's files' hashes + mtimes unchanged.
    """
    import shutil  # noqa: PLC0415
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    before = {str(Path(s)): dir_state_fingerprint(Path(s)) for s in src_dirs}
    copied = []
    for s in src_dirs:
        s = Path(s)
        if not s.exists():
            continue
        for shard_file in sorted(s.glob("records.shard-*.jsonl")):
            # namespace by source dir so two runs' shard-000 don't collide.
            dest_name = f"{s.name}__{shard_file.name}"
            dest_path = dest_dir / dest_name
            # copy2 preserves mtime on the COPY; the SOURCE is only read.
            shutil.copy2(shard_file, dest_path)
            copied.append(dest_name)
    after = {str(Path(s)): dir_state_fingerprint(Path(s)) for s in src_dirs}
    sources_untouched = all(
        diff_dir_state(before[k], after[k])["no_mutation"] for k in before)
    return {
        "dest": str(dest_dir),
        "copied": copied,
        "sources_untouched": sources_untouched,
        "n_sources": len(src_dirs),
    }


# --------------------------------------------------------------------------- #
# Atomic primitives
# --------------------------------------------------------------------------- #

def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write-temp + fsync + os.replace (atomic on POSIX).

    FIX 4: the tmp suffix now includes PID + thread-id + random component to prevent
    two threads in the same process from colliding on the same tmp filename. Without the
    thread-id, concurrent archive_bytes calls for the same hash from different threads
    would produce the same .tmp.{pid} path, causing the second os.replace to clobber the
    first's temp file mid-write (or raise ENOENT when the first's os.replace wins).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    rnd = random.randint(0, 0xFFFFFF)
    tid = threading.get_ident()
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{tid}.{rnd:06x}")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


# --------------------------------------------------------------------------- #
# JSONL shard writer (one writer per shard file => append-safe, no interleave)
# --------------------------------------------------------------------------- #

@dataclass
class ShardWriter:
    """Append SiteRecords as JSONL to a per-shard file with flush+fsync per line.

    Per-shard isolation means each Slurm array task owns exactly one file, so a
    killed task can never produce a torn line in another task's output, and the
    whole-line-or-nothing fsync guarantees resume sees only completed records.
    """
    out_dir: Path
    shard: int

    def __post_init__(self) -> None:
        self.out_dir = Path(self.out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.out_dir / f"records.shard-{self.shard:03d}.jsonl"
        self._fh = open(self.path, "a", buffering=1)  # line-buffered append

    def write(self, rec: schema.SiteRecord) -> None:
        # validate THEN write - a record that fails the schema gate never lands.
        schema.validate_record(rec)
        line = schema.encode_record(rec)
        self._fh.write(line.decode("utf-8") + "\n")
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def close(self) -> None:
        try:
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._fh.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# --------------------------------------------------------------------------- #
# Resume index - completed-site set across ALL shard files in a run dir
# --------------------------------------------------------------------------- #

def completed_sites(out_dir: Path) -> Set[str]:
    """Scan every shard JSONL in ``out_dir`` and return the set of done sites.

    Robust to a torn final line (a crash mid-write): a line that fails to decode
    is skipped, so it is simply re-done on resume - never silently counted as
    complete. Only records that fully decode AND have a terminal status count.
    """
    out_dir = Path(out_dir)
    done: Set[str] = set()
    if not out_dir.exists():
        return done
    terminal = {
        schema.STATUS_OK, schema.STATUS_FAILED,
        schema.STATUS_QUARANTINED, schema.STATUS_DNS_FAIL,
    }
    for shard_file in sorted(out_dir.glob("records.shard-*.jsonl")):
        try:
            with open(shard_file, "r") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = schema.decode_record(line)
                    except Exception:
                        continue  # torn / drifted line -> re-do this site
                    if rec.status in terminal:
                        done.add(rec.site)
        except Exception:
            continue
    return done


def iter_records(out_dir: Path) -> Iterable[schema.SiteRecord]:
    """Yield every fully-decodable record across all shards (for inspection)."""
    out_dir = Path(out_dir)
    for shard_file in sorted(out_dir.glob("records.shard-*.jsonl")):
        with open(shard_file, "r") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield schema.decode_record(line)
                except Exception:
                    continue
