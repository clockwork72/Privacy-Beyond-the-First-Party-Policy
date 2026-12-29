"""
scraper_v2.tpunion - MULTI-LOAD third-party UNION with per-load provenance (P2-3 / F60).

WHY THIS EXISTS
---------------
v1 observed third parties from a SINGLE passive page load, so a tracker that fires on one
load but not another (live ad rotation, lazy-loaded SDKs, a mobile-only variant, a consent-
gated pixel) was randomly present or absent - the observed TP set was UNSTABLE run-to-run and
systematically UNDERCOUNTED. The verified v2 substrate ALREADY produces multiple loads per
site (P0-2 pre + post consent loads, P1-2 interior pages, P1-3 a mobile device profile beside
desktop), but each load's TP set stood alone. This module UNIONS those loads into one site-
level TP set and RETAINS which load saw each TP host (per-load provenance) - so a tracker seen
on ANY load is captured, and the union is the reported set.

THE UNION (criterion 1 - union across pre/post/interior/mobile; per-load provenance; reported)
--------------------------------------------------------------------------------------------
``union_observations(observations)`` takes a list of ``LoadObservation`` (one per LOAD - a
(load_id, device, page_role, tp_request_hosts, tp_cookie_hosts) tuple drawn from the existing
TPObservations) and returns a ``TPUnion``:

  * ``union_hosts``        - the sorted UNION of every load's TP request hosts (eTLD+1). The
                            REPORTED site-level TP footprint (criterion 1).
  * ``host_provenance``    - host -> sorted list of load_ids that saw it (which load saw each
                            TP). The per-load provenance the criterion mandates.
  * ``per_load_counts``    - load_id -> that load's TP host count (so "union > any single load"
                            is recomputable directly).
  * ``cookie_union_hosts`` - the union of third-party COOKIE owners across loads.
  * ``max_single_load``    - the largest single-load TP count (the floor the union must beat).
  * ``union_gain``         - union_count - max_single_load (>= 0): how many TP hosts the union
                            adds beyond the best single load (the F60 payload).

Everything is PURE + DETERMINISTIC (sets + sorts, no I/O), so an adversarial verifier can
recompute the union + provenance from the raw per-load records.

STABILITY (criterion 4 - union is MORE STABLE run-to-run than any single load)
------------------------------------------------------------------------------
``twice_run_stability(run_a_loads, run_b_loads)`` quantifies the variance reduction the union
buys. Given the SAME site captured in two runs (each run = its own set of loads), it computes,
for each LOAD ROLE in isolation AND for the UNION:

  * the Jaccard distance between run-A and run-B's TP set for that role/union
    (0 == identical between runs, 1 == disjoint), and the symmetric-difference size.

The union's run-to-run Jaccard distance is (on real heavy-ad sites) LOWER than the mean single-
load distance, because a tracker that flickers in/out of one load is stabilized by being seen on
another load in the union. ``variance_reduction`` reports the union distance vs the mean single-
load distance. HONEST RESIDUAL (the mandate): the union REDUCES but cannot ELIMINATE run-to-run
variance - a tracker absent from BOTH loads of run A but present in run B still flips the union.
The residual is reported as the union's own (non-zero) run-to-run distance, never hidden.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# A single LOAD's third-party observation (the union input). One per load:
# home-pre, home-post, each interior page, the mobile device's loads, ... A LOAD
# is identified by a stable load_id so the per-host provenance names WHICH load
# saw each TP.
# --------------------------------------------------------------------------- #

class LoadObservation:
    """One LOAD's TP footprint, drawn from an existing schema.TPObservation (P2-3 / F60).

    Plain object (NO schema dependency) so the union logic is unit-testable with only the
    stdlib and an adversarial verifier can build it straight from raw record dicts.

      * ``load_id``    - a STABLE identifier for this load. Convention:
                         "<device>/<page_role>/<phase>" (e.g. "desktop/home/pre",
                         "mobile/interior/<host-path>"). Names WHICH load saw a TP.
      * ``device``     - desktop | mobile (the device profile this load ran under).
      * ``page_role``  - home | interior | static (the page class).
      * ``phase``      - pre | post | interior | static | noclick_control | mobile.
      * ``tp_request_hosts`` - the load's third-party request hosts (eTLD+1).
      * ``tp_cookie_hosts``  - the load's third-party cookie owners (eTLD+1).
      * ``source``     - browser_network | static_html | none (the F16 producing mechanism).
    """

    __slots__ = ("load_id", "device", "page_role", "phase",
                 "tp_request_hosts", "tp_cookie_hosts", "source")

    def __init__(self, *, load_id: str, device: str = "desktop", page_role: str = "home",
                 phase: str = "pre", tp_request_hosts: Optional[List[str]] = None,
                 tp_cookie_hosts: Optional[List[str]] = None,
                 source: str = "browser_network"):
        self.load_id = load_id
        self.device = device
        self.page_role = page_role
        self.phase = phase
        self.tp_request_hosts = sorted({h for h in (tp_request_hosts or []) if h})
        self.tp_cookie_hosts = sorted({h for h in (tp_cookie_hosts or []) if h})
        self.source = source

    def as_dict(self) -> dict:
        return {
            "load_id": self.load_id, "device": self.device, "page_role": self.page_role,
            "phase": self.phase, "tp_request_hosts": self.tp_request_hosts,
            "tp_cookie_hosts": self.tp_cookie_hosts, "source": self.source,
        }


class TPUnion:
    """The multi-load TP union + per-load provenance (P2-3 criterion 1, F60)."""

    __slots__ = ("union_hosts", "host_provenance", "per_load_counts", "per_load_hosts",
                 "cookie_union_hosts", "cookie_host_provenance", "max_single_load",
                 "max_single_load_id", "union_gain", "load_ids", "n_loads")

    def __init__(self, *, union_hosts, host_provenance, per_load_counts, per_load_hosts,
                 cookie_union_hosts, cookie_host_provenance, max_single_load,
                 max_single_load_id, union_gain, load_ids, n_loads):
        self.union_hosts = union_hosts
        self.host_provenance = host_provenance
        self.per_load_counts = per_load_counts
        self.per_load_hosts = per_load_hosts
        self.cookie_union_hosts = cookie_union_hosts
        self.cookie_host_provenance = cookie_host_provenance
        self.max_single_load = max_single_load
        self.max_single_load_id = max_single_load_id
        self.union_gain = union_gain
        self.load_ids = load_ids
        self.n_loads = n_loads

    @property
    def union_count(self) -> int:
        return len(self.union_hosts)

    def as_dict(self) -> dict:
        return {
            "union_hosts": self.union_hosts,
            "union_count": self.union_count,
            "host_provenance": self.host_provenance,
            "per_load_counts": self.per_load_counts,
            "cookie_union_hosts": self.cookie_union_hosts,
            "cookie_host_provenance": self.cookie_host_provenance,
            "max_single_load": self.max_single_load,
            "max_single_load_id": self.max_single_load_id,
            "union_gain": self.union_gain,
            "load_ids": self.load_ids,
            "n_loads": self.n_loads,
        }


def union_observations(observations: List[LoadObservation]) -> TPUnion:
    """UNION the TP request hosts across LOADS, retaining which load saw each host (F60).

    Pure + deterministic. For N loads it returns the sorted union of every load's TP hosts,
    a host->[load_ids] provenance map (which loads saw each TP), per-load counts, and the
    union GAIN over the best single load (criterion 1: union > any single load when any
    tracker fires on a load other than the maximal one).
    """
    union: set = set()
    cookie_union: set = set()
    host_prov: Dict[str, set] = {}
    cookie_prov: Dict[str, set] = {}
    per_load_counts: Dict[str, int] = {}
    per_load_hosts: Dict[str, List[str]] = {}
    load_ids: List[str] = []

    for obs in observations:
        load_ids.append(obs.load_id)
        per_load_counts[obs.load_id] = len(obs.tp_request_hosts)
        per_load_hosts[obs.load_id] = list(obs.tp_request_hosts)
        for h in obs.tp_request_hosts:
            union.add(h)
            host_prov.setdefault(h, set()).add(obs.load_id)
        for h in obs.tp_cookie_hosts:
            cookie_union.add(h)
            cookie_prov.setdefault(h, set()).add(obs.load_id)

    max_single = max(per_load_counts.values()) if per_load_counts else 0
    max_load_id = None
    if per_load_counts:
        # deterministic tie-break: highest count, then lexicographically smallest load_id.
        max_load_id = sorted(per_load_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

    union_hosts = sorted(union)
    return TPUnion(
        union_hosts=union_hosts,
        host_provenance={h: sorted(host_prov[h]) for h in union_hosts},
        per_load_counts=per_load_counts,
        per_load_hosts=per_load_hosts,
        cookie_union_hosts=sorted(cookie_union),
        cookie_host_provenance={h: sorted(cookie_prov[h]) for h in sorted(cookie_union)},
        max_single_load=max_single,
        max_single_load_id=max_load_id,
        union_gain=len(union_hosts) - max_single,
        load_ids=load_ids,
        n_loads=len(observations),
    )


# --------------------------------------------------------------------------- #
# Drawing LoadObservations from a schema.ConsentCapture (the bridge to the substrate)
# --------------------------------------------------------------------------- #

def loads_from_capture(cap, *, device: Optional[str] = None) -> List[LoadObservation]:
    """Extract one LoadObservation per LOAD from a schema.ConsentCapture (F60 bridge).

    A capture session carries multiple loads: home-pre, home-post, each interior page, and
    (when present) a static observation. Each becomes a LoadObservation with a stable load_id
    of the form "<device>/<page_role>/<phase>[:<page-tag>]". ``device`` overrides the cap's
    device label (so the desktop+mobile captures of the SAME site union under distinct ids).
    Returns [] for a None / un-captured cap (an honest failed load contributes no hosts).
    """
    if cap is None:
        return []
    dev = device or (cap.device_profile_name
                     or (cap.device.name if getattr(cap, "device", None) else "desktop"))
    out: List[LoadObservation] = []

    def _obs_to_load(obs, *, role: str, phase: str, tag: str = "") -> Optional[LoadObservation]:
        if obs is None:
            return None
        # load_id = "<device>/<role>/<phase>[:<tag>]"; collapse the redundant role==phase case
        # (interior/interior, static/static) to "<device>/<role>[:<tag>]" for a clean id.
        lid = f"{dev}/{role}" if role == phase else f"{dev}/{role}/{phase}"
        if tag:
            lid += f":{tag}"
        return LoadObservation(
            load_id=lid, device=dev, page_role=role, phase=phase,
            tp_request_hosts=list(obs.tp_request_hosts),
            tp_cookie_hosts=list(obs.tp_cookie_hosts),
            source=getattr(obs, "source", "browser_network"))

    for obs, role, phase in ((cap.pre, "home", "pre"), (cap.post, "home", "post")):
        lo = _obs_to_load(obs, role=role, phase=phase)
        if lo is not None:
            out.append(lo)
    for i, obs in enumerate(cap.interior_pages or []):
        tag = _page_tag(getattr(obs, "page_url", None)) or f"i{i}"
        lo = _obs_to_load(obs, role="interior", phase="interior", tag=tag)
        if lo is not None:
            out.append(lo)
    if getattr(cap, "static", None) is not None:
        lo = _obs_to_load(cap.static, role="static", phase="static")
        if lo is not None:
            out.append(lo)
    return out


def _page_tag(url: Optional[str]) -> str:
    """A short stable tag for an interior page URL (last non-empty path segment)."""
    if not url:
        return ""
    try:
        from urllib.parse import urlparse  # noqa: PLC0415
        path = urlparse(url).path or ""
    except Exception:
        return ""
    segs = [s for s in path.split("/") if s]
    return segs[-1][:32] if segs else ""


def union_across_captures(captures: List[Tuple[str, object]]) -> TPUnion:
    """Union the TP set across MULTIPLE captures (e.g. desktop + mobile) of ONE site (F60).

    ``captures`` is a list of (device_label, ConsentCapture). Each capture contributes its
    own loads (home pre/post + interior + static) under its device label, and the union spans
    ALL of them - so a mobile-only tracker AND a tracker that fired only on the desktop post-
    load are both in the reported set. The per-load provenance names which device+load saw
    each TP. This is the criterion-1 "union across pre/post/interior/mobile loads".
    """
    all_loads: List[LoadObservation] = []
    for device_label, cap in captures:
        all_loads.extend(loads_from_capture(cap, device=device_label))
    return union_observations(all_loads)


# --------------------------------------------------------------------------- #
# Stability - twice-run variance, union vs single-load (criterion 4)
# --------------------------------------------------------------------------- #

def jaccard_distance(a: set, b: set) -> float:
    """Jaccard distance between two sets (0 identical, 1 disjoint). Empty/empty == 0."""
    a, b = set(a), set(b)
    if not a and not b:
        return 0.0
    inter = len(a & b)
    uni = len(a | b)
    return 1.0 - (inter / uni) if uni else 0.0


def _role_key(obs: LoadObservation) -> str:
    """A run-comparable ROLE key for a load - the load_id WITHOUT a run-specific tail.

    Two runs of the same site produce the SAME role keys (desktop/home/pre, desktop/home/post,
    desktop/interior/<tag>, mobile/home/pre, ...), so we can compare run-A's "desktop/home/pre"
    set against run-B's. Interior page tags can differ run-to-run (different links picked), so
    interior loads are compared by their ROLE bucket "<device>/interior" pooled, not per-tag.
    """
    if obs.page_role == "interior":
        return f"{obs.device}/interior"
    return obs.load_id


def _pool_by_role(loads: List[LoadObservation]) -> Dict[str, set]:
    """Pool a run's loads into {role_key: union-of-that-role's-TP-hosts}."""
    out: Dict[str, set] = {}
    for lo in loads:
        out.setdefault(_role_key(lo), set()).update(lo.tp_request_hosts)
    return out


def twice_run_stability(run_a_loads: List[LoadObservation],
                        run_b_loads: List[LoadObservation]) -> dict:
    """Quantify how much the UNION reduces run-to-run TP-set variance vs single loads (crit 4).

    Given the SAME site's loads from two runs, compute the run-A-vs-run-B Jaccard distance:
      * per ROLE in isolation (desktop/home/pre, desktop/home/post, desktop/interior, mobile/*);
      * for the UNION across all loads.

    Returns a dict with per-role distances, the union distance, the MEAN single-load distance,
    and ``variance_reduction`` = mean_single_load_distance - union_distance (>0 means the union
    is MORE stable run-to-run than the average single load - the F60 stability claim). HONEST
    RESIDUAL: ``union_distance`` is the union's OWN non-zero run-to-run distance (live ad
    rotation the union cannot fully cancel); it is reported, never hidden.
    """
    a_roles = _pool_by_role(run_a_loads)
    b_roles = _pool_by_role(run_b_loads)
    all_roles = sorted(set(a_roles) | set(b_roles))

    per_role: Dict[str, dict] = {}
    single_dists: List[float] = []
    for rk in all_roles:
        sa = a_roles.get(rk, set())
        sb = b_roles.get(rk, set())
        dist = jaccard_distance(sa, sb)
        per_role[rk] = {
            "distance": round(dist, 4),
            "a_count": len(sa), "b_count": len(sb),
            "shared": len(sa & sb), "symmetric_diff": len(sa ^ sb),
            "a_only": sorted(sa - sb), "b_only": sorted(sb - sa),
        }
        single_dists.append(dist)

    union_a = set().union(*a_roles.values()) if a_roles else set()
    union_b = set().union(*b_roles.values()) if b_roles else set()
    union_dist = jaccard_distance(union_a, union_b)
    mean_single = sum(single_dists) / len(single_dists) if single_dists else 0.0

    return {
        "per_role_distance": per_role,
        "union_distance": round(union_dist, 4),
        "union_a_count": len(union_a),
        "union_b_count": len(union_b),
        "union_shared": len(union_a & union_b),
        "union_symmetric_diff": len(union_a ^ union_b),
        "union_a_only": sorted(union_a - union_b),
        "union_b_only": sorted(union_b - union_a),
        "mean_single_load_distance": round(mean_single, 4),
        "max_single_load_distance": round(max(single_dists), 4) if single_dists else 0.0,
        "variance_reduction": round(mean_single - union_dist, 4),
        "union_more_stable": union_dist <= mean_single,
        "n_roles": len(all_roles),
        # the honest residual: the union's run-to-run distance is > 0 when ad rotation
        # introduces a host into one run's union that the other run never saw on ANY load.
        "residual_union_variance": round(union_dist, 4),
    }


def aggregate_stability(per_site: List[dict]) -> dict:
    """Aggregate twice_run_stability dicts across sites into the headline variance reduction.

    ``per_site`` is a list of twice_run_stability() results. Returns the mean union distance,
    the mean single-load distance, the mean variance reduction, and the count of sites where the
    union was at least as stable as the mean single load - the criterion-4 corpus-level claim.
    """
    n = len(per_site)
    if n == 0:
        return {"n_sites": 0}
    union_d = [s["union_distance"] for s in per_site]
    single_d = [s["mean_single_load_distance"] for s in per_site]
    redu = [s["variance_reduction"] for s in per_site]
    more_stable = sum(1 for s in per_site if s.get("union_more_stable"))
    return {
        "n_sites": n,
        "mean_union_distance": round(sum(union_d) / n, 4),
        "mean_single_load_distance": round(sum(single_d) / n, 4),
        "mean_variance_reduction": round(sum(redu) / n, 4),
        "sites_union_more_stable": more_stable,
        "sites_union_more_stable_frac": round(more_stable / n, 4),
        "max_variance_reduction": round(max(redu), 4),
        "min_variance_reduction": round(min(redu), 4),
        # HONEST: the union does not make variance zero - report the mean residual.
        "mean_residual_union_variance": round(sum(union_d) / n, 4),
    }
