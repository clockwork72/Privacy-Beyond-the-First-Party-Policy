"""
scraper_v2.vendorlookup — vendor-coverage floor (P1-5, closes F18 + F52).

WHY this exists
---------------
v1 left 70.7% of unique third-party domains with NO policy_url at all (F18) — they were
simply unpairable, so every contradiction-detection pass silently dropped them. And the
Tracker Radar / TrackerDB indexes that drove the mappings carried NO version/commit/date
provenance (F52): a stale index could not even be detected, let alone refreshed.

This module adds, on top of the verified P0-1 substrate, three capabilities:

  1. LIVE LOOKUP for an UNMAPPED tp_domain (``lookup_vendor_policy``). Bounded discovery
     on the vendor's OWN registrable domain ONLY: a small set of GENERIC common-policy
     paths (/privacy, /privacy-policy, /legal/privacy, ...) plus homepage-footer link
     discovery reusing companions.py. Every candidate URL is fetched through the SHARED
     fetch_document unit (HTML+PDF, P0-6), VALIDATED by docvalidate (is it even a privacy
     policy?) AND by vendormap entity alignment (does its controller govern the domain?)
     before acceptance. A vendor with no findable, validated policy stays UNMAPPED — the
     census records WHY (no_policy_found / unreachable / validation_failed / infra). The
     full candidate trail (every URL tried, score, reject reason) is persisted (F59).

  2. REVALIDATION of an EXISTING mapping (``revalidate_mapping``). Re-fetches the recorded
     policy_url, follows redirects, and re-validates the FINAL target. Classifies into
     mapping_status: live_valid | dead | redirected_revalidated | redirected_invalid |
     unreachable. Dead-URL detection covers 404/410, redirect-to-home, redirect-offsite
     (to a DIFFERENT entity), and parked-domain pages.

  3. INDEX PROVENANCE (``index_provenance`` / ``refresh_index_provenance``). Reads the
     tracker indexes, records what provenance EXISTS (and the F52 absence), and — when the
     vantage can reach the upstream source — records the CURRENT upstream commit/date so
     the run manifest carries OLD and NEW provenance. The refresh is evidence, never silent.

GENERALIZATION (binding)
------------------------
Every code path keys on STRUCTURE, never on a vendor/site identity:
  * the common-policy paths are GENERIC URL leaves, identical for every domain;
  * footer discovery is companions.py (generic link-pattern mining);
  * acceptance is docvalidate (structure) + vendormap (evidence-based entity alignment).
There is NO domain->URL table. A source grep for any manifest domain finds zero executable
branches keyed on it. NO FABRICATION: an un-findable / un-validated policy is left unmapped.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

try:
    from scraper_v2 import schema, vendormap, docvalidate, companions
except ImportError:  # pragma: no cover
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import schema, vendormap, docvalidate, companions  # type: ignore


# --------------------------------------------------------------------------- #
# mapping_status controlled vocabulary (criterion 2).
# --------------------------------------------------------------------------- #
MS_LIVE_VALID = "live_valid"                       # url re-fetched + still a valid policy
MS_DEAD = "dead"                                   # 404/410, redirect-to-home, parked
MS_REDIRECTED_REVALIDATED = "redirected_revalidated"  # redirected, final target still valid + same entity
MS_REDIRECTED_INVALID = "redirected_invalid"       # redirected to a non-policy or different entity
MS_UNREACHABLE = "unreachable"                     # conn/timeout/DNS — no verdict possible
MS_UNMAPPED = "unmapped"                            # no mapping existed (lookup target)

MAPPING_STATUS_VALUES = (
    MS_LIVE_VALID, MS_DEAD, MS_REDIRECTED_REVALIDATED, MS_REDIRECTED_INVALID,
    MS_UNREACHABLE, MS_UNMAPPED,
)

# lookup outcome controlled vocabulary (criterion 1 census).
LK_MAPPED = "mapped_validated"          # a validated, entity-aligned policy was found
LK_NO_POLICY_FOUND = "no_policy_found"  # candidates tried, none validated as a policy
LK_VALIDATION_FAILED = "validation_failed"  # a policy-ish doc found but entity-misaligned / rejected
LK_UNREACHABLE = "unreachable"          # own domain did not resolve / no fetch succeeded
LK_INFRA = "infrastructure_non_recipient"  # infra host: honest no-policy census category

LOOKUP_OUTCOME_VALUES = (
    LK_MAPPED, LK_NO_POLICY_FOUND, LK_VALIDATION_FAILED, LK_UNREACHABLE, LK_INFRA,
)


# --------------------------------------------------------------------------- #
# GENERIC common-policy paths. These are STRUCTURAL URL leaves that hold for ANY
# domain — there is NO vendor identity here. Ordered by prior probability of being
# the canonical privacy policy. Multilingual leaves included (a non-EN vendor's own
# policy lives at /datenschutz, /confidentialite, /privacidad). The budget cap means
# we never try all of them — the footer-discovered links usually win first.
# --------------------------------------------------------------------------- #
COMMON_POLICY_PATHS: Tuple[str, ...] = (
    "/privacy", "/privacy-policy", "/privacy-policy/", "/privacypolicy",
    "/legal/privacy", "/legal/privacy-policy", "/policies/privacy",
    "/privacy-notice", "/privacy-statement", "/about/privacy", "/company/privacy",
    "/privacy.html", "/legal/privacy-policy.html",
    "/datenschutz", "/confidentialite", "/privacidad", "/privacidade",
    "/policies/privacy-policy", "/gdpr", "/legal",
)


def _host(url_or_host: str) -> str:
    s = (url_or_host or "").strip().lower()
    if not s:
        return ""
    if "//" in s or s.startswith("http"):
        try:
            return (urlparse(s).hostname or "").lower()
        except Exception:
            return ""
    return s.split("/")[0]


def _etld1(host: str) -> str:
    # reuse vendormap's eTLD+1 (shared PSL convention).
    return vendormap.etld1(_host(host) or host)


# --------------------------------------------------------------------------- #
# Config (criterion 2: budgets/thresholds are config, not magic constants).
# --------------------------------------------------------------------------- #
@dataclass
class LookupConfig:
    """Bounded-discovery budgets for own-domain vendor-policy lookup.

      * ``max_common_paths``  — at most this many GENERIC common-policy URLs probed.
      * ``max_footer_links``  — at most this many footer-discovered policy candidates fetched.
      * ``max_total_fetches`` — hard ceiling on document fetches per vendor (politeness).
      * ``try_homepage``      — fetch the homepage to mine footer links (companions).
      * ``min_align_conf``    — minimum vendormap confidence to ACCEPT a mapping.
      * ``accept_parent_corporate`` — accept an aligned parent_corporate own-domain doc
                                 (it is THAT vendor's real policy, just entity-wide). True:
                                 an own-eTLD+1 corporate privacy policy is a legitimate
                                 mapping (governs_service=parent_corporate, honestly flagged).
    """
    max_common_paths: int = 5
    max_footer_links: int = 4
    max_total_fetches: int = 6
    try_homepage: bool = True
    min_align_conf: float = 0.45
    accept_parent_corporate: bool = True
    dns_preflight: bool = True       # resolve the own domain once; short-circuit if dead


DEFAULT_LOOKUP_CONFIG = LookupConfig()


# --------------------------------------------------------------------------- #
# Parked-domain / for-sale detection (revalidation: a once-valid policy_url whose
# domain is now parked is DEAD). Structural markers only — generic parking-page prose.
# --------------------------------------------------------------------------- #
import re  # noqa: E402

_PARKED_RX = re.compile(
    r"\b(domain (is )?(for sale|parked|available)|buy this domain|"
    r"this domain (is|has) (parked|expired|for sale)|"
    r"renew (your |this )?domain|domain registration (has )?expired|"
    r"parked (free|by|courtesy)|godaddy\.com/domains|sedoparking|hugedomains|"
    r"bodis\.com|parkingcrew|the domain you (are looking for|requested))\b",
    re.I)


def looks_parked(text: Optional[str], title: Optional[str] = None) -> bool:
    blob = ((title or "") + "\n" + (text or ""))[:4000]
    return bool(_PARKED_RX.search(blob))


# --------------------------------------------------------------------------- #
# The lookup result trail (criterion 1: every candidate persisted, F59).
# A plain dataclass; the pipeline adapter folds it into the schema VendorLookupTrail.
# --------------------------------------------------------------------------- #
@dataclass
class LookupCandidate:
    url: str
    source: str                       # common_path | footer | homepage
    fetched: bool = False
    http_status: Optional[int] = None
    final_url: Optional[str] = None
    doc_class: Optional[str] = None
    is_privacy_policy: Optional[bool] = None
    aligned: Optional[bool] = None
    selected: bool = False
    reject_reason: Optional[str] = None
    note: Optional[str] = None


@dataclass
class LookupResult:
    tp_domain: str
    outcome: str                      # one of LOOKUP_OUTCOME_VALUES
    policy_url: Optional[str] = None
    governs_service: Optional[str] = None
    service_specific: bool = False
    confidence: float = 0.0
    mapping_signals: List[str] = field(default_factory=list)
    candidates: List[LookupCandidate] = field(default_factory=list)
    n_fetches: int = 0
    elapsed_s: float = 0.0
    note: Optional[str] = None


# --------------------------------------------------------------------------- #
# 1. LIVE LOOKUP — bounded own-domain discovery + validation.
# --------------------------------------------------------------------------- #
def lookup_vendor_policy(
    tp_domain: str,
    *,
    observed_entity: Optional[str] = None,
    categories: Optional[Sequence[str]] = None,
    prevalence: Optional[float] = None,
    cfg: LookupConfig = DEFAULT_LOOKUP_CONFIG,
    fetch_document_fn: Optional[Callable] = None,
    fetch_html_fn: Optional[Callable] = None,
    resolve_fn: Optional[Callable] = None,
    engine_cfg=None,
) -> LookupResult:
    """Discover + validate a privacy policy on the vendor's OWN domain (criterion 1).

    Strategy (bounded, generic, no vendor keys):
      A. INFRA short-circuit. If the host is pure infrastructure (CDN/static/object-store)
         with no tracking category, it is a legitimate non-recipient: outcome=infra, no
         fabricated policy. (vendormap.looks_infrastructure — the same generic signal.)
      B. Mine the homepage footer (companions.fetch_html + discover_companions) for
         policy_secondary / cookie candidate links on the vendor's OWN eTLD+1.
      C. Probe a small set of GENERIC common-policy paths on the canonical host.
      D. Fetch each candidate (deduped, budget-capped) via the SHARED fetch_document unit;
         keep only those docvalidate says are a privacy policy AND vendormap entity-aligns
         to the tp_domain. Rank by service-specificity + confidence; accept the best.

    Injectable ``fetch_document_fn(url, role, cfg)``, ``fetch_html_fn(url)`` and
    ``resolve_fn(host) -> [ips]`` make this unit-testable with no network (pytest feeds
    stubs). Defaults call the real substrate.
    """
    t0 = time.monotonic()
    cats = list(categories or [])
    res = LookupResult(tp_domain=tp_domain, outcome=LK_NO_POLICY_FOUND)

    # ---- A. infra short-circuit (honest non-recipient census) -------------- #
    is_infra, infra_reason = vendormap.looks_infrastructure(tp_domain, cats)
    # NOTE: infra still MAY carry an own-domain policy; we do not blanket-skip. But we
    # record the infra signal so a no-policy outcome is censused as infra, not a failure.

    tp_e1 = _etld1(tp_domain)
    canonical = tp_e1 or _host(tp_domain) or tp_domain

    # ---- A2. DNS PRE-FLIGHT (efficiency + honest census). Many unmapped long-tail
    # vendors NO LONGER RESOLVE (dead registrations). Resolving the canonical host (and
    # its www variant) ONCE up front lets us short-circuit to unreachable instead of
    # burning a 30s curl-retry + 90s dynamic timeout on EACH of ~7 probed paths. This is
    # an honest census signal (the vendor's own domain is gone), not a silent skip.
    if cfg.dns_preflight:
        try:
            resolved = (resolve_fn or _default_resolve)(
                [canonical, f"www.{canonical}"])
            any_ip = any(resolved.get(h) for h in (canonical, f"www.{canonical}"))
            if not any_ip:
                res.outcome = LK_UNREACHABLE
                res.note = (f"DNS pre-flight: {canonical} (+www) did not resolve "
                            f"-> own domain unreachable (likely dead registration)")
                res.elapsed_s = round(time.monotonic() - t0, 3)
                return res
        except Exception:
            pass  # resolver hiccup: fall through to the normal probe path

    # ---- gather candidate URLs (footer + common paths) --------------------- #
    cand_urls: List[Tuple[str, str]] = []   # (url, source)
    seen = set()

    def _add(url: str, source: str):
        if not url:
            return
        h = _host(url)
        # OWN-DOMAIN ONLY: discovery is bounded to the vendor's own registrable domain.
        if _etld1(h) != tp_e1:
            return
        key = url.rstrip("/").lower()
        if key in seen:
            return
        seen.add(key)
        cand_urls.append((url, source))

    # B. homepage footer discovery (companions machinery).
    home_html = ""
    if cfg.try_homepage:
        home_url = f"https://{canonical}/"
        hf = (fetch_html_fn or _default_fetch_html)(home_url, engine_cfg)
        if hf and getattr(hf, "ok", False) and getattr(hf, "html", ""):
            home_html = hf.html
            home_doc = _fake_doc(getattr(hf, "final_url", "") or home_url)
            try:
                cands = companions.discover_companions(
                    None, home_doc, {"home": home_html}, site=canonical)
                for c in cands:
                    # only own-eTLD+1 privacy/cookie/secondary candidates
                    if c.role in (companions.ROLE_SECONDARY, companions.ROLE_COOKIE,
                                  companions.ROLE_REGIONAL) and c.selected:
                        _add(c.url, "footer")
            except Exception:
                pass

    # C. generic common-policy paths on the canonical host.
    base = f"https://{canonical}"
    for p in COMMON_POLICY_PATHS[: cfg.max_common_paths + 4]:
        _add(urljoin(base + "/", p.lstrip("/")), "common_path")

    # cap footer + common separately, then total.
    footer = [u for u in cand_urls if u[1] == "footer"][: cfg.max_footer_links]
    common = [u for u in cand_urls if u[1] == "common_path"][: cfg.max_common_paths]
    ordered = footer + common
    ordered = ordered[: cfg.max_total_fetches]

    if not ordered:
        res.outcome = LK_INFRA if is_infra else LK_UNREACHABLE
        res.note = f"no candidate urls (infra={is_infra})"
        res.elapsed_s = round(time.monotonic() - t0, 3)
        return res

    # ---- D. fetch + validate each candidate -------------------------------- #
    fdoc = fetch_document_fn or _default_fetch_document
    aligned_candidates = []   # (vendor_mapping, doc, lc)
    n_fetch = 0
    any_reachable = False
    for url, source in ordered:
        if n_fetch >= cfg.max_total_fetches:
            break
        lc = LookupCandidate(url=url, source=source)
        try:
            doc = fdoc(url, "policy", engine_cfg)
            n_fetch += 1
        except Exception as ex:
            lc.reject_reason = f"fetch_error:{type(ex).__name__}"
            res.candidates.append(lc)
            continue
        lc.fetched = True
        lc.http_status = getattr(doc, "http_status", None)
        lc.final_url = getattr(doc, "url_final", None) or url
        verdict = getattr(doc, "doc_verdict", None)
        status = getattr(doc, "status", None)
        # REACHABILITY: the host answered at the HTTP layer. A 404/410 means the server
        # is UP and the path simply does not exist (-> no_policy_found, not unreachable).
        # Only a fetch that produced NO http_status at all (DNS/conn/timeout) is unreachable.
        if status in (schema.STATUS_OK,) or lc.http_status is not None:
            any_reachable = True
        if verdict is None:
            lc.reject_reason = "no_verdict(fetch_failed)"
            res.candidates.append(lc)
            continue
        lc.doc_class = verdict.doc_class
        lc.is_privacy_policy = verdict.is_privacy_policy
        if not verdict.is_privacy_policy:
            lc.reject_reason = f"not_a_privacy_policy(class={verdict.doc_class})"
            res.candidates.append(lc)
            continue
        # ENTITY ALIGNMENT gate (vendormap): does the doc's controller govern tp_domain?
        cand_policy = vendormap.build_candidate_from_doc(
            doc, source=f"own_domain:{source}",
            text_excerpt=_doc_excerpt(doc))
        # supply observed owner as alignment evidence (NOT a URL lookup).
        ctx = {"categories": cats, "entity": observed_entity or "",
               "prevalence": prevalence}
        vm = vendormap.map_vendor(tp_domain, ctx, [cand_policy])
        lc.aligned = (vm.rejection_reason is None and vm.policy_url is not None)
        if not lc.aligned:
            lc.reject_reason = f"entity_misaligned:{vm.rejection_reason}"
            res.candidates.append(lc)
            continue
        # CROSS-DOMAIN REDIRECT GUARD (honesty): the own-domain probe may 30x-redirect OFF
        # the vendor's eTLD+1 to a parent/sibling BRAND domain (e.g. plus.example.com/privacy
        # -> example.org/legal/privacy). vendormap MAY brand-token-align that, but such a
        # mapping -- policy on a DIFFERENT registrable domain, no INDEPENDENT entity evidence --
        # does NOT survive an independent re-read of the final URL alone (the adversarial gate
        # re-fetches the off-domain policy and gets 'unknown'). A cross-eTLD+1 mapping is only
        # robust when the controller is corroborated by INDEPENDENT entity evidence: an
        # observed_entity (from the tracker index) whose brand token matches the tp brand. With
        # no such corroboration, a brand-token-only cross-domain match is too weak to emit; the
        # vendor stays honestly unmapped (no_policy_found) -- NOT a fabricated cross-domain map.
        fin_e1 = _etld1(lc.final_url)
        if fin_e1 and fin_e1 != tp_e1:
            tp_tok = vendormap.brand_token(tp_domain, is_host=True)
            ent_tok = vendormap.brand_token(observed_entity) if observed_entity else ""
            entity_corroborates = bool(
                ent_tok and tp_tok and vendormap.tokens_align(ent_tok, tp_tok))
            if not entity_corroborates:
                lc.aligned = False
                lc.reject_reason = (
                    f"cross_domain_redirect_unverifiable(final_e1={fin_e1} != {tp_e1}; "
                    f"off-domain policy with no independent entity corroboration "
                    f"-> too weak to emit; stays unmapped)")
                res.candidates.append(lc)
                continue
        # accepted candidate
        lc.note = (f"governs={vm.governs_service} specific={vm.service_specific} "
                   f"conf={vm.confidence}")
        aligned_candidates.append((vm, doc, lc))
        res.candidates.append(lc)

    res.n_fetches = n_fetch

    # ---- pick the best aligned candidate ----------------------------------- #
    if aligned_candidates:
        # rank: service_specific > confidence
        def rk(t):
            vm = t[0]
            return (1 if vm.service_specific else 0, vm.confidence)
        aligned_candidates.sort(key=rk, reverse=True)
        vm, doc, lc = aligned_candidates[0]
        # accept_parent_corporate gate: a parent_corporate own-domain policy IS the
        # vendor's real (entity-wide) policy; accept it honestly flagged.
        if (vm.governs_service == vendormap.GOVERNS_PARENT
                and not cfg.accept_parent_corporate):
            res.outcome = LK_VALIDATION_FAILED
            res.note = "best candidate is parent_corporate but acceptance disabled"
        elif vm.confidence < cfg.min_align_conf:
            res.outcome = LK_VALIDATION_FAILED
            res.note = f"best confidence {vm.confidence} < min {cfg.min_align_conf}"
        else:
            lc.selected = True
            res.outcome = LK_MAPPED
            res.policy_url = vm.policy_url
            res.governs_service = vm.governs_service
            res.service_specific = vm.service_specific
            res.confidence = vm.confidence
            res.mapping_signals = list(vm.signals)
    else:
        # no aligned candidate. Distinguish: did anything validate as a policy at all?
        policy_ish = any(c.is_privacy_policy for c in res.candidates)
        if policy_ish:
            res.outcome = LK_VALIDATION_FAILED
            res.note = "policy-class docs found but none entity-aligned to tp_domain"
        elif not any_reachable:
            res.outcome = LK_UNREACHABLE
            res.note = "no candidate fetch reached the vendor's own domain"
        elif is_infra:
            res.outcome = LK_INFRA
            res.note = f"infra host, no own-domain policy found ({infra_reason})"
        else:
            res.outcome = LK_NO_POLICY_FOUND
            res.note = "reachable own domain but no privacy policy at probed paths/footer"

    res.elapsed_s = round(time.monotonic() - t0, 3)
    return res


# --------------------------------------------------------------------------- #
# 2. REVALIDATION — re-fetch an existing mapping + classify mapping_status.
# --------------------------------------------------------------------------- #
@dataclass
class RevalResult:
    tp_domain: str
    policy_url: str
    mapping_status: str
    final_url: Optional[str] = None
    http_status: Optional[int] = None
    doc_class: Optional[str] = None
    is_privacy_policy: Optional[bool] = None
    redirected: bool = False
    redirect_offsite: bool = False
    parked: bool = False
    signals: List[str] = field(default_factory=list)
    elapsed_s: float = 0.0


def revalidate_mapping(
    tp_domain: str,
    policy_url: str,
    *,
    observed_entity: Optional[str] = None,
    categories: Optional[Sequence[str]] = None,
    fetch_document_fn: Optional[Callable] = None,
    engine_cfg=None,
) -> RevalResult:
    """Re-fetch an existing mapping's policy_url; follow redirects; re-validate the FINAL
    target; classify mapping_status (criterion 2).

      * live_valid              — 200, no offsite redirect, still a privacy policy.
      * redirected_revalidated  — redirected, final still a privacy policy AND same entity.
      * redirected_invalid      — redirected to a non-policy OR a DIFFERENT entity, OR
                                  redirect-to-home (final path is the bare homepage).
      * dead                    — 404/410, a parked-domain page, or redirect-to-home.
      * unreachable             — conn/timeout/DNS, OR a wall/JS-shell/empty stub verdict
                                  (we could not validate; NOT a confirmed-gone signal).
    """
    t0 = time.monotonic()
    out = RevalResult(tp_domain=tp_domain, policy_url=policy_url,
                      mapping_status=MS_UNREACHABLE)
    cats = list(categories or [])
    # revalidation DOES need the text excerpt (parked detection + cross-host controller
    # mining), so the default adapter is asked for it; an injected stub is called as-is.
    if fetch_document_fn is None:
        def fdoc(u, role, cfg):
            return _default_fetch_document(u, role, cfg, want_excerpt=True)
    else:
        fdoc = fetch_document_fn
    try:
        doc = fdoc(policy_url, "policy", engine_cfg)
    except Exception as ex:
        out.signals.append(f"fetch_error:{type(ex).__name__}:{ex}")
        out.elapsed_s = round(time.monotonic() - t0, 3)
        return out

    out.http_status = getattr(doc, "http_status", None)
    out.final_url = getattr(doc, "url_final", None) or policy_url
    verdict = getattr(doc, "doc_verdict", None)
    status = getattr(doc, "status", None)
    excerpt = getattr(doc, "_excerpt", None) or _doc_excerpt(doc)

    req_host = _host(policy_url)
    fin_host = _host(out.final_url)
    req_e1 = _etld1(req_host)
    fin_e1 = _etld1(fin_host)
    fin_path = (urlparse(out.final_url).path or "/").rstrip("/")
    out.redirected = (out.final_url.rstrip("/").lower() != policy_url.rstrip("/").lower()
                      and bool(fin_host))
    out.redirect_offsite = bool(req_e1 and fin_e1 and req_e1 != fin_e1)

    # ---- DEAD: HTTP 404/410 ----------------------------------------------- #
    if out.http_status in (404, 410, 451):
        out.mapping_status = MS_DEAD
        out.signals.append(f"http_status={out.http_status} -> dead")
        out.elapsed_s = round(time.monotonic() - t0, 3)
        return out

    # ---- UNREACHABLE: no verdict / fetch failed --------------------------- #
    if verdict is None or (status not in (schema.STATUS_OK,) and not out.http_status):
        out.mapping_status = MS_UNREACHABLE
        out.signals.append(f"no_verdict(status={status} http={out.http_status})")
        out.elapsed_s = round(time.monotonic() - t0, 3)
        return out

    out.doc_class = verdict.doc_class
    out.is_privacy_policy = verdict.is_privacy_policy

    # ---- UNREACHABLE: a stub/wall/JS-shell verdict (http<400 but unreadable). A
    # login wall or empty JS shell yields doc_class=stub_error: we could NOT validate the
    # content, which is distinct from a CONFIRMED-gone (404/parked/redirect-to-home) DEAD.
    # Calling a wall "dead" would over-claim; we honestly report unreachable. (A genuine
    # 404 already returned DEAD above, so any stub here served a 2xx/3xx body.) Parked is
    # checked first because a parking page IS a confirmed-gone signal, not a transient wall.
    if not looks_parked(excerpt, getattr(verdict, "title", None)) \
            and verdict.doc_class == docvalidate.DC_STUB:
        out.mapping_status = MS_UNREACHABLE
        out.signals.append(
            f"final doc_class=stub_error (wall/JS-shell/empty, http={out.http_status}) "
            f"-> unreachable (could not validate; not confirmed-dead)")
        out.elapsed_s = round(time.monotonic() - t0, 3)
        return out

    # ---- DEAD: parked-domain page ----------------------------------------- #
    if looks_parked(excerpt, getattr(verdict, "title", None)):
        out.parked = True
        out.mapping_status = MS_DEAD
        out.signals.append("parked_domain_page -> dead")
        out.elapsed_s = round(time.monotonic() - t0, 3)
        return out

    # ---- DEAD: redirect-to-home (final is the bare homepage) -------------- #
    # A policy URL that 30x-collapses to "/" (or a homepage doc-class) is dead.
    if out.redirected and (fin_path == "" or fin_path == "/"):
        out.mapping_status = MS_DEAD
        out.signals.append(f"redirect_to_home(final_path={fin_path or '/'}) -> dead")
        out.elapsed_s = round(time.monotonic() - t0, 3)
        return out
    if verdict.doc_class == "homepage":
        out.mapping_status = MS_DEAD
        out.signals.append("final doc_class=homepage -> redirect-to-home / dead")
        out.elapsed_s = round(time.monotonic() - t0, 3)
        return out

    # ---- redirected case: validate final target + entity ------------------ #
    if out.redirected and out.redirect_offsite:
        # offsite redirect: re-validate it is STILL this vendor's policy (same entity).
        if not verdict.is_privacy_policy:
            out.mapping_status = MS_REDIRECTED_INVALID
            out.signals.append(
                f"offsite redirect to non-policy (class={verdict.doc_class}, "
                f"host={fin_host}) -> redirected_invalid")
        else:
            cand = vendormap.build_candidate_from_doc(
                doc, source="reval_redirect", text_excerpt=excerpt)
            ctx = {"categories": cats, "entity": observed_entity or ""}
            vm = vendormap.map_vendor(tp_domain, ctx, [cand])
            if vm.rejection_reason is None and vm.policy_url is not None:
                out.mapping_status = MS_REDIRECTED_REVALIDATED
                out.signals.append(
                    f"offsite redirect to {fin_host}: still a policy + entity-aligned "
                    f"({vm.governs_service}) -> redirected_revalidated")
            else:
                out.mapping_status = MS_REDIRECTED_INVALID
                out.signals.append(
                    f"offsite redirect to {fin_host}: entity-misaligned "
                    f"({vm.rejection_reason}) -> redirected_invalid")
        out.elapsed_s = round(time.monotonic() - t0, 3)
        return out

    # ---- on-site (or trivial) redirect / no redirect: validate the doc ----- #
    if verdict.is_privacy_policy:
        out.mapping_status = (MS_REDIRECTED_REVALIDATED if out.redirected
                              else MS_LIVE_VALID)
        out.signals.append(
            f"final is a privacy policy (class={verdict.doc_class}) "
            f"{'after onsite redirect ' if out.redirected else ''}-> "
            f"{out.mapping_status}")
    else:
        # reachable, not a policy anymore (content drift): invalid.
        out.mapping_status = (MS_REDIRECTED_INVALID if out.redirected else MS_DEAD)
        out.signals.append(
            f"final not a privacy policy (class={verdict.doc_class}) -> "
            f"{out.mapping_status}")
    out.elapsed_s = round(time.monotonic() - t0, 3)
    return out


# --------------------------------------------------------------------------- #
# 3. INDEX PROVENANCE (F52). Read the indexes, record what provenance EXISTS, and
# (when reachable) the CURRENT upstream commit/date. Old + new both recorded.
# --------------------------------------------------------------------------- #
@dataclass
class IndexProvenance:
    name: str
    path: str
    exists: bool
    size_bytes: Optional[int] = None
    n_entries: Optional[int] = None
    file_mtime_iso: Optional[str] = None
    embedded_version: Optional[dict] = None      # any version/commit/date IN the file (F52: usually None)
    upstream_source: Optional[str] = None        # the data source (duckduckgo/tracker-radar)
    upstream_commit: Optional[str] = None        # CURRENT upstream commit (refresh, if reachable)
    upstream_committed_at: Optional[str] = None   # CURRENT upstream commit date
    refresh_status: str = "not_attempted"        # not_attempted | refreshed | unreachable
    f52_note: Optional[str] = None


def index_provenance(path: str, name: str,
                     upstream_source: Optional[str] = None) -> IndexProvenance:
    """Record the provenance baseline of one tracker index file (F52)."""
    import json  # noqa: PLC0415
    import os  # noqa: PLC0415
    p = IndexProvenance(name=name, path=path, exists=os.path.exists(path),
                        upstream_source=upstream_source)
    if not p.exists:
        p.f52_note = "index file missing"
        return p
    st = os.stat(path)
    p.size_bytes = st.st_size
    p.file_mtime_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime))
    try:
        d = json.load(open(path, encoding="utf-8"))
        p.n_entries = len(d) if isinstance(d, (dict, list)) else None
        if isinstance(d, dict):
            meta = {k: d[k] for k in d
                    if str(k).lower() in ("version", "commit", "date", "_meta", "meta",
                                          "generated_at", "source_ref", "as_of",
                                          "schemaversion", "updated", "provenance")}
            p.embedded_version = meta or None
    except Exception as ex:
        p.f52_note = f"read_error:{ex}"
    if not p.embedded_version:
        p.f52_note = ("F52: index carries NO embedded version/commit/date "
                      "(only file mtime). Provenance reconstructed from source + mtime.")
    return p


def refresh_index_provenance(
    prov: IndexProvenance,
    *,
    github_api_fn: Optional[Callable] = None,
) -> IndexProvenance:
    """Attempt to record the CURRENT upstream commit/date of the tracker-radar source so
    the run manifest carries OLD (the index) and NEW (current upstream) provenance.

    ``github_api_fn(owner_repo) -> {"sha":..., "date":...}`` is injectable (pytest /
    real). When the vantage cannot reach GitHub, refresh_status=unreachable and the OLD
    provenance still stands — the failure is recorded, never silent.
    """
    src = prov.upstream_source or "duckduckgo/tracker-radar"
    fn = github_api_fn or _default_github_latest_commit
    try:
        info = fn(src)
        if info and info.get("sha"):
            prov.upstream_commit = info.get("sha")
            prov.upstream_committed_at = info.get("date")
            prov.refresh_status = "refreshed"
        else:
            prov.refresh_status = "unreachable"
    except Exception as ex:
        prov.refresh_status = "unreachable"
        prov.f52_note = (prov.f52_note or "") + f" | refresh_error:{type(ex).__name__}"
    return prov


# --------------------------------------------------------------------------- #
# Default substrate adapters (real network). Injectable for pytest.
# --------------------------------------------------------------------------- #
class _DocWithExcerpt:
    """Read-only proxy that carries a visible-text ``_excerpt`` alongside a DocumentRecord.

    ``schema.DocumentRecord`` is a slotted ``msgspec.Struct`` (forbid_unknown_fields), so an
    attribute CANNOT be set on it directly — ``doc._excerpt = ...`` raises AttributeError. The
    revalidation path needs an excerpt (parked-page / cross-host-controller mining) as a
    read-only SIDE-CHANNEL that never touches the verdict/record. This thin proxy delegates
    EVERY attribute to the wrapped record (so all existing readers — doc_verdict, url_final,
    http_status, status, doc_type — work unchanged) and exposes ``_excerpt`` additionally."""
    __slots__ = ("_doc", "_excerpt")

    def __init__(self, doc, excerpt):
        object.__setattr__(self, "_doc", doc)
        object.__setattr__(self, "_excerpt", excerpt)

    def __getattr__(self, name):
        # only reached for names NOT in __slots__ -> delegate to the wrapped record.
        return getattr(self._doc, name)


def _default_fetch_document(url: str, role: str, engine_cfg, want_excerpt: bool = False):
    """Real fetch adapter: route via the SHARED fetch_document unit (HTML+PDF, P0-6).

    DocumentRecord does not store the cleaned text (it is archive-re-derivable). When
    ``want_excerpt`` (revalidation needs it for parked detection / cross-host controller
    mining), we attach a best-effort visible-text excerpt as a read-only SIDE-CHANNEL via a
    thin proxy (``_DocWithExcerpt._excerpt``) — the record itself is a slotted msgspec Struct
    and cannot carry the attribute — from ONE cheap static raw-HTML grab. For own-domain
    LOOKUP, alignment is host-decisive (own eTLD+1), so the excerpt is skipped to avoid a
    second fetch per candidate. The excerpt is read-only context; it NEVER changes the
    verdict / record.
    """
    from scraper_v2 import pipeline as _pl, engines as _eng  # noqa: PLC0415
    cfg = engine_cfg or _eng.DEFAULT_CONFIG
    doc = _pl.fetch_document(url, role=role, cfg=cfg)
    if not want_excerpt:
        return doc
    excerpt = None
    try:
        if getattr(doc, "doc_type", None) != "pdf":
            hf = companions.fetch_html(doc.url_final or url, cfg=cfg,
                                       prefer_dynamic=False, scroll_footer=False)
            if hf and getattr(hf, "ok", False):
                excerpt = _html_to_text(hf.html)
    except Exception:
        excerpt = None
    return _DocWithExcerpt(doc, excerpt)


def _default_fetch_html(url: str, engine_cfg):
    # Vendor homepage footer mining: try the fast STATIC path first (footers on long-tail
    # vendor homepages are usually in static markup); the dynamic scroll path is reserved
    # for the verified companion-discovery pipeline. Static-first keeps lookup bounded.
    hf = companions.fetch_html(url, cfg=engine_cfg, prefer_dynamic=False,
                               scroll_footer=False)
    if hf and getattr(hf, "ok", False) and getattr(hf, "html", ""):
        return hf
    # fall back to the dynamic path only if static yielded nothing.
    return companions.fetch_html(url, cfg=engine_cfg)


def _default_resolve(hosts, timeout_s: float = 5.0):
    """FAST DNS pre-flight: a short-timeout stdlib getaddrinfo per host -> {host: [ips]}.

    We deliberately do NOT use the DoH resolver here: its multi-endpoint A+AAAA+retry path
    can spend ~90s on a dead host, which defeats the pre-flight's whole purpose (skip dead
    domains cheaply). A bounded socket.getaddrinfo returns NXDOMAIN fast; a real host
    resolves fast. Each host is resolved in its own thread with a hard wall so a single
    slow lookup cannot stall the batch."""
    import socket  # noqa: PLC0415
    import concurrent.futures as _cf  # noqa: PLC0415

    def _one(h):
        try:
            infos = socket.getaddrinfo(h, 443, proto=socket.IPPROTO_TCP)
            return [i[4][0] for i in infos]
        except Exception:
            return []

    out = {}
    with _cf.ThreadPoolExecutor(max_workers=len(hosts) or 1) as ex:
        futs = {ex.submit(_one, h): h for h in hosts}
        for fut, h in futs.items():
            try:
                out[h] = fut.result(timeout=timeout_s)
            except Exception:
                out[h] = []
    return out


def _html_to_text(html: Optional[str], n: int = 4000) -> Optional[str]:
    """Cheap visible-text extraction from raw HTML for excerpt purposes (parked/controller).
    Uses lxml when available; defensive (returns None on any failure)."""
    if not html or "<" not in html:
        return html[:n] if html else None
    try:
        import lxml.html as LH  # noqa: PLC0415
        doc = LH.fromstring(html)
        for bad in doc.xpath("//script | //style | //noscript"):
            bad.getparent().remove(bad)
        txt = doc.text_content()
        return " ".join(txt.split())[:n]
    except Exception:
        return html[:n]


def _doc_excerpt(doc, n: int = 4000) -> Optional[str]:
    """Best-effort cleaned-text excerpt from a DocumentRecord-like object (side-channel)."""
    for attr in ("_excerpt", "cleaned_text", "_cleaned_text", "text", "cleaned"):
        v = getattr(doc, attr, None)
        if isinstance(v, str) and v:
            return v[:n]
    return None


def _default_github_latest_commit(owner_repo: str) -> Optional[dict]:
    """Query GitHub for the latest commit of the default branch. Bounded, defensive.
    Uses the public commits API (no auth needed for public repos / low rate)."""
    import json  # noqa: PLC0415
    import urllib.request  # noqa: PLC0415
    api = f"https://api.github.com/repos/{owner_repo}/commits?per_page=1"
    req = urllib.request.Request(api, headers={
        "User-Agent": "scraper-v2-provenance", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read().decode("utf-8", "replace"))
    if isinstance(data, list) and data:
        c = data[0]
        return {"sha": c.get("sha"),
                "date": (c.get("commit", {}).get("committer", {}) or {}).get("date")}
    return None


# --------------------------------------------------------------------------- #
# tiny duck-typed home doc for companions.discover_companions (it reads url_final).
# --------------------------------------------------------------------------- #
class _fake_doc:
    def __init__(self, url: str):
        self.url_final = url
        self.url_requested = url
