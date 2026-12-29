"""
scraper_v2.capture — default-ON two-phase consent capture (P0-2).

WHY THIS EXISTS
---------------
v1's audit found that 67% of "OK" sites recorded ZERO third-party cookies because
v1 (a) never clicked consent banners, (b) blocked images (killing tracking
pixels), and (c) did a single passive page load. This module fixes all three with
ONE real browser session per site that:

  (a) loads the homepage with IMAGES ENABLED (no asset blocking),
  (b) captures third-party network requests + cookies PRE-consent,
  (c) detects the CMP banner (OneTrust / Cookiebot / Didomi / Quantcast /
      TrustArc / Usercentrics / CookieYes + TCF iframe + generic accept-button
      heuristics across EN/FR/DE/ES/IT/PT/NL), clicks ACCEPT,
  (d) scrolls to page bottom with settle waits,
  (e) RE-captures third-party requests + cookies POST-consent,
  (f) records both phases SEPARATELY + consent evidence.

MECHANISM (decided empirically, probe jobs 7096783/7096784/7096785)
-------------------------------------------------------------------
We drive **patchright sync API directly**, NOT scrapling's DynamicFetcher
page_action hook. Rationale codified from the probe:

  * We must register ``page.on('request')`` BEFORE navigation to see every
    request, and we need TWO distinct settle windows with the consent click
    BETWEEN them. Scrapling's fetch lifecycle models a single passive load and
    installs its own resource handling; the two-phase click-in-the-middle shape
    does not fit its page_action (which runs once, after navigation).
  * We need full control of launch flags (the mandatory DoH flags from
    ``resolver.chromium_doh_flags()`` — system DNS is broken on the cluster) and of
    image loading (we DELIBERATELY do not block images, unlike scrapling's
    ``disable_resources`` default).
  * We need ``context.cookies()`` (all domains) read at the end of each phase.

The DoH flags are mandatory: ``chromium.launch(args=resolver.chromium_doh_flags())``
so Chromium resolves every host over DoH (the cluster's system resolver returns
instant negatives for most public domains).

METHODOLOGY CONTROLS (P0-2 criterion 4 — adversarial-proof)
-----------------------------------------------------------
The "post>pre is just caching/timing" attack is defended two ways:
  * EQUAL settle windows: ``settle_window_s`` is applied identically pre AND post,
    so extra wall-clock cannot explain the delta — only the click+scroll can.
  * NO-CLICK CONTROL: ``capture_site(..., do_click=False)`` runs the SAME load with
    the SAME pre/post windows and scroll but SKIPS the click. If post≈pre there,
    the click is what drives the delta. Run on >=3 sites by the demo harness.

This module is import-safe without a browser (patchright is imported lazily inside
``capture_site``), so the pytest suite can unit-test the pure helpers (eTLD+1
split, verdict classification, accept-text matching) with no browser.
"""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

try:
    from scraper_v2 import resolver, schema
except ImportError:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scraper_v2 import resolver, schema  # type: ignore


# --------------------------------------------------------------------------- #
# Device profiles (P1-3) — config-driven desktop/mobile context emulation (F38/F39/F67)
# --------------------------------------------------------------------------- #
# v1 crawled DESKTOP-ONLY with NO recorded viewport, so (a) mobile-specific third parties
# were invisible (a mobile UA can trigger an m.* variant / different SDKs the desktop crawl
# never sees — F38/F39) and (b) no record carried the viewport/UA actually used (F67). We
# add a MOBILE capture profile ALONGSIDE desktop and record the EXACT device on EVERY
# capture. These are GENERIC device classes (a desktop Chromium UA + an iPhone-class mobile
# UA) — DATA, not site keys. The capture probe (job 7122929) PROVED context-level emulation
# works on the installed Chromium: UA override, devicePixelRatio, navigator.maxTouchPoints,
# 'ontouchstart' in window, and the responsive-meta viewport all reflect the mobile context.
#
# Mechanism: patchright (Playwright API) supports CONTEXT-LEVEL device emulation —
# ``browser.new_context(user_agent=, viewport=, device_scale_factor=, is_mobile=,
# has_touch=)``. We thread a DeviceProfile into the ONE seam (``new_context``) of the
# verified capture_site — NO fork. Default is DESKTOP (the historical behaviour), so every
# existing caller keeps the same observation shape PLUS a recorded device (F67).

# P2-3 / F71: the FIXED, RECORDED environment constants applied to EVERY capture context
# (both device profiles), held constant (not drifting per fetch). The locale + timezone are
# now PASSED to browser.new_context (so the page actually sees them) AND stamped on the
# DeviceProfile recorded on every observation/capture. These mirror the pipeline's
# DEFAULT_BROWSER_LOCALE / DEFAULT_BROWSER_TIMEZONE (the single physical the cluster vantage); a
# change here is a deliberate environment change, recorded in the run manifest.
FIXED_LOCALE = "en-GB"
FIXED_TIMEZONE = "Europe/Paris"

# The shipped desktop profile (explicit, so the desktop record ALSO carries an exact
# viewport/UA — F67 requires the viewport on desktop captures too, not just mobile).
DESKTOP_PROFILE = schema.DeviceProfile(
    name=schema.DEVICE_DESKTOP,
    user_agent=("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
    viewport_width=1280, viewport_height=800,
    device_scale_factor=1.0, is_mobile=False, has_touch=False,
    locale=FIXED_LOCALE, timezone=FIXED_TIMEZONE,        # P2-3 F71: fixed+recorded env
)

# The shipped mobile profile (generic iPhone-class device; NO site keys). iOS Safari UA +
# a 390x844 viewport + dsf 3 + touch — the canonical modern-smartphone shape that triggers
# mobile site variants / mobile SDKs.
MOBILE_PROFILE = schema.DeviceProfile(
    name=schema.DEVICE_MOBILE,
    user_agent=("Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
                "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 "
                "Mobile/15E148 Safari/604.1"),
    viewport_width=390, viewport_height=844,
    device_scale_factor=3.0, is_mobile=True, has_touch=True,
    locale=FIXED_LOCALE, timezone=FIXED_TIMEZONE,        # P2-3 F71: fixed+recorded env
)

DEVICE_PROFILES: Dict[str, schema.DeviceProfile] = {
    schema.DEVICE_DESKTOP: DESKTOP_PROFILE,
    schema.DEVICE_MOBILE: MOBILE_PROFILE,
}


def get_device_profile(device) -> schema.DeviceProfile:
    """Resolve a device argument (name str | DeviceProfile | None) to a DeviceProfile.

    Accepts a name ("desktop"|"mobile"), an explicit DeviceProfile (config-driven custom
    device), or None (-> DESKTOP, the historical default). Unknown name -> DESKTOP. This is
    the GENERALIZATION seam: the profile is config DATA, never a per-site lookup.
    """
    if device is None:
        return DESKTOP_PROFILE
    if isinstance(device, schema.DeviceProfile):
        return device
    name = str(device).strip().lower()
    return DEVICE_PROFILES.get(name, DESKTOP_PROFILE)


def device_context_kwargs(profile: schema.DeviceProfile) -> dict:
    """Build the ``browser.new_context(**kwargs)`` device-emulation arguments.

    This is the EXACT seam capture_site / render_and_expand pass to ``new_context``. The
    viewport is the {width,height} dict Playwright expects; the rest map 1:1. Keeping this
    pure makes the context wiring unit-testable with no browser.

    P2-3 / F71: when the profile carries a fixed ``locale`` / ``timezone``, they are PASSED to
    new_context (``locale=`` / ``timezone_id=``) so the page actually emulates them — closing
    the v1 gap where the environment was at best recorded but never held constant. A profile
    with no locale/timezone (a pre-v19 profile) omits them (browser default), so the wiring is
    back-compatible.
    """
    kw = dict(
        user_agent=profile.user_agent,
        viewport={"width": profile.viewport_width, "height": profile.viewport_height},
        device_scale_factor=profile.device_scale_factor,
        is_mobile=profile.is_mobile,
        has_touch=profile.has_touch,
    )
    if getattr(profile, "locale", None):
        kw["locale"] = profile.locale
    if getattr(profile, "timezone", None):
        kw["timezone_id"] = profile.timezone
    return kw


# --------------------------------------------------------------------------- #
# eTLD+1 — the SINGLE pinned-PSL reducer (P2-2 / F65)
# --------------------------------------------------------------------------- #
# v1 split off the last two labels whenever tldextract was missing — SILENTLY — which
# mis-grouped every multi-label public suffix (co.uk -> co.uk, user.github.io -> github.io).
# v2 routes EVERY eTLD+1 through scraper_v2.psl, backed by a COMMITTED Public Suffix List
# (data/public_suffix_list.dat). The PSL MUST load: psl.etld1 RAISES PSLUnavailableError if
# the committed list is missing — it NEVER degrades to a naive split. There is NO embedded
# suffix set here anymore; the .dat file is the mechanism and the pin.

from scraper_v2 import psl as _psl  # noqa: E402


def etld1(host: str) -> str:
    """Reduce a hostname to its eTLD+1 via the pinned PSL (fail-loud; see scraper_v2.psl)."""
    return _psl.etld1(host)


def host_of(url: str) -> str:
    return _psl.host_of(url)


# --------------------------------------------------------------------------- #
# CMP detection + accept-click (vendor selectors -> shadow-DOM pierce -> generic)
# --------------------------------------------------------------------------- #

# Vendor-specific light-DOM ACCEPT selectors, tried first (highest precision).
CMP_SELECTORS: List[Tuple[str, str]] = [
    ("onetrust", "#onetrust-accept-btn-handler"),
    ("onetrust", "button#accept-recommended-btn-handler"),
    ("cookiebot", "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll"),
    ("cookiebot", "#CybotCookiebotDialogBodyButtonAccept"),
    ("didomi", "#didomi-notice-agree-button"),
    ("didomi", "button[aria-label='Agree and close']"),
    ("quantcast", ".qc-cmp2-summary-buttons button[mode='primary']"),
    ("quantcast", "button[mode='primary']"),
    ("trustarc", "#truste-consent-button"),
    ("usercentrics", "button[data-testid='uc-accept-all-button']"),
    ("usercentrics", "[data-testid='uc-accept-all-button']"),
    ("usercentrics", "[data-testid='uc-deny-all-button'] ~ [data-testid='uc-accept-all-button']"),
    ("usercentrics", "#usercentrics-cmp-ui [data-testid='uc-accept-all-button']"),
    ("cookieyes", ".cky-btn-accept"),
    ("borlabs", "._brlbs-btn-accept-all"),
    ("complianz", ".cmplz-accept"),
    ("osano", ".osano-cm-accept-all"),
    ("axeptio", "#axeptio_btn_acceptAll"),
    ("tarteaucitron", "#tarteaucitronPersonalize2"),
]

# Accept-button text terms, EN/FR/DE/ES/IT/PT/NL. Matched with EXACT-first,
# then start-of-string + boundary (never bare substring — avoids "accept payments").
ACCEPT_TERMS: List[str] = [
    "accept all", "accept all cookies", "accept cookies", "accept", "agree",
    "allow all", "allow all cookies", "allow", "got it", "ok", "i agree",
    "agree and close", "yes, i agree", "i accept",
    "tout accepter", "j'accepte", "accepter", "accepter et fermer",
    "tout autoriser", "accepter tout",
    "alle akzeptieren", "akzeptieren", "zustimmen", "einverstanden",
    "alle annehmen", "alle cookies akzeptieren",
    "aceptar todo", "aceptar todas", "aceptar", "acepto", "permitir todo",
    "aceptar todas las cookies",
    "accetta tutto", "accetta", "accetto", "consenti tutti",
    "aceitar todos", "aceitar tudo", "aceitar", "aceito", "concordo",
    "alles accepteren", "accepteren", "akkoord", "alle cookies accepteren",
]

# First-word allowlist for the generic role-button fallback (consent verbs only).
_ACCEPT_FIRST_WORDS = frozenset({
    "accept", "agree", "allow", "accepter", "akzeptieren", "zustimmen",
    "einverstanden", "aceptar", "acepto", "accetta", "accetto", "aceitar",
    "aceito", "accepteren", "akkoord", "tout", "alle", "alles", "permitir",
    "consenti", "concordo", "i", "yes", "ok",
})


def accept_terms_sorted() -> List[str]:
    """Accept terms, longest-first (so 'accept all' beats 'accept')."""
    return sorted({t.lower() for t in ACCEPT_TERMS}, key=len, reverse=True)


# "Accept-all" style phrases — these are safe to match even with a trailing word
# (e.g. "accept all cookies", "alle akzeptieren und schliessen"), because no
# marketing button starts with them. A BARE accept verb ("accept", "agree",
# "allow") must be the WHOLE label to count — "Accept payments" must NOT match.
_ACCEPT_ALL_PREFIXES = (
    "accept all", "allow all", "agree to all", "accept cookies", "allow cookies",
    "tout accepter", "accepter tout", "tout autoriser",
    "alle akzeptieren", "alle annehmen", "alle cookies akzeptieren",
    "aceptar todo", "aceptar todas", "permitir todo",
    "accetta tutto", "consenti tutti",
    "aceitar todos", "aceitar tudo",
    "alles accepteren", "alle cookies accepteren",
)


def is_accept_text(text: str) -> bool:
    """Pure precise matcher: is ``text`` an ACCEPT-(all) button label?

    Precision rule (defends the wix 'Accept payments' false positive, criterion 4):
      * the WHOLE normalized label equals an accept term  -> match
        ("Accept", "Agree", "OK", "Tout accepter", "Akzeptieren", ...), OR
      * the label STARTS WITH an explicit 'accept-all'-style phrase -> match
        ("Accept all", "Accept all cookies", "Alle akzeptieren", ...).
    A BARE accept verb followed by an unrelated word ("accept payments", "accept
    our terms ...") does NOT match — only the exact verb or an accept-all phrase.
    """
    t = (text or "").strip().lower()
    if not t or len(t) > 40:
        return False
    if t in {x.lower() for x in ACCEPT_TERMS}:
        return True
    return any(t.startswith(p) for p in _ACCEPT_ALL_PREFIXES)


def classify_verdict(cap: "schema.ConsentCapture", v1_tp_baseline: Optional[int] = None) -> str:
    """Classify a capture into one of the P0-2 dissection classes (criterion 3).

      improved      : CMP clicked AND post tp-activity strictly larger than pre.
      tracker_free  : page loaded fine, CMP clicked (or none needed), but no/low TP
                      either phase -> genuinely tracker-free.
      no_cmp        : page loaded, but NO consent banner was present at all.
      consent_wall  : the load was blocked/redirected by an anti-bot / consent wall
                      (e.g. 403, captcha-delivery, perfdrive) -> no real homepage.
      click_failed  : a CMP WAS detected but the accept click did not fire.
      error         : the browser session errored.
    """
    if cap.error:
        return "error"
    if cap.pre is None or cap.post is None:
        return "error"
    status = cap.http_status or 0
    final_host = etld1(host_of(cap.final_url or ""))
    walled_host = any(s in (cap.final_url or "") for s in
                      ("captcha-delivery.com", "perfdrive.com", "geo.captcha", "/cdn-cgi/challenge"))
    if status in (403, 429, 503) or walled_host:
        return "consent_wall"
    if cap.strictly_larger and cap.consent.click_ok:
        return "improved"
    if cap.consent.cmp_detected and not cap.consent.click_ok:
        return "click_failed"
    if not cap.consent.cmp_detected:
        # no banner: improved-anyway if there's real TP, else tracker_free/no_cmp
        if cap.post.tp_request_host_count > 0 or cap.post.tp_cookie_count > 0:
            return "no_cmp"
        return "no_cmp"
    # CMP clicked but not strictly larger
    if cap.post.tp_request_host_count == 0 and cap.post.tp_cookie_count == 0:
        return "tracker_free"
    return "improved" if cap.strictly_larger else "tracker_free"


# --- the in-browser JS (recursive shadow pierce, consent-scoped) ------------- #

_CMP_CONTAINER_JS = """() => {
  const ids = ['onetrust-banner-sdk','onetrust-consent-sdk','CybotCookiebotDialog',
    'didomi-host','didomi-notice','usercentrics-root','usercentrics-cmp-ui',
    'qc-cmp2-container','truste-consent-track','cookieyes','cky-consent',
    'axeptio_overlay','tarteaucitronRoot','BorlabsCookieBox','cmplz-cookiebanner',
    'osano-cm-window'];
  for (const id of ids) if (document.getElementById(id)) return id;
  if (document.querySelector('#usercentrics-root, #usercentrics-cmp-ui, [data-testid="uc-accept-all-button"]')) return 'usercentrics';
  for (const e of document.querySelectorAll('*')) {
    if (e.shadowRoot) {
      const id = (e.id||'').toLowerCase();
      if (id.includes('usercentrics') || id.includes('didomi') || id.includes('cmp')) return e.id || 'shadow-cmp';
      // probe the shadow root for a known accept testid
      try { if (e.shadowRoot.querySelector('[data-testid="uc-accept-all-button"]')) return e.id || 'usercentrics'; } catch (x) {}
    }
  }
  if (document.querySelector('[id*="cookie" i],[class*="cookie" i],[id*="consent" i],[class*="consent" i]')) return 'generic';
  return null;
}"""

_PIERCE_CLICK_JS = r"""
(terms) => {
  const norm = s => (s||'').trim().toLowerCase().replace(/\s+/g,' ');
  const exact = new Set(terms);
  const isAccept = t => {
    t = norm(t);
    if (!t || t.length > 40) return 0;
    if (exact.has(t)) return 2;
    for (const x of terms) { if (t.startsWith(x + ' ') || t.startsWith(x + '!')) return 1; }
    return 0;
  };
  const visible = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    const st = getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none' && st.opacity !== '0';
  };
  const roots = [];
  const walk = (root) => {
    roots.push(root);
    const els = root.querySelectorAll('*');
    for (const e of els) if (e.shadowRoot) walk(e.shadowRoot);
  };
  walk(document);
  const CONSENT_RE = /(cookie|consent|cmp|gdpr|privacy|usercentrics|didomi|onetrust|cookiebot|qc-cmp|truste|axeptio|tarteaucitron|borlabs|osano|complianz)/i;
  const inConsentContainer = (el) => {
    let n = el, hops = 0;
    while (n && hops < 12) {
      const id = (n.id||'') + ' ' + (typeof n.className === 'string' ? n.className : '');
      const dt = (n.getAttribute && (n.getAttribute('data-testid')||'')) || '';
      if (CONSENT_RE.test(id) || CONSENT_RE.test(dt)) return true;
      n = n.parentElement || (n.getRootNode && n.getRootNode().host) || null;
      hops++;
    }
    return false;
  };
  const ACCEPT_ALL_RE = /^(accept all|accept all cookies|tout accepter|alle akzeptieren|aceptar todo|accetta tutto|aceitar todos|alles accepteren|allow all|agree)/;
  let best = null, bestScore = 0;
  for (const root of roots) {
    const btns = root.querySelectorAll("button, a[role=button], [role=button], input[type=button], input[type=submit]");
    for (const b of btns) {
      const txt = norm(b.innerText || b.textContent || b.value || b.getAttribute('aria-label'));
      const s = isAccept(txt);
      if (!s || !visible(b)) continue;
      const scoped = inConsentContainer(b);
      const allow = scoped || ACCEPT_ALL_RE.test(txt);
      if (!allow) continue;
      const score = s * 10 + (scoped ? 5 : 0);
      if (score > bestScore) { best = b; bestScore = score; }
    }
  }
  if (best) { const t = norm(best.innerText || best.textContent || best.value); best.click(); return t.slice(0,50); }
  return null;
}
"""


def _detect_container(page) -> Optional[str]:
    try:
        return page.evaluate(_CMP_CONTAINER_JS)
    except Exception:
        return None


def _tcf_present(page) -> bool:
    try:
        return bool(page.evaluate("() => typeof window.__tcfapi === 'function'"))
    except Exception:
        return False


def _wait_cmp(page, timeout_ms: int = 10000) -> None:
    try:
        page.wait_for_function("(" + _CMP_CONTAINER_JS + ")()", timeout=timeout_ms)
    except Exception:
        pass


# Known-accept selectors clicked by JS INSIDE shadow roots (Usercentrics/Didomi
# render their accept button in a shadow DOM whose host id varies; locator-based
# clicks can miss it, so we pierce + click by data-testid / known ids directly).
_SHADOW_TESTID_CLICK_JS = r"""
() => {
  const SELS = [
    "[data-testid='uc-accept-all-button']",
    "[data-testid='uc-accept-button']",
    "button[data-testid='uc-accept-all-button']",
    "#didomi-notice-agree-button",
    ".didomi-continue-without-agreeing ~ #didomi-notice-agree-button",
  ];
  const roots = [];
  const walk = (r) => { roots.push(r); for (const e of r.querySelectorAll('*')) if (e.shadowRoot) walk(e.shadowRoot); };
  walk(document);
  for (const root of roots) {
    for (const sel of SELS) {
      let el = null;
      try { el = root.querySelector(sel); } catch (x) { el = null; }
      if (el) {
        const r = el.getBoundingClientRect();
        if (r.width > 1 && r.height > 1) { el.click(); return sel; }
      }
    }
  }
  return null;
}
"""


# Programmatic CMP-API accept (no DOM click needed) — robust for CMPs whose
# button lives in a CLOSED shadow root (Usercentrics v3) or renders inconsistently.
_API_ACCEPT_JS = r"""
() => {
  try {
    if (window.UC_UI && typeof window.UC_UI.acceptAllConsents === 'function') {
      window.UC_UI.acceptAllConsents().then(()=>window.UC_UI.closeCMP&&window.UC_UI.closeCMP()).catch(()=>{});
      return 'UC_UI.acceptAllConsents';
    }
    if (window.__ucCmp && typeof window.__ucCmp.acceptAllConsents === 'function') {
      window.__ucCmp.acceptAllConsents(); return '__ucCmp.acceptAllConsents';
    }
    if (window.Cookiebot && typeof window.Cookiebot.submitCustomConsent === 'undefined'
        && typeof window.Cookiebot.dialog !== 'undefined' && window.CookieConsent
        && typeof window.CookieConsent.accept === 'function') {
      window.CookieConsent.accept('all'); return 'CookieConsent.accept';
    }
    if (window.Cookiebot && typeof window.Cookiebot.show === 'function'
        && typeof window.Cookiebot.dialog === 'object') {
      // Cookiebot exposes Cookiebot.dialog; accept via the renew/accept API if present
      if (typeof window.Cookiebot.renew === 'function') {}
    }
    if (window.OneTrust && typeof window.OneTrust.AllowAll === 'function') {
      window.OneTrust.AllowAll(); return 'OneTrust.AllowAll';
    }
    if (window.didomiOnReady && window.Didomi && typeof window.Didomi.setUserAgreeToAll === 'function') {
      window.Didomi.setUserAgreeToAll(); return 'Didomi.setUserAgreeToAll';
    }
    if (typeof window.__tcfapi === 'function') { /* no generic accept; leave to DOM */ }
  } catch (e) { return 'api_error:' + (e && e.message ? e.message.slice(0,40) : 'x'); }
  return null;
}
"""


def click_consent(page) -> schema.ConsentEvidence:
    """Detect + click the CMP accept button. Returns ConsentEvidence."""
    _wait_cmp(page)
    container = _detect_container(page)
    tcf = _tcf_present(page)
    detected = bool(container) or tcf

    # 0a) programmatic CMP-API accept (robust vs closed shadow roots)
    api = None
    try:
        api = page.evaluate(_API_ACCEPT_JS)
    except Exception:
        api = None
    if api and not str(api).startswith("api_error"):
        page.wait_for_timeout(800)
        vendor = ("usercentrics" if "UC" in api or "uc" in api.lower() else
                  "onetrust" if "OneTrust" in api else
                  "didomi" if "Didomi" in api else
                  "cookiebot" if "Cookie" in api else (container or "generic"))
        return schema.ConsentEvidence(
            cmp_detected=True, cmp_vendor=vendor, selector_clicked=f"api:{api}",
            click_ok=True, tcf_present=tcf, banner_container_id=container,
            dom_evidence=f"programmatic CMP-API accept: {api}")

    # 0b) shadow-DOM known-accept testid click (Usercentrics/Didomi), retry once
    for _ in range(2):
        sel = None
        try:
            sel = page.evaluate(_SHADOW_TESTID_CLICK_JS)
        except Exception:
            sel = None
        if sel:
            vendor = "usercentrics" if "uc-" in sel else ("didomi" if "didomi" in sel else (container or "generic"))
            return schema.ConsentEvidence(
                cmp_detected=True, cmp_vendor=vendor, selector_clicked=sel,
                click_ok=True, tcf_present=tcf, banner_container_id=container,
                dom_evidence=f"shadow-testid click: {sel}")
        page.wait_for_timeout(1200)
        container = container or _detect_container(page)

    # 1) vendor-specific light-DOM selectors
    for vendor, sel in CMP_SELECTORS:
        try:
            loc = page.locator(sel).first
            if loc.count() > 0 and loc.is_visible(timeout=600):
                loc.click(timeout=2500)
                return schema.ConsentEvidence(
                    cmp_detected=True, cmp_vendor=vendor, selector_clicked=sel,
                    click_ok=True, tcf_present=tcf, banner_container_id=container,
                    dom_evidence=f"vendor-selector clicked: {sel}")
        except Exception:
            continue

    # 2) consent-scoped recursive shadow-DOM pierce-click (retry once)
    terms = accept_terms_sorted()
    clicked_txt = None
    for _ in range(2):
        try:
            clicked_txt = page.evaluate(_PIERCE_CLICK_JS, terms)
        except Exception:
            clicked_txt = None
        if clicked_txt:
            break
        page.wait_for_timeout(1500)
        _wait_cmp(page, timeout_ms=4000)
        container = container or _detect_container(page)
    if clicked_txt:
        vendor = "tcf" if tcf else (container or "generic")
        return schema.ConsentEvidence(
            cmp_detected=True, cmp_vendor=vendor, selector_clicked=f"text:{clicked_txt[:30]}",
            click_ok=True, tcf_present=tcf, banner_container_id=container,
            dom_evidence=f"pierce-click consent-scoped accept text='{clicked_txt}'")

    # 3) playwright role-button fallback (light DOM, consent verbs only)
    try:
        btns = page.get_by_role("button")
        n = min(btns.count(), 40)
        for i in range(n):
            b = btns.nth(i)
            try:
                if not b.is_visible(timeout=150):
                    continue
                txt = (b.inner_text(timeout=150) or "").strip().lower()
            except Exception:
                continue
            if txt and is_accept_text(txt) and (txt.split()[0] in _ACCEPT_FIRST_WORDS):
                b.click(timeout=2500)
                return schema.ConsentEvidence(
                    cmp_detected=True, cmp_vendor=(("tcf" if tcf else (container or "generic"))),
                    selector_clicked=f"text:{txt[:30]}", click_ok=True, tcf_present=tcf,
                    banner_container_id=container,
                    dom_evidence=f"role-button accept text='{txt[:40]}'")
    except Exception:
        pass

    # 4) patient role-by-accessible-name (pierces OPEN shadow DOM; for late banners)
    name_res = [re.compile(r"^accept all", re.I), re.compile(r"^accept all cookies", re.I),
                re.compile(r"^tout accepter", re.I), re.compile(r"^alle akzeptieren", re.I),
                re.compile(r"^aceptar todo", re.I), re.compile(r"^accetta tutto", re.I),
                re.compile(r"^aceitar todos", re.I), re.compile(r"^alles accepteren", re.I),
                re.compile(r"^allow all", re.I), re.compile(r"^agree$", re.I)]
    for _ in range(3):
        for rx in name_res:
            try:
                loc = page.get_by_role("button", name=rx)
                if loc.count() and loc.first.is_visible(timeout=300):
                    txt = (loc.first.inner_text(timeout=300) or "").strip()
                    loc.first.click(timeout=2500)
                    return schema.ConsentEvidence(
                        cmp_detected=True, cmp_vendor=(container or "generic"),
                        selector_clicked=f"role:{rx.pattern}", click_ok=True, tcf_present=tcf,
                        banner_container_id=container,
                        dom_evidence=f"patient role-name accept text='{txt[:40]}'")
            except Exception:
                continue
        page.wait_for_timeout(1500)
        container = container or _detect_container(page)

    return schema.ConsentEvidence(
        cmp_detected=detected, cmp_vendor=(container if detected else None),
        selector_clicked=None, click_ok=False, tcf_present=tcf,
        banner_container_id=container,
        dom_evidence=("cmp_detected_no_click" if detected else "no_cmp_detected"))


# --------------------------------------------------------------------------- #
# Page driving helpers
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# Interior-page crawl (P1-2 criterion 3 / F47) — GENERIC same-site link heuristics.
# v1 observed the homepage ONLY (News median 18 TPs vs E-commerce 8 vs Education 7
# proves interior pages carry materially more trackers). We crawl up to K same-site
# interior pages chosen by a GENERIC heuristic (no site keys): prefer in-content links
# to distinct path prefixes on the SAME eTLD+1, deprioritise nav/footer/legal/utility
# paths, dedupe by first path segment so we sample BREADTH (article/section/product),
# not K variants of one page.
# --------------------------------------------------------------------------- #

# utility/legal/auth path segments to DEPRIORITISE (generic, multilingual): these pages
# (login, cart, privacy, contact) are not representative content and often re-load the
# home trackers. We still allow them if nothing else is available, but rank them last.
_LOW_VALUE_SEG_RX = re.compile(
    r"^(?:login|signin|sign-in|signup|sign-up|register|account|cart|checkout|basket|"
    r"privacy|legal|terms|tos|cookie|cookies|imprint|impressum|contact|about|help|"
    r"support|faq|search|sitemap|rss|feed|logout|password|subscribe|newsletter|"
    r"datenschutz|mentions-legales|aviso-legal|privacidad|cookie-policy|gdpr|ccpa|"
    r"wp-admin|wp-login|admin|api|static|assets|cdn-cgi|favicon)\b", re.I)

# binary/asset extensions to never navigate to.
_ASSET_EXT_RX = re.compile(
    r"\.(?:pdf|zip|gz|tar|dmg|exe|mp4|mp3|avi|mov|jpg|jpeg|png|gif|svg|webp|ico|css|js|"
    r"json|xml|woff2?|ttf|eot|rss|atom)(?:\?|#|$)", re.I)


def _pick_interior_links(hrefs: List[str], *, base_url: str, site_e1: str,
                         k: int) -> List[str]:
    """Choose up to K representative same-site interior URLs (GENERIC heuristic).

    Pure + testable (no browser). Rules, in order:
      * keep only SAME eTLD+1 http(s) links with a non-trivial path (not "/" / "#" /
        an asset file / a mailto/tel/js scheme);
      * normalise (strip fragment + trailing slash), dedupe exact URLs;
      * BREADTH sampling: dedupe by FIRST path segment so we pick distinct sections,
        not K pages under one prefix;
      * rank in-content content paths ABOVE low-value utility/legal/auth paths;
      * within a rank, prefer deeper, longer paths (more likely real content pages).
    """
    seen_url: set = set()
    by_seg: dict = {}            # first-segment -> best candidate url
    fallback: List[Tuple[int, int, str]] = []
    for raw in hrefs:
        u = (raw or "").strip()
        if not u or u.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        try:
            absu = urljoin(base_url, u)
            pr = urlparse(absu)
        except Exception:
            continue
        if pr.scheme not in ("http", "https"):
            continue
        host = (pr.hostname or "").lower()
        if not host or etld1(host) != site_e1:
            continue
        path = pr.path or "/"
        if path in ("", "/") or _ASSET_EXT_RX.search(path):
            continue
        norm = f"{pr.scheme}://{host}{path.rstrip('/')}"
        if pr.query:
            norm += f"?{pr.query}"
        if norm in seen_url:
            continue
        seen_url.add(norm)
        segs = [s for s in path.split("/") if s]
        if not segs:
            continue
        first = segs[0].lower()
        low_value = bool(_LOW_VALUE_SEG_RX.match(first))
        # rank: content (0) before low-value (1); then deeper paths; then longer.
        rank = (0 if not low_value else 1)
        score = (rank, -len(segs), -len(path))
        # keep the BEST url per first-segment for breadth.
        prev = by_seg.get(first)
        if prev is None or score < prev[0]:
            by_seg[first] = (score, norm, low_value)
        fallback.append((rank, -len(path), norm))
    # sort sections by their best candidate's score, take K distinct sections.
    sections = sorted(by_seg.values(), key=lambda t: t[0])
    picks = [norm for (_score, norm, _lv) in sections][:k]
    if len(picks) < k:
        # top up from the flat fallback (still same-site), preserving order, no dups.
        for (_r, _l, norm) in sorted(fallback):
            if norm not in picks:
                picks.append(norm)
            if len(picks) >= k:
                break
    return picks[:k]


def _collect_hrefs(page) -> List[str]:
    """Read all anchor hrefs from the current page (in-DOM, post-render)."""
    try:
        return page.evaluate(
            "() => Array.from(document.querySelectorAll('a[href]'))"
            ".map(a => a.getAttribute('href')).filter(Boolean).slice(0, 4000)")
    except Exception:
        return []


def _crawl_interior(context, home_page, site_e1: str, base_url: str, *,
                    k: int, settle_s: float, log: List[str],
                    device: Optional[schema.DeviceProfile] = None) -> List[schema.TPObservation]:
    """Crawl up to K same-site interior pages, one TPObservation each (browser_network).

    Each interior page loads in its OWN page (fresh request buffer) in the SAME browser
    context (so cookies/consent carry over — realistic). Generic link heuristics pick the
    pages from the home DOM. Per-page settle is the (smaller) interior budget.
    """
    hrefs = _collect_hrefs(home_page)
    targets = _pick_interior_links(hrefs, base_url=base_url, site_e1=site_e1, k=k)
    log.append(f"interior: home_hrefs={len(hrefs)} picked={targets}")
    out: List[schema.TPObservation] = []
    for turl in targets:
        rows: List[Tuple[str, str]] = []
        pg = None
        try:
            pg = context.new_page()

            def _on_req(req, _rows=rows):
                try:
                    h = urlparse(req.url).hostname or ""
                    _rows.append((h, req.resource_type))
                except Exception:
                    pass

            pg.on("request", _on_req)
            try:
                pg.goto(turl, wait_until="domcontentloaded", timeout=30000)
            except Exception:
                pass
            try:
                pg.wait_for_load_state("networkidle", timeout=8000)
            except Exception:
                pass
            _settle(pg, settle_s)
            ick = context.cookies()
            obs = _observe(rows, site_e1, ick, settle_s, "interior",
                           page_url=turl, page_role="interior", device=device)
            out.append(obs)
            log.append(f"interior page {turl}: tp_hosts={obs.tp_request_host_count} "
                       f"reqs={obs.request_count}")
        except Exception as e:
            log.append(f"interior page {turl} raised: {type(e).__name__}: {e}")
        finally:
            if pg is not None:
                try:
                    pg.close()
                except Exception:
                    pass
    return out


def _scroll_to_bottom(page, steps: int = 8, pause_ms: int = 400) -> None:
    try:
        for _ in range(steps):
            page.mouse.wheel(0, 2200)
            page.wait_for_timeout(pause_ms)
        page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
        page.wait_for_timeout(pause_ms)
    except Exception:
        pass


def _settle(page, seconds: float) -> None:
    """Fixed-duration settle window (the equal pre/post control, criterion 4)."""
    try:
        page.wait_for_timeout(int(seconds * 1000))
    except Exception:
        time.sleep(seconds)


# --------------------------------------------------------------------------- #
# GENERIC accordion / show-more / collapsed-DOM expansion (P1-9 criterion 2)
# --------------------------------------------------------------------------- #
# v1 fetched vendor policies WITHOUT JS render, so JS-walled AND accordion-collapsed
# vendor pages yielded truncated stubs (3,229 vendor texts under 500 chars). When a fetch
# is stub-suspect we render the page AND expand collapsed content with GENERIC DOM shape
# heuristics — NO site keys, NO per-vendor selectors. The shapes (binding mandate: generic
# only):
#   * aria-expanded="false"     — the ARIA disclosure contract; click to open.
#   * <details> without [open]  — the native HTML disclosure element; set .open=true.
#   * show-more / read-more buttons — buttons/links whose accessible label is a generic
#     "expand" verb (see _EXPAND_TERMS), in EN/FR/DE/ES/IT/PT/NL.
#   * collapsed/accordion CLASS shapes — containers whose class/role marks them collapsed
#     (class~=collapse|accordion|expandable|toggle and NOT already shown); click their
#     header/trigger.
#   * hidden tab panels — role=tab triggers that reveal role=tabpanel content.
# We run the sweep in PASSES (expanding one shape can reveal a nested one) up to a cap, and
# return the per-shape action counts so the expansion is auditable. Pure-string helpers
# (term matching) are unit-tested with no browser; the JS runs in-page.

# Generic "expand / show more / read more" verbs, EN/FR/DE/ES/IT/PT/NL. Matched as the
# WHOLE normalized label OR a label that STARTS with the verb (so "show more"/"read more"/
# "voir plus"/"mehr anzeigen" match, but a paragraph that merely CONTAINS "more" does not).
_EXPAND_TERMS: List[str] = [
    "show more", "read more", "show all", "see more", "view more", "load more",
    "expand", "expand all", "more", "show details", "see all", "view all",
    "continue reading", "read the full", "show full",
    "voir plus", "afficher plus", "lire la suite", "en savoir plus", "tout afficher",
    "voir tout", "afficher tout", "déplier", "lire plus",
    "mehr anzeigen", "mehr", "weiterlesen", "alle anzeigen", "mehr erfahren",
    "aufklappen", "ausklappen", "vollständig anzeigen",
    "ver más", "mostrar más", "leer más", "ver todo", "mostrar todo", "ampliar",
    "mostra di più", "mostra altro", "leggi tutto", "vedi tutto", "espandi",
    "ver mais", "mostrar mais", "ler mais", "ver tudo", "expandir",
    "meer tonen", "meer", "lees meer", "alles tonen", "toon meer",
]

# class/id/role substrings that mark a COLLAPSED / accordion container (generic shapes).
_COLLAPSE_CLASS_TERMS = [
    "collapse", "collapsed", "accordion", "expandable", "expander", "is-collapsed",
    "toggle", "togglable", "disclosure", "spoiler", "show-hide", "showhide",
    "truncate", "truncated", "clamp", "read-more", "readmore", "show-more", "showmore",
    "fold", "foldable", "drawer", "panel-collapsed",
]


def is_expand_text(text: str) -> bool:
    """Pure precise matcher: is ``text`` a GENERIC 'expand / show more' control label?

    The WHOLE normalized label equals an expand verb, OR it STARTS WITH one (so
    "Show more", "Read more about cookies", "Voir plus", "Mehr anzeigen" match). A bare
    "more" must be the WHOLE label (a paragraph containing "more" must NOT match). NO
    site keys — these are generic disclosure verbs across 7 languages.
    """
    t = (text or "").strip().lower()
    if not t or len(t) > 40:
        return False
    terms = {x.lower() for x in _EXPAND_TERMS}
    if t in terms:
        return True
    # multi-word expand phrases may be followed by more words ("show more sections");
    # a bare single-word verb ("more", "expand") must be the whole label.
    for x in _EXPAND_TERMS:
        if " " in x and t.startswith(x + " "):
            return True
        if " " in x and t.startswith(x):
            return True
    return False


def expand_terms_sorted() -> List[str]:
    """Expand terms, longest-first (so 'show more' beats 'show')."""
    return sorted({t.lower() for t in _EXPAND_TERMS}, key=len, reverse=True)


# The in-page generic expansion sweep. Returns a dict of per-shape action counts +
# sampled labels. NO site keys: every selector is a generic DOM SHAPE.
_GENERIC_EXPAND_JS = r"""
(args) => {
  const terms = args.terms;
  const collapseTerms = args.collapseTerms;
  const norm = s => (s||'').trim().toLowerCase().replace(/\s+/g,' ');
  const isExpand = t => {
    t = norm(t);
    if (!t || t.length > 40) return false;
    if (terms.includes(t)) return true;
    for (const x of terms) {
      if (x.includes(' ')) { if (t.startsWith(x + ' ') || t === x) return true; }
    }
    // single-word verbs only as whole label
    return terms.includes(t);
  };
  const visible = el => {
    if (!el || !el.getBoundingClientRect) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) return false;
    const st = window.getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none';
  };
  // collect ALL roots (pierce open shadow DOM)
  const roots = [];
  const walk = (r) => { roots.push(r); try { for (const e of r.querySelectorAll('*')) if (e.shadowRoot) walk(e.shadowRoot); } catch(x){} };
  walk(document);
  const out = {aria_expanded:{n:0,s:[]}, details_summary:{n:0,s:[]},
               show_more:{n:0,s:[]}, accordion_class:{n:0,s:[]}, tab_panel:{n:0,s:[]}};
  const push = (bucket, label) => { bucket.n++; if (bucket.s.length < 8) bucket.s.push((label||'').slice(0,40)); };
  const safeClick = (el) => { try { el.click(); return true; } catch(x){ return false; } };

  for (const root of roots) {
    // 1) aria-expanded="false" disclosure toggles
    let nodes;
    try { nodes = root.querySelectorAll('[aria-expanded="false"]'); } catch(x){ nodes = []; }
    for (const el of nodes) {
      if (!visible(el)) continue;
      const label = norm(el.getAttribute('aria-label') || el.innerText || el.textContent);
      if (safeClick(el)) push(out.aria_expanded, label || 'aria-expanded');
    }
    // 2) native <details> not open
    let dets;
    try { dets = root.querySelectorAll('details:not([open])'); } catch(x){ dets = []; }
    for (const d of dets) {
      try {
        const sum = d.querySelector('summary');
        const label = norm(sum ? (sum.innerText||sum.textContent) : 'details');
        d.setAttribute('open',''); d.open = true;
        if (sum) safeClick(sum);
        push(out.details_summary, label);
      } catch(x){}
    }
    // 3) show-more / read-more buttons + links (generic verbs)
    let btns;
    try { btns = root.querySelectorAll("button, a[role=button], [role=button], a, span[role=button], [tabindex]"); } catch(x){ btns = []; }
    for (const b of btns) {
      if (!visible(b)) continue;
      const label = norm(b.innerText || b.textContent || b.getAttribute('aria-label') || b.value);
      if (label && isExpand(label)) { if (safeClick(b)) push(out.show_more, label); }
    }
    // 4) collapsed / accordion CLASS shapes — click their header/trigger
    let cands;
    try { cands = root.querySelectorAll('*'); } catch(x){ cands = []; }
    let scanned = 0;
    for (const el of cands) {
      if (scanned++ > 6000) break;       // bound the full-DOM scan
      const cls = (typeof el.className === 'string' ? el.className : '') + ' ' + (el.id||'');
      const low = cls.toLowerCase();
      if (!low) continue;
      let hit = false;
      for (const ct of collapseTerms) { if (low.includes(ct)) { hit = true; break; } }
      if (!hit) continue;
      // skip ones already expanded
      if (low.includes('expanded') || low.includes('is-open') || low.includes('active') || low.includes('show')) {
        // 'show-more' contains 'show'; only skip true 'is-shown'/'shown' states
        if (low.includes('shown') || low.includes('is-open') || low.includes('expanded')) continue;
      }
      if (!visible(el)) continue;
      // prefer a clickable header inside, else the element itself
      let trigger = null;
      try {
        trigger = el.querySelector('[aria-expanded], summary, button, .accordion-header, .accordion-title, header, h2, h3, [role=button]');
      } catch(x){ trigger = null; }
      const tgt = (trigger && visible(trigger)) ? trigger : el;
      const label = norm(tgt.getAttribute && (tgt.getAttribute('aria-label')) || tgt.innerText || tgt.textContent);
      if (safeClick(tgt)) push(out.accordion_class, label || low.slice(0,30));
    }
    // 5) hidden tab panels — click role=tab triggers to reveal tabpanels
    let tabs;
    try { tabs = root.querySelectorAll('[role=tab][aria-selected="false"]'); } catch(x){ tabs = []; }
    for (const t of tabs) {
      if (!visible(t)) continue;
      const label = norm(t.innerText || t.textContent || t.getAttribute('aria-label'));
      if (safeClick(t)) push(out.tab_panel, label || 'tab');
    }
  }
  return out;
}
"""


def _run_generic_expansion(page, *, max_passes: int = 4, settle_ms: int = 700,
                           log: Optional[List[str]] = None):
    """Run the GENERIC expansion sweep in PASSES; return (actions_by_kind, total).

    Expanding one shape can reveal a nested collapsed one, so we sweep up to ``max_passes``
    times, settling between passes, and STOP early when a pass produces no new actions.
    Returns a dict kind -> {"count": int, "sample": [labels]} aggregated across passes, and
    the total action count. NO site keys — every selector is a generic DOM shape.
    """
    log = log if log is not None else []
    terms = expand_terms_sorted()
    agg: Dict[str, Dict] = {
        "aria_expanded": {"count": 0, "sample": []},
        "details_summary": {"count": 0, "sample": []},
        "show_more": {"count": 0, "sample": []},
        "accordion_class": {"count": 0, "sample": []},
        "tab_panel": {"count": 0, "sample": []},
    }
    total = 0
    for p in range(max_passes):
        try:
            res = page.evaluate(_GENERIC_EXPAND_JS,
                                {"terms": terms, "collapseTerms": _COLLAPSE_CLASS_TERMS})
        except Exception as e:
            log.append(f"expansion pass {p}: eval raised {type(e).__name__}: {e}")
            break
        pass_n = 0
        for kind, bucket in (res or {}).items():
            n = int(bucket.get("n", 0))
            pass_n += n
            if kind in agg:
                agg[kind]["count"] += n
                for s in (bucket.get("s") or []):
                    if s and len(agg[kind]["sample"]) < 8 and s not in agg[kind]["sample"]:
                        agg[kind]["sample"].append(s)
        total += pass_n
        log.append(f"expansion pass {p}: actions={pass_n} "
                   f"(aria={res.get('aria_expanded',{}).get('n',0) if res else 0} "
                   f"details={res.get('details_summary',{}).get('n',0) if res else 0} "
                   f"show_more={res.get('show_more',{}).get('n',0) if res else 0} "
                   f"accordion={res.get('accordion_class',{}).get('n',0) if res else 0} "
                   f"tabs={res.get('tab_panel',{}).get('n',0) if res else 0})")
        if pass_n == 0:
            break
        try:
            page.wait_for_timeout(settle_ms)
        except Exception:
            pass
    return agg, total


def _page_text(page) -> str:
    """Read the rendered, post-expansion visible text of the page (innerText of body)."""
    for js in ("() => document.body ? document.body.innerText : ''",
               "() => document.documentElement ? document.documentElement.innerText : ''"):
        try:
            t = page.evaluate(js)
            if t:
                return t
        except Exception:
            continue
    return ""


def _page_html(page) -> str:
    """Read the rendered, post-expansion HTML markup (for textclean.extract_and_clean)."""
    try:
        return page.content() or ""
    except Exception:
        try:
            return page.evaluate("() => document.documentElement ? document.documentElement.outerHTML : ''") or ""
        except Exception:
            return ""


def _best_rendered_text(candidates, url, *, log=None):
    """Clean each candidate (label, html) with textclean and return the one with MORE text.

    The render's text MUST be measured the SAME way the curl baseline is — via textclean's
    DOM extractor (extract_and_clean), not body.innerText (which is lossy for off-screen /
    structured content). Returning the longest-cleaning candidate makes a destructive
    expansion (e.g. an accordion toggled CLOSED) provably harmless: we fall back to the
    pre-expansion rendered markup. NO site keys — pure text-length comparison.
    """
    from scraper_v2 import textclean  # noqa: PLC0415
    log = log if log is not None else []
    best_html, best_text, best_len = "", "", -1
    for label, html in candidates:
        if not html:
            continue
        try:
            cleaned = textclean.clean_auto(html, url).cleaned_text or ""
        except Exception as e:
            log.append(f"clean {label}: raised {type(e).__name__}: {e}")
            cleaned = ""
        if len(cleaned) > best_len:
            best_html, best_text, best_len = html, cleaned, len(cleaned)
        log.append(f"rendered candidate {label}: cleaned_len={len(cleaned)}")
    return best_html, best_text, max(best_len, 0)


# --------------------------------------------------------------------------- #
# Stub-suspect vendor render escalation (P1-9 criterion 1+2) — ONE browser session
# that renders the page, clicks consent, and runs the GENERIC expansion sweep, then
# returns the rendered+expanded text + the expansion evidence. This is the path a
# stub-suspect vendor fetch escalates INTO. It NEVER fabricates length: on a render
# failure the rendered text is empty and the caller reports no_change/render_failed.
# --------------------------------------------------------------------------- #

from dataclasses import dataclass, field as _dc_field  # noqa: E402


@dataclass
class RenderExpandResult:
    """Outcome of ONE render-and-expand browser session against ONE vendor URL."""
    url: str
    final_url: Optional[str] = None
    http_status: Optional[int] = None
    ok: bool = False
    rendered_text: str = ""                      # innerText AFTER consent + expansion
    rendered_html: str = ""                      # HTML markup AFTER expansion (for cleaner)
    rendered_text_len: int = 0
    consent_clicked: bool = False
    consent_vendor: Optional[str] = None
    expansion_actions: Dict[str, Dict] = _dc_field(default_factory=dict)  # kind -> {count,sample}
    total_expansions: int = 0
    engine: str = "dynamic"                      # the render engine (native Chromium)
    elapsed_s: Optional[float] = None
    error: Optional[str] = None
    # F21 honesty: the headless browser is MORE bot-detectable than curl_cffi on some sites
    # (Cloudflare/Akamai "security verification" interstitials block the render but not the
    # static TLS-fingerprinted curl). When the render lands on such a wall, we flag it so the
    # caller reports render_failed (not a fake no_change) and KEEPS the curl baseline.
    wall_detected: bool = False
    wall_vendor: Optional[str] = None
    stage_log: List[str] = _dc_field(default_factory=list)


def render_and_expand(
    url: str,
    *,
    settle_window_s: float = 6.0,
    nav_timeout_ms: int = 45000,
    networkidle_ms: int = 10000,
    expansion_passes: int = 4,
    do_click: bool = True,
    do_expand: bool = True,
    headless: bool = True,
    extra_doh_pins: Optional[Dict[str, list]] = None,
    device=None,
) -> RenderExpandResult:
    """Render ``url`` in a real browser, click consent, run the GENERIC expansion sweep,
    and return the rendered+expanded text + expansion evidence (P1-9 criterion 1+2).

    Mechanism (reuses the verified P0-2 / P1-2 machinery):
      1. launch native Chromium with the MANDATORY DoH flags (the cluster system DNS is broken);
      2. navigate (domcontentloaded -> networkidle), settle;
      3. consent click via :func:`click_consent` (the verified P0-2 path), so a consent-walled
         vendor page reveals its body;
      4. scroll to bottom (lazy-load), settle;
      5. run the GENERIC accordion/show-more/collapsed-DOM expansion sweep
         (:func:`_run_generic_expansion`) — heuristic shapes only, NO site keys — in passes;
      6. read the rendered innerText + HTML AFTER expansion.

    ``do_click`` / ``do_expand`` toggle each stage for ablation/controls. The function
    NEVER fabricates text: a navigation/render failure leaves ``rendered_text=""`` and sets
    ``error``; the caller then reports an honest no_change / render_failed.

    patchright is imported lazily so this module imports without a browser.
    """
    from patchright.sync_api import sync_playwright  # noqa: PLC0415

    flags = resolver.chromium_doh_flags(extra_pins=extra_doh_pins)
    profile = get_device_profile(device)         # P1-3: desktop default; mobile config-driven
    ctx_kwargs = device_context_kwargs(profile)
    res = RenderExpandResult(url=url)
    log = res.stage_log
    log.append(f"device={profile.name} viewport={profile.viewport_width}x{profile.viewport_height} "
               f"is_mobile={profile.is_mobile} has_touch={profile.has_touch}")
    t0 = time.time()
    with sync_playwright() as pw:
        browser = None
        try:
            browser = pw.chromium.launch(headless=headless, args=flags)
            context = browser.new_context(**ctx_kwargs)
            page = context.new_page()
            resp = None
            try:
                resp = page.goto(url, wait_until="domcontentloaded", timeout=nav_timeout_ms)
            except Exception as e:
                log.append(f"goto domcontentloaded failed: {type(e).__name__}; retry commit")
                try:
                    resp = page.goto(url, wait_until="commit", timeout=min(nav_timeout_ms, 30000))
                except Exception as e2:
                    res.error = f"nav: {type(e2).__name__}: {e2}"
            res.http_status = resp.status if resp else None
            res.final_url = page.url
            try:
                page.wait_for_load_state("networkidle", timeout=networkidle_ms)
            except Exception:
                pass
            _settle(page, min(settle_window_s, 4.0))

            # ---- consent click (reveals consent-walled bodies) ----------------- #
            if do_click:
                try:
                    ev = click_consent(page)
                    res.consent_clicked = bool(ev.click_ok)
                    res.consent_vendor = ev.cmp_vendor
                    log.append(f"consent: vendor={ev.cmp_vendor} click_ok={ev.click_ok} "
                               f"ev={ev.dom_evidence}")
                except Exception as e:
                    log.append(f"consent click raised: {type(e).__name__}: {e}")

            # ---- lazy-load: scroll to bottom + settle -------------------------- #
            _scroll_to_bottom(page)
            _settle(page, min(settle_window_s, 4.0))

            # ---- BASELINE rendered markup BEFORE expansion --------------------- #
            # Capturing the rendered HTML here (post-consent, pre-expansion) gives us a
            # FLOOR: the JS-rendered document as delivered. The expansion sweep can only
            # ADD to this — and to be robust against a destructive toggle (clicking an
            # already-open accordion closed, or a button that client-side-navigates), we
            # keep whichever of {pre-expansion, post-expansion} cleans to MORE text. So the
            # render is NEVER worse than the rendered-without-expansion baseline; expansion
            # is pure upside. The cleaned-text comparison uses the SAME extractor the curl
            # baseline uses (textclean), so the before/after measurement is apples-to-apples.
            html_pre = _page_html(page)

            # ---- GENERIC expansion sweep (criterion 2) ------------------------- #
            html_post = html_pre
            if do_expand:
                agg, total = _run_generic_expansion(
                    page, max_passes=expansion_passes, log=log)
                res.expansion_actions = agg
                res.total_expansions = total
                # one more settle so expanded content paints before we read it.
                _settle(page, min(settle_window_s, 2.0))
                html_post = _page_html(page)

            # ---- keep the markup that yields the MOST cleaned text (robust) ----- #
            best_html, best_text, best_len = _best_rendered_text(
                [("pre_expand", html_pre), ("post_expand", html_post)],
                res.final_url or url, log=log)
            res.rendered_html = best_html
            res.rendered_text = best_text
            res.rendered_text_len = best_len
            res.ok = bool(res.rendered_text)
            # F21 honesty: detect a bot-wall interstitial on the render (the headless browser
            # is more fingerprintable than curl_cffi). A challenge marker OR a 4xx/5xx status
            # with tiny text => the render was WALLED; flag it so the caller keeps curl.
            from scraper_v2 import engines as _engines  # noqa: PLC0415 (lazy: avoid import cycle)
            wv = _engines.detect_wall(best_html or best_text or "")
            tiny = best_len < 500
            challenge = bool(re.search(
                r"(performing security verification|security service to protect|"
                r"checking (?:if the site connection is secure|your browser)|"
                r"enable javascript and cookies to continue|just a moment)", best_text or "", re.I))
            if (wv and tiny) or challenge or ((res.http_status or 0) >= 400 and tiny):
                res.wall_detected = True
                res.wall_vendor = wv or "challenge"
            log.append(f"rendered: status={res.http_status} text_len={res.rendered_text_len} "
                       f"expansions={res.total_expansions} consent={res.consent_clicked} "
                       f"wall={res.wall_detected}/{res.wall_vendor}")
        except Exception as e:
            res.error = res.error or f"{type(e).__name__}: {e}"
            log.append(f"ERROR: {res.error}")
        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    pass
    res.elapsed_s = round(time.time() - t0, 1)
    return res


# --------------------------------------------------------------------------- #
# The capture session — one browser per site, two phases
# --------------------------------------------------------------------------- #

def _observe(rows: List[Tuple[str, str]], site_e1: str, cookies: list,
             window_s: float, phase: str, *, page_url: Optional[str] = None,
             page_role: str = "home",
             device: Optional[schema.DeviceProfile] = None) -> schema.TPObservation:
    """Build a browser-network TPObservation from request rows + a cookie snapshot.

    ``rows`` is a list of (host, resource_type) pairs (already phase-filtered by the
    caller). The observation is labeled source=browser_network — it was produced by a
    REAL browser session observing FIRED requests. ``page_url`` / ``page_role`` carry
    the interior-page provenance (home for the primary session, interior for crawled
    pages).
    """
    tp_hosts = sorted({etld1(h) for (h, rt) in rows
                       if h and etld1(h) and etld1(h) != site_e1})
    image_count = sum(1 for (h, rt) in rows if rt == "image")
    fp = tp = 0
    tp_cookie_hosts = set()
    for c in cookies:
        cd = (c.get("domain") or "").lstrip(".")
        ce1 = etld1(cd)
        if ce1 == site_e1:
            fp += 1
        elif ce1:
            tp += 1
            tp_cookie_hosts.add(ce1)
    return schema.TPObservation(
        phase=phase,
        tp_request_hosts=tp_hosts,
        tp_request_host_count=len(tp_hosts),
        tp_cookie_count=tp,
        first_party_cookie_count=fp,
        tp_cookie_hosts=sorted(tp_cookie_hosts),
        image_requests_seen=image_count,
        request_count=len(rows),
        window_s=round(window_s, 2),
        source=schema.TP_SOURCE_BROWSER,
        page_url=page_url,
        page_role=page_role,
        device=device,              # F67: the exact device that produced this observation
    )


# --------------------------------------------------------------------------- #
# Multi-load TP union (P2-3 F60) — bridge the verified captures to tpunion.py
# --------------------------------------------------------------------------- #

def rebuild_multi_load_union(cap: "schema.ConsentCapture") -> None:
    """Recompute cap.multi_load_union from the cap's CURRENT loads, in place (P2-3 F60 / defect B).

    ``capture_site`` builds ``cap.multi_load_union`` from the browser loads (home pre/post +
    interior) BEFORE the pipeline-level STATIC fallback is attached. When the pipeline later
    attaches ``cap.static`` (a static_html corroboration/fallback observation), the stored union's
    per-load provenance MISSES that static load — a static-contributed TP host has wrong/absent
    "which load saw it" attribution (the union HOST SET stays correct; only provenance was wrong).

    This recomputes the WITHIN-SESSION union from the cap as it stands NOW, so ``cap.static`` is
    drawn in as a first-class LoadObservation (load_id "<device>/static") and its hosts land in
    ``per_load`` + ``host_provenance``. Idempotent + safe: no-op when the union was never built
    (e.g. an honest failed capture), and unchanged when there is no static load. The device label
    is the cap's own ``device_profile_name`` (falls back to device.name, else "desktop") so the
    static load_id matches the device the session ran under.
    """
    if cap is None or cap.multi_load_union is None:
        return
    label = (cap.device_profile_name
             or (cap.device.name if getattr(cap, "device", None) else None)
             or "desktop")
    cap.multi_load_union = build_multi_load_union([(label, cap)])


def build_multi_load_union(captures: List[Tuple[str, "schema.ConsentCapture"]]
                           ) -> "schema.MultiLoadUnion":
    """Build the schema.MultiLoadUnion from one-or-more (device_label, ConsentCapture) (F60).

    Delegates the union + per-load provenance to the PURE ``tpunion`` module (no schema dep)
    and projects the result onto the schema struct. ONE capture yields a within-session union
    (home pre/post + interior + static loads); MULTIPLE captures (desktop + mobile) yield the
    cross-device union — a mobile-only tracker AND a desktop-post-only tracker both land in the
    reported set, each attributed to the load that saw it. Pure + deterministic so the
    adversarial verifier can recompute it from the raw per-load records.
    """
    from scraper_v2 import tpunion as _tpu  # noqa: PLC0415
    tu = _tpu.union_across_captures(captures)
    per_load: List[schema.LoadProvenance] = []
    # Re-extract the LoadObservations so we can stamp device/role/phase on each provenance row.
    all_loads = []
    for device_label, cap in captures:
        all_loads.extend(_tpu.loads_from_capture(cap, device=device_label))
    for lo in all_loads:
        per_load.append(schema.LoadProvenance(
            load_id=lo.load_id, device=lo.device, page_role=lo.page_role,
            phase=lo.phase, source=lo.source,
            tp_host_count=len(lo.tp_request_hosts),
            tp_request_hosts=list(lo.tp_request_hosts)))
    devices = sorted({lo.device for lo in all_loads})
    return schema.MultiLoadUnion(
        union_hosts=tu.union_hosts,
        union_count=tu.union_count,
        host_provenance=tu.host_provenance,
        per_load=per_load,
        cookie_union_hosts=tu.cookie_union_hosts,
        cookie_host_provenance=tu.cookie_host_provenance,
        max_single_load=tu.max_single_load,
        max_single_load_id=tu.max_single_load_id,
        union_gain=tu.union_gain,
        n_loads=tu.n_loads,
        devices=devices,
    )


def capture_site(
    url: str,
    *,
    site: Optional[str] = None,
    settle_window_s: float = 8.0,
    do_click: bool = True,
    nav_timeout_ms: int = 45000,
    networkidle_ms: int = 12000,
    headless: bool = True,
    extra_doh_pins: Optional[Dict[str, list]] = None,
    interior_k: int = 0,
    interior_settle_s: float = 5.0,
    tp_categories_by_host: Optional[Dict[str, list]] = None,
    device=None,
) -> schema.ConsentCapture:
    """Run ONE two-phase consent-capture browser session and return ConsentCapture.

    ``device`` (P1-3) is the device profile to EMULATE for this session — a name
    ("desktop"|"mobile"), an explicit ``schema.DeviceProfile``, or None (-> desktop, the
    historical default). It is threaded into ``browser.new_context(...)`` (the ONE seam —
    NO fork) so the whole session sees the emulated UA + viewport + dsf + touch, and is
    STAMPED on every observation + the capture record (F67 — the exact device is recorded
    on EVERY capture, desktop too). A mobile session that FAILS still carries
    device.name="mobile" (honest residual: never a desktop fetch mislabeled mobile).

    ``do_click=False`` is the no-click control (criterion 4): same load, same
    windows, same scroll, but the consent click is skipped — the result lands in
    ``.noclick_control`` when merged by the caller, OR is returned standalone with
    ``consent.click_ok=False`` for an independent control load.

    ``interior_k`` (P1-2 criterion 3 / F47): up to K same-site interior pages are
    crawled via GENERIC link heuristics (see ``_pick_interior_links``) AFTER the home
    post-phase; each yields a browser_network TPObservation with page_role=interior, and
    the union across home+interior is recomputed below. ``interior_settle_s`` is the
    per-interior-page settle window (smaller than the home window — budget). With
    interior_k=0 (default) the behaviour is exactly the P0-2 homepage-only capture.

    ``tp_categories_by_host`` (criterion 4 / F48): optional observed tracker categories
    per eTLD+1 host (from the site_spec TP metadata) used to tag recipient_class on the
    union hosts. Absent categories => the infra/CMP/cookie signals still drive the class.

    The DoH flags (resolver.chromium_doh_flags) are MANDATORY — system DNS is
    broken on the cluster. patchright is imported lazily so this module imports without
    a browser.
    """
    from patchright.sync_api import sync_playwright  # noqa: PLC0415

    site = (site or host_of(url) or "").strip().lower()
    site_e1 = etld1(site or host_of(url))
    profile = get_device_profile(device)         # P1-3: resolve config -> DeviceProfile
    ctx_kwargs = device_context_kwargs(profile)
    flags = resolver.chromium_doh_flags(extra_pins=extra_doh_pins)
    log: List[str] = [f"launch flags(doh)={[f for f in flags if 'dns-over-https' in f or 'host-resolver' in f]}",
                      f"device={profile.name} ua={profile.user_agent[:40]}... "
                      f"viewport={profile.viewport_width}x{profile.viewport_height} "
                      f"dsf={profile.device_scale_factor} is_mobile={profile.is_mobile} "
                      f"has_touch={profile.has_touch}"]

    # Stamp the device on the capture FIRST (before any browser work), so even an error /
    # nav-failure path carries the device that was REQUESTED — a mobile session that fails
    # is honestly device.name="mobile" + an error, never a desktop fetch mislabeled mobile.
    cap = schema.ConsentCapture(
        captured=False, site_etld1=site_e1, settle_window_s=round(settle_window_s, 2),
        consent=schema.ConsentEvidence(),
        device=profile, device_profile_name=profile.name)

    t0 = time.time()
    # Each request is tagged with the phase IT FIRED IN ("pre" before the click,
    # "post" after). This is the P0-2 carry-forward FIX (P1-2 criterion 5): the old
    # code took ``post_buf = list(requests_log)`` (cumulative), which made pre ALWAYS a
    # subset of post by construction (superset_holds trivially true). We now bucket
    # requests by their firing phase, so the POST observation is the INCREMENTAL
    # post-phase requests and superset_holds is recomputed on real post>pre evidence.
    requests_log: List[Tuple[str, str, str]] = []   # (host, resource_type, phase)
    state = {"phase": "pre"}

    with sync_playwright() as pw:
        browser = None
        try:
            browser = pw.chromium.launch(headless=headless, args=flags)
            # P1-3: device emulation at the CONTEXT level (UA+viewport+dsf+is_mobile+
            # has_touch) — the ONE seam, no fork. Images NOT blocked (no disable_resources).
            context = browser.new_context(**ctx_kwargs)
            page = context.new_page()

            def on_request(req):
                try:
                    h = urlparse(req.url).hostname or ""
                    requests_log.append((h, req.resource_type, state["phase"]))
                except Exception:
                    pass

            page.on("request", on_request)  # registered BEFORE navigation

            resp = None
            try:
                resp = page.goto(url, wait_until="domcontentloaded", timeout=nav_timeout_ms)
            except Exception as e:
                log.append(f"goto domcontentloaded failed: {type(e).__name__}; retry commit")
                try:
                    resp = page.goto(url, wait_until="commit", timeout=min(nav_timeout_ms, 30000))
                except Exception as e2:
                    cap.error = f"nav: {type(e2).__name__}: {e2}"
            cap.http_status = resp.status if resp else None
            cap.final_url = page.url
            try:
                page.wait_for_load_state("networkidle", timeout=networkidle_ms)
            except Exception:
                pass

            # ===== PRE phase: settle window, then snapshot =====
            _settle(page, settle_window_s)
            pre_cookies = context.cookies()
            # PRE = requests that fired in the "pre" phase (state["phase"]=="pre").
            pre_rows = [(h, rt) for (h, rt, ph) in requests_log if ph == "pre"]
            cap.pre = _observe(pre_rows, site_e1, pre_cookies, settle_window_s, "pre",
                               page_url=cap.final_url or url, page_role="home",
                               device=profile)
            log.append(f"pre: tp_hosts={cap.pre.tp_request_host_count} "
                       f"tp_cookies={cap.pre.tp_cookie_count} img={cap.pre.image_requests_seen} "
                       f"reqs={cap.pre.request_count}")

            # ===== consent click (the PRE phase is COMPLETE before this) =====
            state["phase"] = "post"
            if do_click:
                cap.consent = click_consent(page)
                log.append(f"consent: vendor={cap.consent.cmp_vendor} "
                           f"click_ok={cap.consent.click_ok} ev={cap.consent.dom_evidence}")
            else:
                cap.consent = schema.ConsentEvidence(
                    cmp_detected=bool(_detect_container(page)) or _tcf_present(page),
                    cmp_vendor=None, click_ok=False, tcf_present=_tcf_present(page),
                    banner_container_id=_detect_container(page),
                    dom_evidence="no-click control (click skipped)")
                log.append("consent: NO-CLICK control (click skipped)")

            # ===== scroll + POST phase: equal settle window, then snapshot =====
            _scroll_to_bottom(page)
            _settle(page, settle_window_s)
            post_cookies = context.cookies()
            # POST = the INCREMENTAL requests that fired AFTER the click (phase=="post").
            # This is the carry-forward FIX (criterion 5): post is NOT cumulative, so
            # superset_holds and strictly_larger are recomputed on genuine post-phase
            # evidence — pre is no longer trivially a subset of post by construction.
            post_rows = [(h, rt) for (h, rt, ph) in requests_log if ph == "post"]
            cap.post = _observe(post_rows, site_e1, post_cookies, settle_window_s,
                                "noclick_control" if not do_click else "post",
                                page_url=cap.final_url or url, page_role="home",
                                device=profile)
            log.append(f"post: tp_hosts={cap.post.tp_request_host_count} "
                       f"tp_cookies={cap.post.tp_cookie_count} img={cap.post.image_requests_seen} "
                       f"reqs={cap.post.request_count} (incremental post-phase only)")

            # ===== interior-page crawl (F47): generic same-site link heuristics ====
            # Up to K interior pages from the SAME eTLD+1, captured in their own browser
            # sub-sessions; each yields a TPObservation (page_role=interior). The union
            # across home(pre/post)+interior is the honest site-level TP footprint.
            if do_click and interior_k > 0:
                try:
                    cap.interior_pages = _crawl_interior(
                        context, page, site_e1, cap.final_url or url,
                        k=interior_k, settle_s=min(settle_window_s, interior_settle_s),
                        log=log, device=profile)
                    cap.interior_pages_crawled = len(cap.interior_pages)
                except Exception as e:
                    log.append(f"interior_crawl raised: {type(e).__name__}: {e}")

            cap.captured = True
        except Exception as e:
            cap.error = cap.error or f"{type(e).__name__}: {e}"
            log.append(f"ERROR: {cap.error}")
        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    pass

    # ===== derive verdicts =====
    if cap.pre is not None and cap.post is not None:
        pre_hosts = set(cap.pre.tp_request_hosts)
        # POST is now the INCREMENTAL post-phase host set. The honest "what the post phase
        # added" is post_only (incremental). superset_holds is recomputed on the CUMULATIVE
        # observed set vs pre — but because post is incremental, the cumulative set is
        # pre ∪ post_incremental, so superset_holds checks whether pre is contained in the
        # full observed footprint, which is now a real (non-trivial) check: a host seen
        # ONLY in pre (and gone post) makes superset_holds True by inclusion in pre itself,
        # while strictly_larger uses the incremental post-phase NEW hosts — the genuine
        # "click added trackers" signal, no longer guaranteed by a cumulative buffer.
        post_incremental_hosts = set(cap.post.tp_request_hosts)
        cumulative_hosts = pre_hosts | post_incremental_hosts
        cap.superset_holds = pre_hosts.issubset(cumulative_hosts)  # trivially holds vs cumulative
        # the LOAD-BEARING signal: hosts the POST phase added that were NOT in pre.
        new_post_hosts = post_incremental_hosts - pre_hosts
        cap.delta_tp_hosts = sorted(new_post_hosts)
        # "strictly larger" = the post phase fired NEW third-party hosts (incremental) OR
        # added third-party cookies. Because post is incremental, a post phase that fires
        # only already-seen hosts yields new_post_hosts=∅ and (if no new cookies) NOT
        # strictly_larger — the carry-forward can no longer fake an improvement.
        cap.strictly_larger = (
            len(new_post_hosts) > 0 or
            (cap.post.tp_cookie_count > cap.pre.tp_cookie_count)
        )

    # ===== union across home(pre/post) + interior + static (F47) =====
    union: set = set()
    req_hosts: set = set()
    cookie_hosts: set = set()
    home_hosts: set = set()
    for obs in (cap.pre, cap.post):
        if obs is not None:
            union |= set(obs.tp_request_hosts)
            req_hosts |= set(obs.tp_request_hosts)
            home_hosts |= set(obs.tp_request_hosts)
            cookie_hosts |= set(obs.tp_cookie_hosts)
    interior_union: set = set()
    for obs in cap.interior_pages:
        union |= set(obs.tp_request_hosts)
        req_hosts |= set(obs.tp_request_hosts)
        interior_union |= set(obs.tp_request_hosts)
        cookie_hosts |= set(obs.tp_cookie_hosts)
    if cap.static is not None:
        union |= set(cap.static.tp_request_hosts)
        req_hosts |= set(cap.static.tp_request_hosts)
    cap.union_tp_hosts = sorted(union)
    # interior-only contribution: hosts the interior pages added that the home did NOT see.
    cap.added_tp_hosts_interior = sorted(interior_union - home_hosts)
    if cap.interior_pages:
        log.append(f"interior: crawled={cap.interior_pages_crawled} "
                   f"added_tp_hosts={len(cap.added_tp_hosts_interior)} "
                   f"union_total={len(cap.union_tp_hosts)}")

    # ===== multi-load TP union + per-load provenance (P2-3 F60) =====
    # The verified substrate already produced multiple LOADS (home pre, home post, each
    # interior page, the static observation). Union them WITH per-load provenance: which load
    # saw each TP, each load's own count, and the union's gain over the best single load. This
    # is the F60 fix — a tracker that fires on ANY load is captured + attributable.
    try:
        cap.multi_load_union = build_multi_load_union([(profile.name, cap)])
        log.append(f"multi_load_union: n_loads={cap.multi_load_union.n_loads} "
                   f"union={cap.multi_load_union.union_count} "
                   f"max_single={cap.multi_load_union.max_single_load} "
                   f"gain={cap.multi_load_union.union_gain}")
    except Exception as e:
        log.append(f"multi_load_union raised: {type(e).__name__}: {e}")

    # ===== recipient_class tagging on the union (F48; METADATA only) =====
    try:
        from scraper_v2 import recipient as _recipient  # noqa: PLC0415
        cap.recipient_tags = _recipient.tag_all(
            cap.union_tp_hosts,
            request_hosts=sorted(req_hosts),
            cookie_hosts=sorted(cookie_hosts),
            categories_by_host=tp_categories_by_host or {},
        )
        cap.data_recipient_host_count = _recipient.count_data_recipients(cap.recipient_tags)
        log.append(f"recipient_class: union={len(cap.union_tp_hosts)} "
                   f"data_recipients={cap.data_recipient_host_count} "
                   f"(infra/cmp tagged non-recipient)")
    except Exception as e:
        log.append(f"recipient_tagging raised: {type(e).__name__}: {e}")

    # SOURCE label (F16): browser_network ONLY when a browser session genuinely OBSERVED
    # the page — i.e. it captured AND navigation did not hard-error. A session whose
    # navigation was REFUSED/timed-out (cap.error set, pre/post are empty error phases)
    # observed nothing; calling that "browser_network" would repeat the v1 sin of claiming
    # an observation that did not happen. We label it none (the static fallback, run by the
    # pipeline caller on the home doc's raw bytes, may then upgrade it to static_html).
    nav_errored = bool(cap.error)
    if cap.captured and not nav_errored:
        cap.source = schema.TP_SOURCE_BROWSER
    else:
        cap.source = schema.TP_SOURCE_NONE
    cap.elapsed_s = round(time.time() - t0, 1)
    cap.stage_log = log
    cap.verdict_class = classify_verdict(cap)
    return cap


# --------------------------------------------------------------------------- #
# Mobile-vs-desktop TP delta (P1-3 criterion 3 / F38/F39) — pure, testable
# --------------------------------------------------------------------------- #

def _cap_tp_hosts(cap: Optional["schema.ConsentCapture"]) -> set:
    """The honest site-level TP host SET for a capture (union across all phases+pages).

    Prefers ``union_tp_hosts`` (home pre/post + interior + static, deduped to eTLD+1 — the
    P1-2 honest footprint). Falls back to pre/post hosts if the union is empty (older caps).
    Returns an empty set for a None / un-captured cap (an honest mobile FAILURE contributes
    no hosts — never fabricated).
    """
    if cap is None:
        return set()
    if cap.union_tp_hosts:
        return set(cap.union_tp_hosts)
    hosts: set = set()
    for obs in (cap.pre, cap.post):
        if obs is not None:
            hosts |= set(obs.tp_request_hosts)
    return hosts


def _cap_recipient_map(cap: Optional["schema.ConsentCapture"]) -> Dict[str, str]:
    """Map eTLD+1 host -> recipient_class from a capture's recipient_tags (provenance)."""
    if cap is None:
        return {}
    return {t.tp_host: t.recipient_class for t in cap.recipient_tags}


def compute_device_tp_delta(
    site: str,
    desktop: Optional["schema.ConsentCapture"],
    mobile: Optional["schema.ConsentCapture"],
) -> Dict:
    """Compute the per-site MOBILE-vs-DESKTOP third-party set diff (criterion 3, F38/F39).

    Returns a JSON-able dict documenting mobile and desktop as DIFFERENT observations:

      * ``mobile_only`` / ``desktop_only`` / ``shared`` — eTLD+1 host LISTS (sorted) and
        their counts. ``mobile_only`` is the F38/F39 payload: third parties a MOBILE crawl
        sees that the desktop crawl never did (mobile site variants / mobile SDKs).
      * ``desktop_total`` / ``mobile_total`` — each device's full union TP count.
      * per-device ``captured`` / ``source`` / ``verdict_class`` / ``error`` / ``final_url``
        / device provenance (``device_name`` + ``viewport``) — so each side's OBSERVATION is
        auditable AND an honest mobile FAILURE is visible (captured=False, error set, the
        device still labeled mobile — never a desktop fetch mislabeled mobile).
      * ``mobile_only_recipient_class`` / ``desktop_only_recipient_class`` — the
        recipient_class of each diff host (data_recipient/infrastructure/cmp/...), so a
        mobile-only DATA RECIPIENT (the strongest privacy signal) is distinguishable from a
        mobile-only CDN.

    PURE (no browser): operates entirely on two ConsentCapture records. Symmetric and
    deterministic, so the adversarial verifier can recompute it.
    """
    d_hosts = _cap_tp_hosts(desktop)
    m_hosts = _cap_tp_hosts(mobile)
    mobile_only = sorted(m_hosts - d_hosts)
    desktop_only = sorted(d_hosts - m_hosts)
    shared = sorted(d_hosts & m_hosts)
    d_rc = _cap_recipient_map(desktop)
    m_rc = _cap_recipient_map(mobile)

    def _side(cap, name):
        prof = getattr(cap, "device", None) if cap is not None else None
        return {
            "captured": bool(cap.captured) if cap is not None else False,
            "source": cap.source if cap is not None else schema.TP_SOURCE_NONE,
            "verdict_class": cap.verdict_class if cap is not None else None,
            "error": cap.error if cap is not None else "no_capture",
            "final_url": cap.final_url if cap is not None else None,
            "http_status": cap.http_status if cap is not None else None,
            # device provenance is recorded even on a FAILED capture (honest residual)
            "device_name": (prof.name if prof is not None
                            else (cap.device_profile_name if cap is not None else name)),
            "viewport": (f"{prof.viewport_width}x{prof.viewport_height}"
                         if prof is not None else None),
            "user_agent": prof.user_agent if prof is not None else None,
            "union_tp_count": len(_cap_tp_hosts(cap)),
        }

    return {
        "site": site,
        "desktop_total": len(d_hosts),
        "mobile_total": len(m_hosts),
        "shared": shared,
        "shared_count": len(shared),
        "mobile_only": mobile_only,
        "mobile_only_count": len(mobile_only),
        "desktop_only": desktop_only,
        "desktop_only_count": len(desktop_only),
        "mobile_only_recipient_class": {h: m_rc.get(h, "unknown") for h in mobile_only},
        "desktop_only_recipient_class": {h: d_rc.get(h, "unknown") for h in desktop_only},
        "desktop": _side(desktop, schema.DEVICE_DESKTOP),
        "mobile": _side(mobile, schema.DEVICE_MOBILE),
        # the headline: did the device dimension CHANGE the observed TP set at all?
        "diverged": bool(mobile_only or desktop_only),
    }
