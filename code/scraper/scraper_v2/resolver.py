"""
scraper_v2.resolver - DNS-reliability layer for the Polireasoner scraper v2.

WHY THIS EXISTS
---------------
the cluster's internal DNS (10.0.0.0 / .101) resolves internal `.internal`
names and a handful of popular public domains, but for MOST public domains it
returns an instant negative/empty answer. glibc getaddrinfo (used by curl_cffi
and Python's socket) then flails through nsswitch / search-domain fallbacks and
either fails outright or hangs up to ~40s. This silently breaks scraping.

THE FIX
-------
Resolve every hostname ourselves via DNS-over-HTTPS (DoH) to public resolvers
addressed BY IP over the (working) outbound HTTPS egress. Because we contact the
resolver by IP, no bootstrap DNS is needed. Resolved A-records are cached on
disk with TTL, then *pinned* into each scraping engine so the engine never asks
the broken system resolver:

  * curl_cffi (Scrapling ``Fetcher``):  CURLOPT_RESOLVE  ("host:port:ip")
    - injected via ``curl_options={CurlOpt.RESOLVE: [...]}`` on the curl Session.
      This preserves TLS SNI and the Host header (unlike rewriting the URL).
  * Chromium (Scrapling ``DynamicFetcher``):  ``--host-resolver-rules``
    - injected via the ``extra_flags=[...]`` kwarg, e.g.
      ``--host-resolver-rules="MAP host ip, MAP www.host ip"``.

System ``getaddrinfo`` is used ONLY as a last-resort fallback when every DoH
resolver fails.

PUBLIC API
----------
    resolve(host) -> list[str]
    resolve_many(hosts) -> dict[host, list[str]]
    curl_resolve_args(host, port=443) -> list[str]          # CURLOPT_RESOLVE entries
    chromium_host_rules(host_ip_map) -> str                 # --host-resolver-rules value
    pinned_curl_session(hosts, ...)                          # ctx mgr: pinned curl_cffi Session
    patched_fetcher(hosts, ...)                              # ctx mgr: pins Scrapling Fetcher
    fetch_static(url, ...)                                   # one-shot pinned Fetcher.get
    dynamic_fetch_flags(hosts) -> list[str]                  # MAP-rule extra_flags (fallback)
    chromium_doh_flags(extra_pins=None) -> list[str]         # native Chromium DoH flags (PREFERRED)
    fetch_dynamic(url, fetcher=None, ...)                    # robust DoH-first Chromium/Stealthy fetch

For Chromium (DynamicFetcher AND StealthyFetcher - both are Chromium/patchright in
scrapling 0.4.9, NOT camoufox), the PREFERRED DNS strategy is native Chromium DoH
(``chromium_doh_flags``): pin only the DoH resolver host, then Chromium resolves
every other host - including redirect-chain hosts - over DoH itself.
``--host-resolver-rules`` MAP pinning (``dynamic_fetch_flags``) is the fallback for
vantage points where DoH egress is blocked. ``fetch_dynamic`` combines both with retry.

CLI
---
    python -m scraper_v2.resolver <domain1> <domain2> ...
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterable, List, Optional

__all__ = [
    "resolve",
    "resolve_many",
    "curl_resolve_args",
    "chromium_host_rules",
    "pinned_curl_session",
    "patched_fetcher",
    "fetch_static",
    "dynamic_fetch_flags",
    "chromium_doh_flags",
    "fetch_dynamic",
    "DohResolver",
]

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

# Public DoH resolvers, addressed BY IP (no bootstrap DNS needed). Each entry is
# (label, url_template). Two JSON-over-HTTPS wire formats are supported:
#   * Cloudflare:  https://1.1.1.1/dns-query?name=HOST&type=A  (accept: application/dns-json)
#   * Google:      https://8.8.8.8/resolve?name=HOST&type=A
#   * Quad9:       https://9.9.9.9:5053/dns-query?name=HOST&type=A
_DOH_PROVIDERS = [
    ("cloudflare", "https://1.1.1.1/dns-query?name={host}&type=A"),
    ("google", "https://8.8.8.8/resolve?name={host}&type=A"),
    ("quad9", "https://9.9.9.9:5053/dns-query?name={host}&type=A"),
]

# Chromium native DNS-over-HTTPS: (resolver hostname, RFC8484 template).
# The hostname is pinned (via --host-resolver-rules MAP) to its DoH-resolved IP so
# Chromium can reach the secure resolver even though the cluster's system DNS is broken;
# Chromium then resolves EVERY other host (including redirect-chain hosts) via DoH.
# The literal-IP cloudflare endpoint is the most robust (no bootstrap name needed at
# all), but the named endpoint is included as a fallback for vantage points where the
# 1.1.1.1 literal is filtered. Chromium needs the {?dns} RFC8484 GET parameter form.
_CHROMIUM_DOH = [
    ("cloudflare-dns.com", "https://cloudflare-dns.com/dns-query{?dns}"),
    ("one.one.one.one", "https://1.1.1.1/dns-query{?dns}"),
]
# Connection-layer errors that mean "this pinned IP / route is dead, try another":
_CHROMIUM_RETRYABLE_NET_ERRORS = (
    "ERR_CONNECTION_CLOSED",
    "ERR_CONNECTION_RESET",
    "ERR_CONNECTION_REFUSED",
    "ERR_CONNECTION_FAILED",
    "ERR_TIMED_OUT",
    "ERR_NAME_NOT_RESOLVED",
    "ERR_SOCKET_NOT_CONNECTED",
    "ERR_EMPTY_RESPONSE",
)

_DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent / ".dns_cache"
_DEFAULT_TTL_FLOOR = 60          # never cache for less than this (seconds)
_DEFAULT_TTL_CEILING = 86400     # never cache for more than this (seconds)
_DEFAULT_NEG_TTL = 120           # how long to remember a failed lookup
_DEFAULT_TIMEOUT = 15            # per-request timeout (seconds)
_DEFAULT_RETRIES = 2             # retries per provider
_MAX_CNAME_DEPTH = 12            # guard against pathological Answer chains


# --------------------------------------------------------------------------- #
# DoH HTTP transport (curl_cffi preferred, urllib fallback) - both BY IP
# --------------------------------------------------------------------------- #

def _http_get_json(url: str, timeout: float) -> Optional[dict]:
    """GET a DoH URL (already addressed by IP) and parse the JSON body.

    Tries curl_cffi first (robust TLS, available in the venv); falls back to
    stdlib urllib so the module has no hard third-party dependency.
    Returns the parsed dict, or None on transport/parse failure.
    """
    headers = {"accept": "application/dns-json"}
    # --- curl_cffi path ---
    try:
        from curl_cffi import requests as _cr  # noqa: PLC0415

        resp = _cr.get(url, headers=headers, timeout=timeout, impersonate="chrome", verify=True)
        if resp.status_code == 200:
            return resp.json()
        return None
    except Exception:
        pass
    # --- stdlib urllib fallback ---
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as fh:  # noqa: S310
            return json.loads(fh.read().decode("utf-8"))
    except Exception:
        return None


def _parse_doh_answer(data: dict) -> tuple[list[str], int]:
    """Walk the DoH JSON Answer chain, following CNAMEs, collecting A records.

    Returns (ips, min_ttl). ``Status == 0`` means NOERROR. type 1 = A, type 5 = CNAME.
    """
    if not isinstance(data, dict) or data.get("Status") != 0:
        return [], _DEFAULT_NEG_TTL
    answers = data.get("Answer") or []
    ips: list[str] = []
    ttls: list[int] = []
    # Resolve CNAME chain: collect every A record present in the Answer section.
    # Public DoH resolvers return the full chain (CNAME -> ... -> A) in one
    # response, so simply harvesting all type-1 records yields the final IPs.
    depth = 0
    for ans in answers:
        depth += 1
        if depth > _MAX_CNAME_DEPTH:
            break
        atype = ans.get("type")
        if atype == 1:  # A record
            ip = ans.get("data")
            if ip:
                ips.append(ip)
                ttls.append(int(ans.get("TTL", _DEFAULT_TTL_FLOOR)))
        # CNAME (type 5) records are informational here; the resolver already
        # chased them and included the terminal A records above.
    min_ttl = min(ttls) if ttls else _DEFAULT_NEG_TTL
    # de-duplicate, preserve order
    seen: set[str] = set()
    uniq = [ip for ip in ips if not (ip in seen or seen.add(ip))]
    return uniq, min_ttl


# --------------------------------------------------------------------------- #
# Resolver with on-disk TTL cache
# --------------------------------------------------------------------------- #

class DohResolver:
    """DoH-backed resolver with a JSON on-disk TTL cache and system fallback."""

    def __init__(
        self,
        cache_dir: Path | str = _DEFAULT_CACHE_DIR,
        timeout: float = _DEFAULT_TIMEOUT,
        retries: int = _DEFAULT_RETRIES,
        ttl_floor: int = _DEFAULT_TTL_FLOOR,
        ttl_ceiling: int = _DEFAULT_TTL_CEILING,
        neg_ttl: int = _DEFAULT_NEG_TTL,
        allow_system_fallback: bool = True,
        providers=_DOH_PROVIDERS,
    ):
        self.cache_dir = Path(cache_dir)
        self.cache_file = self.cache_dir / "doh_cache.json"
        self.timeout = timeout
        self.retries = retries
        self.ttl_floor = ttl_floor
        self.ttl_ceiling = ttl_ceiling
        self.neg_ttl = neg_ttl
        self.allow_system_fallback = allow_system_fallback
        self.providers = providers
        self._lock = threading.RLock()
        self._cache: Dict[str, dict] = {}
        self._loaded = False

    # -- cache persistence ------------------------------------------------- #
    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            try:
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                if self.cache_file.exists():
                    self._cache = json.loads(self.cache_file.read_text())
            except Exception:
                self._cache = {}
            self._loaded = True

    def _flush(self) -> None:
        try:
            tmp = self.cache_file.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self._cache, indent=0))
            os.replace(tmp, self.cache_file)
        except Exception:
            pass  # cache is best-effort; never fail a resolve over a write error

    def _cache_get(self, host: str) -> Optional[list[str]]:
        entry = self._cache.get(host)
        if not entry:
            return None
        if entry.get("expires", 0) < time.time():
            return None
        return entry.get("ips") or None

    def _cache_put(self, host: str, ips: list[str], ttl: int) -> None:
        ttl = max(self.ttl_floor, min(ttl, self.ttl_ceiling))
        with self._lock:
            self._cache[host] = {"ips": ips, "expires": time.time() + ttl, "ts": time.time()}
            self._flush()

    # -- DoH query --------------------------------------------------------- #
    def _doh_query(self, host: str) -> tuple[list[str], int]:
        for _label, tmpl in self.providers:
            url = tmpl.format(host=host)
            for _attempt in range(self.retries + 1):
                data = _http_get_json(url, self.timeout)
                if data is not None:
                    ips, ttl = _parse_doh_answer(data)
                    if ips:
                        return ips, ttl
                    # NOERROR but no A records (e.g. AAAA-only / NXDOMAIN):
                    # try the next provider rather than retrying the same one.
                    break
        return [], self.neg_ttl

    @staticmethod
    def _system_resolve(host: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
            seen: set[str] = set()
            return [ai[4][0] for ai in infos if not (ai[4][0] in seen or seen.add(ai[4][0]))]
        except Exception:
            return []

    # -- public ------------------------------------------------------------ #
    def resolve(self, host: str, *, force: bool = False) -> list[str]:
        """Resolve ``host`` to a list of A-record IPv4 strings.

        Order: cache -> DoH (cloudflare, google, quad9) -> system getaddrinfo.
        Literal IPs are returned unchanged. Returns [] only if everything fails.
        """
        host = host.strip().lower().rstrip(".")
        if not host:
            return []
        # literal IPv4 -> passthrough
        try:
            socket.inet_aton(host)
            return [host]
        except OSError:
            pass

        self._ensure_loaded()
        if not force:
            cached = self._cache_get(host)
            if cached is not None:
                return cached

        ips, ttl = self._doh_query(host)
        if ips:
            self._cache_put(host, ips, ttl)
            return ips

        if self.allow_system_fallback:
            sys_ips = self._system_resolve(host)
            if sys_ips:
                # short TTL: system answers are exactly the thing we distrust
                self._cache_put(host, sys_ips, self.ttl_floor)
                return sys_ips
        return []

    def resolve_many(self, hosts: Iterable[str], max_workers: int = 16) -> Dict[str, List[str]]:
        """Concurrently resolve many hosts -> {host: [ip, ...]}."""
        hosts = list(dict.fromkeys(h.strip().lower().rstrip(".") for h in hosts if h.strip()))
        result: Dict[str, List[str]] = {}
        if not hosts:
            return result
        workers = max(1, min(max_workers, len(hosts)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(self.resolve, h): h for h in hosts}
            for fut in as_completed(futs):
                h = futs[fut]
                try:
                    result[h] = fut.result()
                except Exception:
                    result[h] = []
        return result


# --------------------------------------------------------------------------- #
# Module-level singleton + convenience functions
# --------------------------------------------------------------------------- #

_default_resolver: Optional[DohResolver] = None
_default_lock = threading.Lock()


def _get_default() -> DohResolver:
    global _default_resolver
    if _default_resolver is None:
        with _default_lock:
            if _default_resolver is None:
                _default_resolver = DohResolver()
    return _default_resolver


def resolve(host: str, *, force: bool = False) -> list[str]:
    """Module-level resolve using the default cached resolver."""
    return _get_default().resolve(host, force=force)


def resolve_many(hosts: Iterable[str], max_workers: int = 16) -> Dict[str, List[str]]:
    """Module-level concurrent resolve using the default cached resolver."""
    return _get_default().resolve_many(hosts, max_workers=max_workers)


# --------------------------------------------------------------------------- #
# Engine injection helpers
# --------------------------------------------------------------------------- #

def _host_variants(host: str) -> list[str]:
    """A host plus its www. counterpart (or vice-versa) - both get pinned so a
    bare-domain request that redirects to www (or back) still resolves."""
    host = host.strip().lower().rstrip(".")
    variants = [host]
    if host.startswith("www."):
        variants.append(host[4:])
    else:
        variants.append("www." + host)
    return list(dict.fromkeys(variants))


def curl_resolve_args(host: str, port: int = 443, ips: Optional[list[str]] = None) -> list[str]:
    """Return CURLOPT_RESOLVE entries ("host:port:ip") for ``host`` (+ www variant).

    Suitable for ``curl_cffi`` ``curl_options={CurlOpt.RESOLVE: [...]}`` or the
    ``curl --resolve`` CLI flag. SNI / Host header are preserved because the URL
    hostname is unchanged; only the name->IP mapping is overridden.
    """
    entries: list[str] = []
    for h in _host_variants(host):
        h_ips = ips if ips is not None else resolve(h)
        for ip in h_ips:
            entries.append(f"{h}:{port}:{ip}")
    return list(dict.fromkeys(entries))


def chromium_host_rules(host_ip_map: Dict[str, list[str]]) -> str:
    """Build a Chromium ``--host-resolver-rules`` value from {host: [ip, ...]}.

    Produces e.g. ``"MAP cloudflare.com 104.16.132.229, MAP www.cloudflare.com 104.16.132.229"``.
    Chromium uses the FIRST IP for each MAP rule, so we emit one rule per host
    using its primary IP, including the www. variant.
    """
    rules: list[str] = []
    for host, ips in host_ip_map.items():
        if not ips:
            continue
        primary = ips[0]
        for h in _host_variants(host):
            rules.append(f"MAP {h} {primary}")
    # de-dup preserving order
    seen: set[str] = set()
    rules = [r for r in rules if not (r in seen or seen.add(r))]
    return ", ".join(rules)


def dynamic_fetch_flags(hosts: Iterable[str]) -> list[str]:
    """Return ``extra_flags`` that pin ``hosts`` in Chromium via MAP rules.

    This is the *fallback* strategy (one fixed IP per host). It cannot follow a
    redirect to an unforeseen host, so prefer :func:`chromium_doh_flags` (native
    Chromium DoH) which resolves every host - including redirect-chain hosts -
    over a pinned DoH resolver. Kept because MAP rules are useful when the DoH
    egress itself is unreachable from a given vantage point.

    Usage:
        DynamicFetcher.fetch(url, extra_flags=dynamic_fetch_flags([host]))
    """
    hosts = [h.strip().lower().rstrip(".") for h in hosts if h.strip()]
    host_ip_map = resolve_many(hosts)
    rules = chromium_host_rules(host_ip_map)
    if not rules:
        return []
    return [f"--host-resolver-rules={rules}"]


def chromium_doh_flags(extra_pins: Optional[Dict[str, list[str]]] = None) -> list[str]:
    """Return Chromium ``extra_flags`` that enable *native* secure DNS-over-HTTPS.

    THE ROBUST CHROMIUM STRATEGY (decided on FND-0 iter-2 evidence). Instead of
    pinning each target host to one IP with ``--host-resolver-rules`` (a MAP rule
    that breaks the moment a page redirects to an unforeseen host, and that fails
    outright for hosts like disneyplus.com whose apex IP closes a SNI-mismatched
    connection - net::ERR_CONNECTION_CLOSED), we make Chromium do its OWN DNS
    over HTTPS for every hostname:

      --enable-features=DnsOverHttps
      --dns-over-https-mode=secure
      --dns-over-https-templates="https://cloudflare-dns.com/dns-query{?dns}"

    The one bootstrap problem - Chromium must resolve the DoH server's hostname
    *before* it can do DoH - is solved by pinning the DoH resolver host(s) to
    their DoH-resolved IP with a single MAP rule. From then on EVERY other host,
    including redirect targets the caller never enumerated, resolves via DoH and
    never touches the cluster's broken system resolver.

    Evidence (job 7096526): disneyplus.com -> 200 following the full chain
    disneyplus.com -> www.disneyplus.com -> www.apps.disneyplus.com, in 4.2s with
    the resolver pinned (vs total failure under MAP rules, vs ~25-33s when the
    resolver host had to be reached without a pin).

    ``extra_pins`` lets the caller additionally MAP specific {host: [ip,...]}
    (e.g. when DoH itself returns no answer for a host, or to force a known-good
    IP); these are merged into the same single ``--host-resolver-rules`` value.
    """
    # Resolve the DoH provider host(s) themselves via OUR DoH layer (by-IP, no
    # bootstrap DNS) so Chromium can reach the secure resolver.
    pin_map: Dict[str, list[str]] = {}
    template = _CHROMIUM_DOH[0][1]
    for resolver_host, tmpl in _CHROMIUM_DOH:
        ips = resolve(resolver_host)
        if ips:
            pin_map[resolver_host] = ips
            template = tmpl
            break
    if not pin_map:
        # Could not resolve any DoH host name; fall back to the literal-IP
        # endpoint which needs no name resolution at all.
        template = _CHROMIUM_DOH[1][1]

    if extra_pins:
        for h, ips in extra_pins.items():
            if ips:
                pin_map[h] = list(ips)

    flags = [
        "--enable-features=DnsOverHttps",
        "--dns-over-https-mode=secure",
        f'--dns-over-https-templates={template}',
    ]
    rules = chromium_host_rules(pin_map) if pin_map else ""
    if rules:
        flags.append(f"--host-resolver-rules={rules}")
    return flags


def _net_error_is_retryable(exc: Exception) -> bool:
    msg = str(exc)
    return any(code in msg for code in _CHROMIUM_RETRYABLE_NET_ERRORS)


def fetch_dynamic(url: str, *, fetcher=None, prefer_doh: bool = True, **kwargs):
    """Robust Chromium fetch with DoH-first DNS and a MAP-rule multi-IP fallback.

    Strategy (FND-0 iter-2):
      1. Native Chromium secure DoH (:func:`chromium_doh_flags`). One attempt
         resolves the target AND every redirect-chain host with no per-host MAP
         rule. This is the default and handles the hard cases (disneyplus.com).
      2. If that raises a connection-layer net error (ERR_CONNECTION_CLOSED /
         RESET / TIMED_OUT / NAME_NOT_RESOLVED ...), fall back to MAP-rule
         pinning, retrying the target host across EVERY DoH-discovered IP.

    ``fetcher`` may be a Scrapling fetcher class exposing ``.fetch`` (defaults to
    ``DynamicFetcher``); pass ``StealthyFetcher`` to drive the stealth engine -
    both honour ``extra_flags`` and the same DoH flags. Any ``extra_flags`` the
    caller passes are merged with the DNS flags. Returns the Scrapling Response;
    re-raises the last error if every attempt fails.
    """
    from urllib.parse import urlparse  # noqa: PLC0415

    if fetcher is None:
        from scrapling.fetchers import DynamicFetcher as fetcher  # noqa: PLC0415

    host = (urlparse(url).hostname or "").lower()
    caller_flags = list(kwargs.pop("extra_flags", []) or [])

    attempts: list[tuple[str, list[str]]] = []
    if prefer_doh:
        attempts.append(("native-doh", chromium_doh_flags() + caller_flags))

    # MAP-rule fallback attempts: one per discovered IP of the target host.
    ips = resolve(host) if host else []
    seen_rule_sets: set[str] = set()
    for ip in (ips or [None]):
        if ip is None:
            continue
        host_map = {host: [ip]}
        # also pin the www/apex sibling to the same IP as a best-effort
        rules = chromium_host_rules(host_map)
        if rules and rules not in seen_rule_sets:
            seen_rule_sets.add(rules)
            attempts.append((f"map:{ip}", [f"--host-resolver-rules={rules}"] + caller_flags))
    if not prefer_doh:
        # if DoH wasn't tried first, try it last as a final resort
        attempts.append(("native-doh", chromium_doh_flags() + caller_flags))

    last_exc: Optional[Exception] = None
    for _label, flags in attempts:
        try:
            return fetcher.fetch(url, extra_flags=flags, **kwargs)
        except Exception as e:  # noqa: BLE001
            last_exc = e
            if not _net_error_is_retryable(e):
                raise
    if last_exc is not None:
        raise last_exc
    # No attempts at all (no host?) - last-ditch plain fetch.
    return fetcher.fetch(url, **kwargs)


@contextmanager
def pinned_curl_session(hosts: Iterable[str], port: int = 443, **session_kwargs):
    """Yield a ``curl_cffi.requests.Session`` with CURLOPT_RESOLVE pinned for ``hosts``.

    This is the lowest-level, most reliable curl_cffi injection: it sets the
    RESOLVE list on the underlying curl handle so the system resolver is never
    consulted, while SNI/Host stay correct.
    """
    from curl_cffi.requests import Session  # noqa: PLC0415
    from curl_cffi.const import CurlOpt  # noqa: PLC0415

    entries: list[str] = []
    for h in hosts:
        entries.extend(curl_resolve_args(h, port=port))
    entries = list(dict.fromkeys(entries))

    curl_options = dict(session_kwargs.pop("curl_options", {}) or {})
    if entries:
        curl_options[CurlOpt.RESOLVE] = entries
    sess = Session(curl_options=curl_options, **session_kwargs)
    try:
        yield sess
    finally:
        sess.close()


@contextmanager
def patched_fetcher(hosts: Iterable[str], port: int = 443):
    """Context manager that makes Scrapling's ``Fetcher`` pin ``hosts`` via RESOLVE.

    Scrapling 0.4.9's ``Fetcher.get`` builds a one-off ``curl_cffi`` Session
    internally and does NOT forward a ``resolve=`` / ``curl_options=`` kwarg
    (it passes unknown kwargs to ``Session.request()``, which rejects them).
    So we temporarily swap the ``CurlSession`` symbol used by the static engine
    for a subclass that injects ``curl_options={CurlOpt.RESOLVE: [...]}``.

    Usage:
        with patched_fetcher([host]):
            resp = Fetcher.get(url)
    """
    import scrapling.engines.static as _static  # noqa: PLC0415
    from curl_cffi.requests import Session as _RealSession  # noqa: PLC0415
    from curl_cffi.const import CurlOpt  # noqa: PLC0415

    entries: list[str] = []
    for h in hosts:
        entries.extend(curl_resolve_args(h, port=port))
    entries = list(dict.fromkeys(entries))

    class _PinnedSession(_RealSession):
        def __init__(self, *a, **kw):
            co = dict(kw.pop("curl_options", {}) or {})
            if entries:
                co[CurlOpt.RESOLVE] = entries
            kw["curl_options"] = co
            super().__init__(*a, **kw)

    original = _static.CurlSession
    _static.CurlSession = _PinnedSession
    try:
        yield entries
    finally:
        _static.CurlSession = original


def fetch_static(url: str, **kwargs):
    """One-shot pinned static fetch through Scrapling's ``Fetcher.get``.

    Resolves the URL host via DoH, pins it (and its www. variant) into the
    curl_cffi session, then calls ``Fetcher.get(url, **kwargs)``. Returns the
    Scrapling ``Response``.
    """
    from urllib.parse import urlparse  # noqa: PLC0415
    from scrapling.fetchers import Fetcher  # noqa: PLC0415

    host = urlparse(url).hostname or ""
    port = urlparse(url).port or (443 if urlparse(url).scheme == "https" else 80)
    with patched_fetcher([host], port=port):
        return Fetcher.get(url, **kwargs)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: python -m scraper_v2.resolver <domain1> <domain2> ...", file=sys.stderr)
        return 2
    hosts = argv[1:]
    t0 = time.time()
    mapping = resolve_many(hosts)
    dt = time.time() - t0
    ok = sum(1 for v in mapping.values() if v)
    print(json.dumps(mapping, indent=2))
    print(
        f"\n# resolved {ok}/{len(hosts)} hosts in {dt:.2f}s "
        f"(curl --resolve entries example below)",
        file=sys.stderr,
    )
    for h in hosts:
        args = curl_resolve_args(h, ips=mapping.get(h.strip().lower().rstrip(".")))
        if args:
            print(f"#   {h}: {args}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
