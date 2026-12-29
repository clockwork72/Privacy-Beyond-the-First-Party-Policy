"""
scraper_v2.schema - versioned record types for the Polireasoner scraper v2.

WHY msgspec.Struct (justification, per FND-2 criterion 1)
---------------------------------------------------------
The acceptance gate is "every record validates against schema.py" and "schema
round-trip". msgspec.Struct gives all three for free and with zero extra deps
(msgspec 0.21.1 is in the venv):

  * typed, *versioned* records with required vs defaulted fields;
  * strict decode-time validation: ``msgspec.json.decode(raw, type=SiteRecord)``
    *rejects* unknown fields / wrong types - a real schema gate, not a dict;
  * exact, fast JSON round-trip (encode -> bytes -> decode -> equal struct);
  * ``forbid_unknown_fields=True`` makes the gate adversarial-proof: a record
    that drifted from the schema fails to decode rather than silently passing.

Every field below is a deliberate slot for an audited v1 defect. The mapping is
spelled out so a schema-vs-findings auditor can check it requirement-by-defect:

  jurisdiction + crawl_vantage   -> F25-F28 (no jurisdiction/region field;
                                     single Morocco/en-GB vantage uncaptured)
  doc_type                       -> F25-F28 (no document-type field)
  raw_sha256 / cleaned_sha256    -> F32/F33/F63/F66 (no content hash; results
                                     un-integrity-checkable; cleaned slot exists
                                     now, value may be null until the cleaner lands)
  fetch_ts / http_last_modified  -> F32/F33 (no Last-Modified/ETag stored ->
  / http_etag / effective_date      drift undetectable, eras mismatched)
  provenance.* (engine_used,     -> F59 (discovery audit trail not persisted),
    dns_path, redirect_chain,       F34-F37/F61/F62 (irreproducible: no engine /
    fallback_transitions,           dns-path / fallback record; candidates with
    candidates_tried[score,           scores+rejection reasons must survive)
    rejection_reason])
  wall_detected vs wall_blocking -> F15 / matrix-§0 (marker-fired is NOT blocked:
                                     69/270 bake-off rows had cosmetic markers on
                                     fully-delivered pages - two SEPARATE fields)
  quarantine status              -> matrix-§5 + quarantine.json (short-circuit)
  schema_version                 -> F34-F37 (records must self-identify version)

Later requirements (consent click, doc validation, PDF text, multi-doc) plug in
by adding fields with defaults (back-compatible) or new doc records that reuse
``Provenance`` / ``FetchEvidence`` - nothing here needs to be rewritten.

SCHEMA MIGRATION NOTE - v2 -> v3 (P0-2: default-ON consent capture)
-------------------------------------------------------------------
WHY: P0-2 adds a real browser consent-capture stage (load with images enabled,
capture third-party network + cookies PRE-consent, click the CMP banner, scroll,
RE-capture POST-consent). That two-phase tracking evidence had no home in the v2
schema, so SCHEMA_VERSION is bumped 2 -> 3 and three things are added:

  * ``TPObservation``  - one phase's third-party footprint (request hosts deduped
    to eTLD+1, tp/first-party cookie counts, image_requests_seen proving images
    were NOT blocked, request_count, window duration).
  * ``ConsentEvidence`` - what CMP we detected, the selector we clicked, whether
    the click succeeded, and DOM evidence.
  * ``ConsentCapture`` - the per-site wrapper holding pre/post ``TPObservation``
    + ``ConsentEvidence`` + the methodology controls (equal settle windows; an
    optional no-click control phase). Attached to ``SiteRecord.consent_capture``.

BACK-COMPATIBILITY (the gate stays adversarial-proof):
  * Every new field is ADDED WITH A DEFAULT. ``SiteRecord.consent_capture`` defaults
    to ``None``. So a v2 record (schema_version=2, no consent_capture key) STILL
    DECODES under the v3 decoder - the missing key takes its default. The 12-site
    FND-2 demo records on disk remain decodable unchanged (regression criterion 5).
  * ``forbid_unknown_fields=True`` is preserved on every struct: a record that
    carries a field NOT in the schema still fails to decode. Only ADDING optional
    fields is back-compatible; we add, never rename or retype.
  * Records self-identify via ``schema_version``: v2 records say 2, v3 records say
    3. ``decode_record`` accepts both (it is a strict struct decode, not a version
    equality check); use ``require_version`` for an explicit gate when needed.

SCHEMA MIGRATION NOTE - v3 -> v4 (P0-4: document-type validation)
-----------------------------------------------------------------
WHY: P0-4 adds a STRUCTURE-aware document validator (``docvalidate.classify``)
that decides whether a captured document is actually a privacy policy (vs the v1
failure modes: OneTrust marketing, ToS/cookie-only pages, stubs, AUPs, homepages).
Its verdict had no home in the v3 schema, so SCHEMA_VERSION is bumped 3 -> 4 and
ONE field is added:

  * ``DocumentRecord.doc_verdict`` - an optional ``docvalidate.DocVerdict``
    (doc_class, is_privacy_policy, confidence 0..1, signals, scores,
    language_hint). The verdict is RECORDED on every captured document; it is
    NEVER used to discard a document here (rejection routing is later scope -
    P0-4 criterion 4: "verdict recorded WITHOUT discarding; measure, do not drop").

BACK-COMPATIBILITY (the gate stays adversarial-proof, same rule as v2->v3):
  * ``DocumentRecord.doc_verdict`` is ADDED WITH A DEFAULT of ``None``. A v2/v3
    record (no ``doc_verdict`` key) STILL DECODES under the v4 decoder - the
    missing key takes its default. FND-2 / P0-2 demo records on disk remain
    decodable unchanged (regression criterion 5).
  * ``forbid_unknown_fields=True`` is preserved: a record carrying a field NOT in
    the schema still fails to decode. We ADD an optional field, never rename/retype.
  * Records self-identify: v4 records say schema_version=4. ``decode_record``
    accepts 2, 3 AND 4 (strict struct decode validates SHAPE, not version value);
    ``require_version`` is the explicit per-version gate.
  * ``DocVerdict`` lives in ``docvalidate.py`` (stdlib + msgspec only, no import of
    schema.py) so this import introduces NO circular dependency.

SCHEMA MIGRATION NOTE - v4 -> v5 (P0-3: deterministic text cleaning)
--------------------------------------------------------------------
WHY: P0-3 builds the real text-cleaning pass (``textclean.clean_dirty_text`` /
``extract_and_clean``) that v1 promised but never ran. The cleaned text's integrity
slots (``cleaned_sha256`` / ``cleaned_text_len``) ALREADY existed on
``DocumentRecord`` (added empty at v2), so most of P0-3 needs no schema change. The
ONE new field is the cleaning-status flag the acceptance criterion names explicitly:

  * ``DocumentRecord.cleaning_applied`` - bool, did the cleaner change the text?
    Populated by the pipeline alongside cleaned_sha256/cleaned_text_len. BOTH the
    raw (raw_sha256/raw_text_len) and cleaned (cleaned_*) forms are persisted.

BACK-COMPATIBILITY (the gate stays adversarial-proof, same rule as before):
  * ``cleaning_applied`` is ADDED WITH A DEFAULT of ``False``. A v2/v3/v4 record (no
    ``cleaning_applied`` key) STILL DECODES under the v5 decoder - the missing key
    takes its default. FND-2 / P0-2 / P0-4 demo records on disk remain decodable.
  * ``forbid_unknown_fields=True`` is preserved: we ADD an optional field, never
    rename/retype. Records self-identify: v5 records say schema_version=5.
    ``decode_record`` accepts 2..5 (strict struct decode validates SHAPE);
    ``require_version`` is the explicit per-version gate.

SCHEMA MIGRATION NOTE - v5 -> v6 (P0-1: vendor service-policy mapping)
---------------------------------------------------------------------
WHY: P0-1 fixes THE #1 research defect - v1 mapped every vendor domain to its parent's
GENERIC corporate policy (one Microsoft doc for 25 domains, one Google doc for 23) and
some mappings were flatly wrong (cloudfront.net -> sentry.io). ``vendormap.map_vendor``
now produces an evidence-based ``VendorMapping`` per vendor domain. That mapping (plus
the observed tracking evidence + the fetched vendor policy) had no home in the v5 schema,
so SCHEMA_VERSION is bumped 5 -> 6 and TWO things are added:

  * ``ThirdPartyRecord`` - one observed third-party domain: tp_domain, observed_entity
    (tracker attribution - EVIDENCE for alignment, not a URL lookup), categories,
    prevalence, the ``VendorMapping``, and the fetched policy ``DocumentRecord`` (with
    its doc_verdict) when one was admissibly mapped. A flagged parent_corporate AND a
    rejected mapping are BOTH persisted with their signals (criterion 5).
  * ``SiteRecord.third_parties`` - the per-site list of ThirdPartyRecord.

BACK-COMPATIBILITY (the gate stays adversarial-proof, same rule as every prior bump):
  * ``SiteRecord.third_parties`` is ADDED WITH A DEFAULT of ``[]``. A v2..v5 record (no
    ``third_parties`` key) STILL DECODES under the v6 decoder - the missing key takes
    this default. FND-2 / P0-2 / P0-4 / P0-3 demo records on disk remain decodable.
  * ``forbid_unknown_fields=True`` preserved: we ADD optional fields, never rename/
    retype. Records self-identify: v6 records say schema_version=6. ``decode_record``
    accepts 2..6 (strict struct decode validates SHAPE).
  * ``VendorMapping`` lives in ``vendormap.py`` (stdlib + msgspec only, no import of
    schema.py) so this import introduces NO circular dependency - exactly like
    ``DocVerdict`` from ``docvalidate.py``.

SCHEMA MIGRATION NOTE - v6 -> v7 (P0-7: jurisdiction + crawl-vantage first-class)
--------------------------------------------------------------------------------
WHY: P0-7 makes jurisdiction and crawl vantage FIRST-CLASS (F25-F28). v1 recorded no
jurisdiction/region anywhere and crawled from one vantage; the research compared an
EU-framed site clause against a US-framed (gl=us) vendor clause and called it a
contradiction. SCHEMA_VERSION is bumped 6 -> 7 and FOUR things are added:

  * ``CrawlContext`` - the per-fetch crawl-vantage envelope (criterion 2): vantage,
    Accept-Language SENT, browser locale + timezone, and the URL region params used
    (gl=/hl=/locale path) - so any consumer can tell WHAT variant was requested from
    WHERE. Plus the variant-fetch provenance: variant_mechanism (gl_param / locale_path
    / cctld / country_subdomain / hreflang / none) and variant_of (the sibling URL this
    record is a regional variant OF). Attached to each ``DocumentRecord.crawl_context``.
  * ``DocumentRecord.jurisdiction_scope`` - the ``jurisdiction.JurisdictionScope`` for
    the document (scopes list, primary, confidence, signals). Multi-scope is the common
    case; never a forced single tag.
  * ``ThirdPartyRecord.jurisdiction_mismatch`` + ``.mismatch_reason`` - the computed
    flag (criterion 4) for a site-doc/vendor-doc scope pair: True only on DISJOINT
    scopes (eu-only vs us-only); overlapping/global scopes never mismatch.
  * ``SiteRecord.crawl_context`` - the site-level default crawl vantage envelope.

BACK-COMPATIBILITY (the gate stays adversarial-proof, same rule as every prior bump):
  * Every new field is ADDED WITH A DEFAULT (None / []). A v2..v6 record (no
    jurisdiction_scope / crawl_context / jurisdiction_mismatch key) STILL DECODES under
    the v7 decoder - the missing key takes its default. All prior demo records on disk
    remain decodable unchanged (regression criterion).
  * ``forbid_unknown_fields=True`` preserved: we ADD optional fields, never rename/
    retype. Records self-identify: v7 records say schema_version=7. ``decode_record``
    accepts 2..7 (strict struct decode validates SHAPE).
  * ``JurisdictionScope`` lives in ``jurisdiction.py`` (stdlib + msgspec only, no import
    of schema.py) so this import introduces NO circular dependency - exactly like
    ``DocVerdict`` / ``VendorMapping``.
  * HONEST SCOPE LIMIT (criterion 5): physical EU+US IP egress is NOT available from
    the cluster. ``crawl_vantage`` carries the single real vantage; multi-vantage data slots
    in later. No field here claims physical multi-vantage. Region-VARIANT fetching uses
    URL mechanisms (gl=/locale paths) from the SAME vantage - that is what is recorded.

SCHEMA MIGRATION NOTE - v7 -> v8 (P0-9: archive store + effective date + temporal align)
---------------------------------------------------------------------------------------
WHY: P0-9 closes the auditability/temporal defects (F32/F33/F63/F66). v1 kept NO archival
copy of fetched bytes (dataset un-re-derivable), extracted NO structured effective date,
and recorded no temporal discipline (23 Wayback snapshots stored as "direct" captures).
SCHEMA_VERSION is bumped 7 -> 8 and THREE groups of fields are added:

  * ``DocumentRecord.archive_ref`` / ``.archive_encoding`` / ``.archive_stored`` - the
    content-addressed ARCHIVE pointer (criterion 1). ``archive_ref`` is the sha256 of the
    RAW fetched bytes (== raw_sha256); the bytes live at archive/<aa>/<bb>/<sha256>[.gz]
    and cleaned_text is RE-DERIVABLE from them. ``archive_encoding`` is identity|gzip;
    ``archive_stored`` is False when the archive was disabled / capped / empty.
  * ``FetchEvidence.effective_date`` slot (ALREADY EXISTS) is now POPULATED by
    ``docdates.extract_effective_date``; the companion ``date_kind`` / ``date_confidence``
    / ``date_ambiguous`` / ``date_evidence`` fields are added to FetchEvidence so the KIND
    and the evidence travel with the date (criterion 2).
  * ``ThirdPartyRecord.temporal_mismatch`` + ``.temporal_mismatch_reason`` +
    ``.site_effective_date`` / ``.vendor_effective_date`` - the CONSERVATIVE temporal-
    alignment flag (criterion 4): True only when BOTH the site doc and the vendor doc carry
    effective-date evidence and they diverge beyond the config threshold (default >365d).

BACK-COMPATIBILITY (the gate stays adversarial-proof, same rule as every prior bump):
  * Every new field is ADDED WITH A DEFAULT (None / False). A v2..v7 record (no archive_ref
    / effective-date-kind / temporal_mismatch key) STILL DECODES under the v8 decoder - the
    missing key takes its default. All prior demo records on disk remain decodable unchanged.
  * ``forbid_unknown_fields=True`` preserved: we ADD optional fields, never rename/retype.
    Records self-identify: v8 records say schema_version=8. ``decode_record`` accepts 2..8.

SCHEMA MIGRATION NOTE - v8 -> v9 (P1-2: TP-detection coverage)
-------------------------------------------------------------
WHY: P1-2 fixes the TP-DETECTION-COVERAGE defects. v1 (a) labeled non-browser fallback
fetches "browser_network" (a lie) and stored a structural zero-TP; (b) had a dead static
HTML fallback that never fired; (c) observed only the homepage (interior pages carry more
TPs); (d) counted CDN/CMP/infra hosts as data recipients. SCHEMA_VERSION is bumped 8 -> 9
and the new fields all live on the consent-capture sub-tree (so a site with no capture is
unaffected) plus a SOURCE label on every TPObservation:

  * ``TPObservation.source`` (F16) - the producing mechanism (browser_network|static_html|
    none). Set BY the code that builds the observation, so the v1 mislabel is impossible.
    ``.page_url`` / ``.page_role`` / ``.static_sensitivity_note`` carry interior-page +
    static provenance.
  * ``ConsentCapture.static`` (F17) - the static_html TPObservation parsed from markup when
    browser capture is unavailable (or as a corroborating observation), with its honest
    references-not-fired sensitivity note.
  * ``ConsentCapture.interior_pages`` (F47) - per-interior-page TPObservations from a
    generic same-site link crawl (K from config); ``union_tp_hosts`` /
    ``added_tp_hosts_interior`` give the unioned footprint + the interior-only contribution.
  * ``ConsentCapture.recipient_tags`` (F48) + ``RecipientTag`` struct - one tag per union
    host (data_recipient|infrastructure|cmp|dual|unknown) from GENERIC signals (reuses the
    P0-1 infra detector + P0-2 CMP markers + tracker categories). METADATA only; nothing
    dropped. ``superset_holds`` is now recomputed on INCREMENTAL post-phase requests
    (the P0-2 cumulative-buffer carry-forward is CLOSED in capture.py).

BACK-COMPATIBILITY: every new field has a default. A v2..v8 record (no source/static/
interior_pages/recipient_tags key) STILL DECODES under the v9 decoder - the missing key
takes its default; TPObservation.source defaults to browser_network (the only mechanism a
pre-v9 record's observations could have come from). ``decode_record`` accepts 2..9.

SCHEMA MIGRATION NOTE - v9 -> v10 (P1-9: stub-suspect vendor render escalation)
------------------------------------------------------------------------------
WHY: P1-9 fixes the VENDOR-POLICY STUB defect. v1 fetched vendor/third-party policies
WITHOUT JS render, so JS-walled and accordion-collapsed vendor pages yielded truncated
stubs (3,229 vendor texts under 500 chars were accepted as policies; one 279-word Meta
stub was reused under many sites). v2 ESCALATES a stub-suspect vendor fetch to a full JS
render + consent click + GENERIC accordion/show-more expansion, and RECORDS the escalation
provenance (trigger, before/after lengths, expansion evidence) so the uplift is auditable
and a no-change case is reported HONESTLY (no fabricated length). SCHEMA_VERSION is bumped
9 -> 10 and ONE field group is added on the DocumentRecord sub-tree (so a doc that never
escalated is unaffected):

  * ``DocumentRecord.escalation`` (F21) + the ``EscalationProvenance`` struct - the WHOLE
    escalation record: whether it triggered, the trigger reason(s), before/after text
    lengths + word counts, the doc_verdict before/after, the GENERIC expansion actions
    taken (aria-expanded toggles, details/summary opens, show-more clicks, accordion
    expands) with counts, the consent click outcome, the engine used, and the honest
    outcome class (expanded | no_change | render_failed | not_triggered). ``after_*`` is
    populated ONLY from the genuinely-rendered text - a render that adds nothing reports
    no_change with after==before, never a fabricated length.

BACK-COMPATIBILITY: ``DocumentRecord.escalation`` defaults to None, so a v2..v9 record (no
escalation key) STILL DECODES under the v10 decoder. ``decode_record`` accepts 2..10.

P1-5 (v10 -> v11): the vendor-coverage floor (F18 live lookup + revalidation, F52 index
provenance). SCHEMA_VERSION is bumped 10 -> 11 and three field groups are added, all with
defaults so a v2..v10 record STILL DECODES under the v11 decoder:

  * ``ThirdPartyRecord.mapping_status`` (F18/criterion 2) - the revalidation verdict for an
    existing mapping: live_valid | dead | redirected_revalidated | redirected_invalid |
    unreachable | unmapped. Default None (a record that was never revalidated is unaffected).
  * ``ThirdPartyRecord.lookup`` + the ``VendorLookupTrail`` struct (F18/criterion 1) - the
    live-lookup audit trail for a previously-UNMAPPED domain: the outcome census class,
    every candidate URL tried (own-domain common paths + footer links), its fetch result,
    docvalidate verdict, entity-alignment verdict, and why it was selected/rejected (F59).
  * ``SiteRecord.index_provenance`` + the ``IndexProvenanceRecord`` struct (F52) - the
    tracker-index provenance carried in every run: file path/size/entries/mtime, any embedded
    version (the F52 absence is recorded), the upstream source, and the refreshed upstream
    commit/date when reachable (OLD + NEW). The refresh is evidence, never silent.

``decode_record`` accepts 2..11.

SCHEMA MIGRATION NOTE - v11 -> v12 (P1-4: language detection + word_count + filter marking)
------------------------------------------------------------------------------------------
WHY: P1-4 fixes the LANGUAGE defects (F19/F23/F46). v1's third-party text cache carried NO
language field, so non-English vendor policies LEAKED into the English-only research (F19);
v1's crude bidirectional English filter wrongly DROPPED 877 found policies while letting
foreign docs leak (F23/F46). v2 principle: DETECT language on EVERYTHING, FILTER as marked
metadata at ONE config-driven point (NEVER dropping a document), REPORT the full population
mix. SCHEMA_VERSION is bumped 11 -> 12 and SIX fields are added on the DocumentRecord (so the
detection + word_count + filter marking travel with EVERY document - FP, companion, AND
vendor/TP alike, closing the F19 parity gap):

  * ``DocumentRecord.language`` / ``.language_confidence`` / ``.language_method`` - the
    ``langid.detect`` verdict on the cleaned text (criterion 1). short/empty/ambiguous ->
    "unknown" (criterion 5: unknown over a fabricated guess).
  * ``DocumentRecord.word_count`` - first-class token count of the cleaned text (criterion 2).
  * ``DocumentRecord.language_filtered`` + ``.language_filter_reason`` - the SINGLE-POINT,
    config-driven filter MARKING (criterion 3): True iff the doc's language is not in the
    run's research_languages set. METADATA only - NEVER drops; applied identically on FP /
    companion / vendor paths via the one ``pipeline.apply_language_filter`` code path (F23).

BACK-COMPATIBILITY: every new field has a default (unknown / 0.0 / None / False). A v2..v11
record (no language/word_count/language_filtered key) STILL DECODES under the v12 decoder -
the missing key takes its default. ``decode_record`` accepts 2..12. ``langid`` is stdlib +
msgspec only (no schema import) so this introduces NO circular dependency.

SCHEMA MIGRATION NOTE - v12 -> v13 (P1-10: web-archive source class)
-------------------------------------------------------------------
WHY: P1-10 fixes the WEB-ARCHIVE defect (F22). v1 stored Wayback Machine snapshots
(web.archive.org/web/<ts>/<original-url>) from 2023-2025 as the CURRENT "direct" first-
party policy capture - 24 records silently pairing years-stale policy text against 2026
tracker observations. v2 makes web archives a DISTINCT, DATED source class: a document
whose URL/redirect chain touches a canonical web-archive SERVICE is classified
source_type="web_archive" with the snapshot_date PARSED from the archive URL - NEVER
direct (F22 impossible by construction). SCHEMA_VERSION is bumped 12 -> 13 and FIVE fields
are added on the DocumentRecord (so the source class + snapshot provenance travel with
EVERY document - home/policy/companion AND vendor/TP alike):

  * ``DocumentRecord.source_type`` (criterion 1) - "direct" | "web_archive". The load-
    bearing field: a web-archive snapshot is NEVER stored as direct. Default "direct" so a
    v2..v12 record (no source_type key) STILL DECODES as a direct capture (the honest
    back-compat reading: pre-v13 records had no archive detection).
  * ``DocumentRecord.snapshot_date`` (criterion 1) - the ISO date (YYYY | YYYY-MM |
    YYYY-MM-DD) PARSED from the archive URL's timestamp. None for a direct doc, and None
    (not a guess) for an archive URL whose timestamp is unparseable.
  * ``DocumentRecord.archive_service`` - wayback | archive_today | google_cache | memento
    | None - which canonical service supplied the snapshot (audit trail).
  * ``DocumentRecord.archive_original_url`` - the URL the snapshot is OF (recovered from
    the nested original in the archive URL); None for a direct doc.
  * ``DocumentRecord.archive_candidate`` (criterion 2) - True on a DISCOVERY candidate doc
    that points at an archive snapshot. Such a candidate is flagged, never silently
    attached as a current policy (the discovery-hygiene gate).

BACK-COMPATIBILITY: every new field has a default (source_type="direct", others None/
False). A v2..v12 record (no source_type/snapshot_date/archive_* key) STILL DECODES under
the v13 decoder - the missing key takes its default. ``decode_record`` accepts 2..13.
``archivesource`` is stdlib + msgspec only (no schema import) so this introduces NO cycle.

SCHEMA MIGRATION NOTE - v13 -> v14 (P1-7: first-party entity survives the boundary + F29/F30)
--------------------------------------------------------------------------------------------
WHY: P1-7 fixes the ENTITY defect (F29 + F30). v1 (a) DROPPED ``site_first_party_entity`` at
the manifest boundary - the field was computed upstream but the manifest builder never
emitted it, so the first party could not be matched against itself; and (b) counted entity
labels LITERALLY ("Google LLC" / "Google" / "Google Inc" were three distinct entities),
fragmenting every entity statistic and defeating the P0-8 per-entity vendor cap. v2 makes
the first-party entity FIRST-CLASS on the record AND normalizes labels to a canonical form
(``entitynorm.normalize``). SCHEMA_VERSION is bumped 13 -> 14 and TWO fields are added on the
SiteRecord (so the first-party entity travels WITH the record, never dropped downstream):

  * ``SiteRecord.site_first_party_entity`` (criterion 1, F29) - the controlling first-party
    entity for the site (raw observed label). Carried through INTACT so pair-construction can
    match a self-reference ("Sedo collects ...") to the first party. Default None so a
    v2..v13 record (no key) STILL DECODES under the v14 decoder.
  * ``SiteRecord.site_first_party_entity_canonical`` (criterion 2/4, F30) - the canonical
    form of that entity (``entitynorm.normalize(...).base`` display) so the SAME first party
    spelled different ways aggregates as ONE entity. Default None.

BACK-COMPATIBILITY: both new fields default to None. A v2..v13 record (no
site_first_party_entity* key) STILL DECODES under the v14 decoder - the missing key takes its
default. ``forbid_unknown_fields=True`` preserved (ADD optional fields, never rename/retype).
``decode_record`` accepts 2..14. ``entitynorm`` is stdlib + msgspec only (no schema import)
so this introduces NO circular dependency - exactly like ``DocVerdict`` / ``VendorMapping`` /
``JurisdictionScope``.

SCHEMA MIGRATION NOTE - v14 -> v15 (P1-3: device provenance on EVERY capture - mobile + F67)
--------------------------------------------------------------------------------------------
WHY: P1-3 fixes the DEVICE-blindness defects. v1 crawled desktop-only with NO recorded
viewport, so (a) mobile-specific third parties were invisible (F38/F39 - a mobile UA can
trigger an m.* variant / different SDKs that the desktop crawl never sees) and (b) no record
carried the viewport/UA actually used (F67 - the observation was un-reproducible). v2 adds a
MOBILE capture profile (UA + viewport + device_scale_factor + is_mobile + has_touch) ALONGSIDE
desktop and records the EXACT device on EVERY capture (desktop too). SCHEMA_VERSION is bumped
14 -> 15 and ONE struct + device-provenance fields are added (all non-breaking):

  * ``DeviceProfile`` (NEW struct) - the exact emulated device for a capture: ``name``
    (desktop|mobile), ``user_agent``, ``viewport`` (width/height), ``device_scale_factor``,
    ``is_mobile``, ``has_touch``. This is DATA the capture writes from the config-driven
    profile it actually launched - NOT a hard-coded site key. F67's "record the exact device"
    is this struct attached to every observation + capture.
  * ``TPObservation.device`` (criterion 2, F67) - the DeviceProfile that produced THIS
    observation. Default None so a v2..v14 observation (no key) STILL DECODES. Every NEW
    capture sets it on pre/post/interior/static observations, so the viewport/UA is recorded
    ALWAYS - desktop captures too, not just mobile.
  * ``ConsentCapture.device`` (criterion 1/2) - the DeviceProfile for the whole capture
    session (mirrors the per-observation device; the session-level provenance). Default None.
  * ``ConsentCapture.device_profile_name`` - the short device label (desktop|mobile) for cheap
    filtering/aggregation without unpacking ``device``. Default None.

BACK-COMPATIBILITY: every new field defaults to None. A v2..v14 record (no device key) STILL
DECODES under the v15 decoder - the missing key takes its default. ``forbid_unknown_fields=True``
preserved (ADD optional fields, never rename/retype). ``decode_record`` accepts 2..15. The
HONEST-RESIDUAL mandate (binding): a site where MOBILE capture FAILS still gets
``device.name="mobile"`` + an honest ``error``/``verdict_class`` - NEVER a desktop fetch
mislabeled mobile. The device is set BY the producing code from the profile it launched, so a
mislabel is structurally impossible (same discipline as the F16 source label).

SCHEMA MIGRATION NOTE - v15 -> v16 (P1-8: the COMPLETE replayable discovery trail - F59)
---------------------------------------------------------------------------------------
WHY: P1-8 closes F59 end-to-end. The F59 STRUCTS (``Provenance.candidates_tried`` of
``Candidate``) exist since FND-2 and the COMPANION discovery path (P0-5) already fills them
with winner+losers. But (a) ``Candidate`` lacked the criterion-1 ``source`` (which mechanism
proposed it) and ``doc_verdict`` (what the fetch decided) FIELDS - they were buried in the
free-text ``note`` and so not machine-replayable; (b) the per-candidate ``http_status`` was
never set on a fetched companion; and (c) THE VENDOR-MAPPING path (P0-1
``map_and_fetch_third_parties``) fetched + RANKED multiple candidate policy URLs but persisted
ONLY the winning ``VendorMapping.policy_url`` - every LOSER (its score, why it lost, its
http_status, its verdict) vanished from the record (the completeness-attack hole). v16 makes
the COMPLETE attempt history reach the record for EVERY discovery path and adds an explicit cap
+ overflow count. SCHEMA_VERSION is bumped 15 -> 16 and THREE additions are made:

  * ``Candidate.source`` (criterion 1) - the discovery MECHANISM that proposed the candidate
    (footer | path-probe | hub | header | policy_page | home_body | seed | tracker_radar |
    observed | common_path). Set BY the producing code - unfalsifiable (the F16 discipline).
  * ``Candidate.doc_verdict`` (criterion 1) - the docvalidate verdict the candidate's FETCH
    produced (doc_class / is_privacy_policy / confidence). None when the candidate was rejected
    BEFORE any fetch (that absence is itself replayable: "rejected pre-fetch, no verdict").
  * ``Provenance.candidates_overflow`` (criterion 4) - # candidates dropped past the explicit
    ``CANDIDATE_TRAIL_CAP`` (winners never dropped). 0 == the list is complete (the common
    case). The "large lists not truncated" gate: a count, never a silent drop.

Plus the VENDOR-MAPPING path now persists its complete per-candidate trail on the EXISTING
``ThirdPartyRecord.lookup`` slot (a ``VendorLookupTrail`` whose ``candidates`` are the winner +
ALL losers, each with url/source/http_status/doc_class/is_privacy_policy/aligned/selected/
rejection_reason). ``vendormap.map_vendor`` now also returns its per-candidate ranked trail
(``VendorMapping.ranked_candidates``) so the pipeline can build that trail with NO re-fetch.

BACK-COMPATIBILITY: every new field has a default (None / 0 / []). A v2..v15 record (no
source/doc_verdict/candidates_overflow/ranked_candidates key) STILL DECODES under the v16
decoder - the missing key takes its default. ``forbid_unknown_fields=True`` preserved (ADD
optional fields, never rename/retype). ``decode_record`` accepts 2..16.

SCHEMA MIGRATION NOTE - v16 -> v17 (P1-6: policy_url provenance - HOW the doc was obtained, F37)
----------------------------------------------------------------------------------------------
WHY: P1-6 closes F37. Every captured document already carries the EVIDENCE of how it was
obtained (its ``role``, its ``source_type``, and the per-candidate ``Candidate.source`` in the
discovery trail), but no SINGLE normalized field stated the obtaining MECHANISM, so a provenance
audit had to re-derive it ad hoc per consumer. v17 adds ONE field on the DocumentRecord that is a
DETERMINISTIC PROJECTION of those already-recorded fields (no new data, no site keys), so every
doc URL carries HOW it was obtained in a controlled vocabulary the F37 audit can check directly:

  * ``DocumentRecord.how_obtained`` (criterion 4) - the obtaining MECHANISM:
    direct_discovery | companion | vendor_lookup | archive | override | unknown.
    Set BY the producing code via ``derive_how_obtained`` from the doc's role + source_type
    (an archive snapshot is ALWAYS "archive" regardless of role - F22 stays load-bearing), so
    the label is unfalsifiable (the F16 discipline). "override" marks a doc fetched from an
    operator-supplied URL (site_spec.policy_url override); "unknown" only on a doc with no
    decidable provenance (honest absence, never a guess). Default None keeps v2..v16 records
    decodable under the v17 decoder.

BACK-COMPATIBILITY: the new field defaults to None. A v2..v16 record (no how_obtained key)
STILL DECODES under the v17 decoder - the missing key takes its default. ``forbid_unknown_fields=
True`` preserved (ADD an optional field, never rename/retype). ``decode_record`` accepts 2..17.

SCHEMA MIGRATION NOTE - v18 -> v19 (P2-3: multi-load TP union + fixed/recorded env + decode + F14)
------------------------------------------------------------------------------------------------
WHY: P2-3 STABILIZES the third-party observation (F14/F60/F71). v1 observed third parties from a
SINGLE passive load (a tracker firing on one load but not another was randomly present/absent), did
NOT fix or record locale+timezone (only viewport from P1-3), decoded bytes->text inconsistently, and
followed https->http redirect DOWNGRADES silently. v2 UNIONS the third-party set across the loads the
verified substrate already does (P0-2 pre/post + P1-2 interior + P1-3 mobile), records WHICH load saw
each TP, FIXES + records locale+timezone per device profile, makes decoding deterministic+recorded, and
FLAGS scheme downgrades. SCHEMA_VERSION is bumped 18 -> 19 and these additions are made (all non-breaking):

  * ``DeviceProfile.locale`` / ``.timezone`` (criterion 2, F71) - the FIXED browser locale (e.g.
    "en-GB") + IANA timezone (e.g. "Europe/Paris") the capture context emulated. Now actually PASSED to
    browser.new_context AND recorded on every observation+capture (viewport already was; locale+tz were
    recorded only in CrawlContext but NOT held constant on the device). Defaults keep v2..v18 decodable.
  * ``LoadProvenance`` (NEW struct) + ``MultiLoadUnion`` (NEW struct) + ``ConsentCapture.multi_load_union``
    (criterion 1, F60) - the multi-load union: ``union_hosts`` (the REPORTED site TP set across loads),
    ``host_provenance`` (which load saw each TP), ``per_load`` (each load's id/device/role/phase/count),
    ``max_single_load`` + ``union_gain`` (union > any single load). Default None keeps v2..v18 decodable.
  * ``DecodeProvenance`` (NEW struct) + ``DocumentRecord.decode_provenance`` (criterion 3, F14/F71) - the
    deterministic charset resolution: ``charset`` used, ``charset_source`` (declared|bom|meta|heuristic|
    utf-8-default|fallback), the ordered ``candidates`` tried, ``resolution_order`` (the fixed order),
    ``had_replacement``. Recorded so two runs of the same bytes decode identically + auditably.
  * ``SchemeTransition`` (NEW struct) + ``DocumentRecord.scheme_downgraded`` + ``.scheme_transitions`` +
    ``.initial_scheme`` / ``.final_scheme`` (criterion 3, F14) - an https->http downgrade is FLAGGED
    (scheme_downgraded=True), not silently followed; every scheme-change hop in the redirect chain is
    recorded. Defaults (False / []) keep v2..v18 decodable.

BACK-COMPATIBILITY: every new field has a default (None / False / []). A v2..v18 record (no
multi_load_union / decode_provenance / scheme_downgraded / locale / timezone key) STILL DECODES under the
v19 decoder - the missing key takes its default. ``forbid_unknown_fields=True`` preserved (ADD optional
fields, never rename/retype). ``decode_record`` accepts 2..19. The new structs live in this module (the
pure decode/tpunion logic is in scraper_v2.decode / scraper_v2.tpunion, stdlib-only, no schema import -
NO circular dependency, same discipline as DocVerdict/VendorMapping).
"""

from __future__ import annotations

import datetime as _dt
from typing import List, Optional

import msgspec

from scraper_v2.docvalidate import DocVerdict  # v4: doc-type verdict (no schema import cycle)
from scraper_v2.vendormap import VendorMapping  # v6/P0-1: vendor service-policy mapping
from scraper_v2.jurisdiction import JurisdictionScope  # v7/P0-7: jurisdiction scopes (no cycle)
from scraper_v2.segment import SegmentInfo  # v20/P2-4: privacy-portion segmentation (no cycle)

# --------------------------------------------------------------------------- #
# Version + controlled vocabularies
# --------------------------------------------------------------------------- #

SCHEMA_VERSION = 20  # v20: +privacy-portion segmentation of giant legal hubs w/ char offsets + oversize flag (F57), P2-4.
SCHEMA_VERSION_P24 = 20  # the P2-4 record schema; v20 records carry DocumentRecord.segment_info (the privacy segment, its offsets, oversize/oversize_unsegmented flags); raw never lost.
SCHEMA_VERSION_P23 = 19  # the P2-3 record schema; v19 records carry ConsentCapture.multi_load_union, DeviceProfile.locale/timezone, DocumentRecord.decode_provenance/scheme_downgraded.
SCHEMA_VERSION_P21 = 18  # the P2-1 record schema; v18 records carry policy_discovered (the discovery built the first-party primary policy / honest not-found).
SCHEMA_VERSION_P16 = 17  # the P1-6 record schema; v17 records carry how_obtained (direct_discovery|companion|vendor_lookup|archive|override) on every document.
SCHEMA_VERSION_P18 = 16  # the P1-8 record schema; v16 records carry the complete discovery trail (winner+losers, source+verdict) end-to-end + an honest overflow count.
SCHEMA_VERSION_P13 = 15  # the P1-3 record schema; v15 records carry the exact emulated device (UA+viewport+dsf+touch) on every capture+observation.
SCHEMA_VERSION_P17 = 14  # the P1-7 record schema; v14 records carry the first-party entity through the manifest boundary + its canonical form.
SCHEMA_VERSION_P110 = 13  # the P1-10 record schema; v13 records carry per-doc source_type/snapshot_date + archive provenance.
SCHEMA_VERSION_P14 = 12   # the P1-4 record schema; v12 records carry per-doc language/word_count/language_filtered.
SCHEMA_VERSION_P15 = 11   # the P1-5 record schema; v11 records carry TP mapping_status/lookup + index_provenance.
SCHEMA_VERSION_P19 = 10   # the P1-9 record schema; v10 records carry DocumentRecord.escalation.
SCHEMA_VERSION_P12 = 9   # the P1-2 record schema; v9 records carry TP source/recipient_class/interior pages.
SCHEMA_VERSION_P09 = 8   # the P0-9 record schema; v8 records remain decodable (back-compat).
SCHEMA_VERSION_P07 = 7   # the P0-7 record schema; v7 records remain decodable (back-compat).
SCHEMA_VERSION_P01 = 6   # the P0-1 record schema; v6 records remain decodable (back-compat).
SCHEMA_VERSION_P03 = 5   # the P0-3 record schema; v5 records remain decodable (back-compat).
SCHEMA_VERSION_P04 = 4   # the P0-4 record schema; v4 records remain decodable (back-compat).
SCHEMA_VERSION_P02 = 3   # the P0-2 record schema; v3 records remain decodable (back-compat).
SCHEMA_VERSION_FND2 = 2  # the FND-2 record schema; v2 records remain decodable (back-compat).

# Engine identifiers - MUST match engines.py EngineName values.
ENGINE_DYNAMIC = "dynamic"        # native Chromium + secure DoH (PRIMARY)
ENGINE_CURL = "curl_cffi"         # static curl_cffi, CURLOPT_RESOLVE (FALLBACK-1 / fast-path)
ENGINE_STEALTHY = "stealthy"      # patchright Chromium + DoH (FALLBACK-2, narrow)

# Per-stage status taxonomy for the pipeline state machine.
STATUS_OK = "ok"
STATUS_FAILED = "failed"
STATUS_QUARANTINED = "quarantined"   # short-circuited, NO fetch (criterion 3)
STATUS_DNS_FAIL = "dns_fail"         # pre-flight resolve_many() returned no IPs
STATUS_SKIPPED_RESUME = "skipped_resume"  # already-completed on a re-run (resume)

# failure_class taxonomy (mirrors FND-1 harness semantics).
FAILURE_WALL = "wall"
FAILURE_TIMEOUT = "timeout"
FAILURE_CONN = "conn"
FAILURE_TLS = "tls"
FAILURE_DNS = "dns"
FAILURE_STATUS = "blocked_status"
FAILURE_ERROR = "error"

# --------------------------------------------------------------------------- #
# TP-detection-coverage vocabularies (v9 / P1-2)
# --------------------------------------------------------------------------- #
# F16 - the TP-observation SOURCE: the ACTUAL mechanism that produced the host list.
# The v1 mislabel ("browser_network" on a non-browser fallback fetch) is impossible by
# construction: each TPObservation carries the source of ITS OWN producing mechanism.
TP_SOURCE_BROWSER = "browser_network"  # a real browser session observed FIRED requests
TP_SOURCE_STATIC = "static_html"       # parsed from static HTML markup (references, not fired)
TP_SOURCE_NONE = "none"                # no observation mechanism ran (honest absence)
TP_SOURCE_VALUES = (TP_SOURCE_BROWSER, TP_SOURCE_STATIC, TP_SOURCE_NONE)

# F48 - recipient_class: is an observed TP host a DATA RECIPIENT or just infrastructure?
RECIPIENT_DATA = "data_recipient"   # a genuine data-practice recipient (ads/analytics/social)
RECIPIENT_INFRA = "infrastructure"  # CDN / static asset / object store - likely NOT a recipient
RECIPIENT_CMP = "cmp"               # a consent-management platform host (P0-2 CMP markers)
RECIPIENT_DUAL = "dual"             # both infra AND recipient signals present (dual-nature)
RECIPIENT_UNKNOWN = "unknown"       # no decisive generic signal either way
RECIPIENT_VALUES = (RECIPIENT_DATA, RECIPIENT_INFRA, RECIPIENT_CMP, RECIPIENT_DUAL,
                    RECIPIENT_UNKNOWN)

# --------------------------------------------------------------------------- #
# Stub-suspect vendor render-escalation vocabularies (v10 / P1-9)
# --------------------------------------------------------------------------- #
# F21 - the OUTCOME of an escalation attempt. ``expanded`` only when the rendered text is
# genuinely LONGER than the curl-only text; ``no_change`` when the render added ~nothing
# (the honest static-complete / already-full case - never a fabricated length);
# ``render_failed`` when the JS render itself errored; ``not_triggered`` when the original
# fetch was NOT stub-suspect (no escalation ran).
ESC_EXPANDED = "expanded"            # render+expansion produced materially MORE text
ESC_NO_CHANGE = "no_change"          # render added ~nothing (honest; after == before)
ESC_RENDER_FAILED = "render_failed"  # the JS render/escalation itself errored
ESC_NOT_TRIGGERED = "not_triggered"  # original fetch not stub-suspect -> no escalation
ESC_OUTCOME_VALUES = (ESC_EXPANDED, ESC_NO_CHANGE, ESC_RENDER_FAILED, ESC_NOT_TRIGGERED)

# --------------------------------------------------------------------------- #
# Discovery-candidate SOURCE vocabulary (v16 / P1-8 criterion 1).
# The mechanism that PROPOSED a candidate. Set BY the producing code (never inferred
# downstream), so the source label is unfalsifiable - the same discipline as the F16
# TPObservation.source. The criterion-1 list names footer/path-probe/hub/header; we add
# the other concrete producers the verified discovery paths actually emit.
# --------------------------------------------------------------------------- #
CAND_SRC_FOOTER = "footer"                 # mined from a page <footer>/legal block
CAND_SRC_PATH_PROBE = "path-probe"         # a GENERIC common-policy path leaf (/privacy, ...)
CAND_SRC_HUB = "hub"                        # mined from a followed privacy-center hub page
CAND_SRC_HEADER = "header"                  # mined from a page header/nav
CAND_SRC_POLICY_PAGE = "policy_page"        # mined from the first-party policy page DOM
CAND_SRC_HOME_BODY = "home_body"            # mined from the home page body (non-footer)
CAND_SRC_SEED = "seed"                      # the dated/sourced known-service-policy seed
CAND_SRC_TRACKER_RADAR = "tracker_radar"    # the tracker index's recorded policy_url
CAND_SRC_OBSERVED = "observed"              # an upstream-observed candidate policy URL
CAND_SRC_VALUES = (
    CAND_SRC_FOOTER, CAND_SRC_PATH_PROBE, CAND_SRC_HUB, CAND_SRC_HEADER,
    CAND_SRC_POLICY_PAGE, CAND_SRC_HOME_BODY, CAND_SRC_SEED, CAND_SRC_TRACKER_RADAR,
    CAND_SRC_OBSERVED,
)

# Default hard cap on the persisted candidate trail (criterion 4). A pathological page
# can mine thousands of anchors; past this many we keep the first CAP (already ranked /
# winners-first) and record the OVERFLOW COUNT so the truncation is never silent.
CANDIDATE_TRAIL_CAP = 200

# --------------------------------------------------------------------------- #
# policy_url provenance vocabulary (v17 / P1-6 criterion 4, F37).
# The MECHANISM by which a document URL was obtained. A DETERMINISTIC PROJECTION
# of the doc's already-recorded role + source_type (no new data), set BY the
# producing code via ``derive_how_obtained`` so it is unfalsifiable (the F16
# discipline). Every captured document carries one of these in DocumentRecord.
# how_obtained, so the F37 completeness audit reads one field across ALL roles.
# --------------------------------------------------------------------------- #
HOW_DIRECT = "direct_discovery"   # the site's own home/policy URL, discovered directly
HOW_COMPANION = "companion"        # a companion (cookie/ccpa/children/regional/aup/secondary) doc
HOW_VENDOR_LOOKUP = "vendor_lookup"  # a third-party/vendor policy fetched via vendor mapping/lookup
HOW_ARCHIVE = "archive"            # a web-archive snapshot (source_type=web_archive) - F22 load-bearing
HOW_OVERRIDE = "override"          # fetched from an operator-supplied URL (site_spec override)
HOW_UNKNOWN = "unknown"            # no decidable provenance (honest absence, never a guess)
HOW_OBTAINED_VALUES = (
    HOW_DIRECT, HOW_COMPANION, HOW_VENDOR_LOOKUP, HOW_ARCHIVE, HOW_OVERRIDE, HOW_UNKNOWN,
)

# Roles that are companion documents (the P0-5 companion taxonomy + a second full policy).
_COMPANION_ROLE_PREFIX = "companion_"
_COMPANION_ROLES = frozenset({"policy_secondary"})
_VENDOR_ROLES = frozenset({"third_party_policy"})
_DIRECT_ROLES = frozenset({"home", "policy"})


def derive_how_obtained(*, role: str, source_type: str = "direct",
                        from_override: bool = False) -> str:
    """Project a document's obtaining MECHANISM from its role + source_type (F37).

    A pure, deterministic function (no I/O, no randomness) so the provenance label
    is reproducible AND unfalsifiable - it is computed from fields the producing
    code already set, never inferred from free text. Precedence:

      1. ``source_type == "web_archive"`` -> ``archive`` (F22 stays load-bearing:
         a snapshot is ARCHIVE provenance whatever its role).
      2. a vendor/third-party role -> ``vendor_lookup``.
      3. a companion role (companion_* or policy_secondary) -> ``companion``.
      4. a direct site role (home/policy) -> ``override`` when the URL came from an
         operator-supplied override (site_spec.policy_url), else ``direct_discovery``.
      5. anything else -> ``unknown`` (honest absence; never a fabricated label).
    """
    if source_type == SOURCE_WEB_ARCHIVE:
        return HOW_ARCHIVE
    r = role or ""
    if r in _VENDOR_ROLES:
        return HOW_VENDOR_LOOKUP
    if r.startswith(_COMPANION_ROLE_PREFIX) or r in _COMPANION_ROLES:
        return HOW_COMPANION
    if r in _DIRECT_ROLES:
        return HOW_OVERRIDE if from_override else HOW_DIRECT
    return HOW_UNKNOWN


# source_type vocabulary mirror (archivesource.SOURCE_*). Kept here so derive_how_obtained
# has no import dependency on archivesource (which would create a cycle via schema imports).
SOURCE_DIRECT = "direct"
SOURCE_WEB_ARCHIVE = "web_archive"


def cap_candidate_trail(candidates: "List[Candidate]", *, cap: int = CANDIDATE_TRAIL_CAP
                        ) -> "tuple[List[Candidate], int]":
    """Apply the candidate-trail cap HONESTLY (criterion 4).

    Returns ``(kept, overflow)`` where ``kept`` is at most ``cap`` candidates and
    ``overflow`` is how many were dropped past the cap (0 when nothing was dropped).
    SELECTED (winning) candidates are NEVER dropped - they are pulled to the front so a
    winner can never fall off the tail; the remaining slots take the rest in order. This
    guarantees the replay of WHY-the-winner-won always survives the cap, and the loser
    prefix is honestly counted.
    """
    if cap < 0 or len(candidates) <= cap:
        return list(candidates), 0
    winners = [c for c in candidates if c.selected]
    losers = [c for c in candidates if not c.selected]
    if len(winners) >= cap:
        # degenerate: more winners than the cap - keep winners, count the rest.
        kept = winners[:cap]
        return kept, len(candidates) - len(kept)
    kept = winners + losers[: cap - len(winners)]
    return kept, len(candidates) - len(kept)


# --------------------------------------------------------------------------- #
# Leaf structs
# --------------------------------------------------------------------------- #

class Candidate(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One discovery candidate considered for a stage (F59 audit trail).

    The home-page stage has at most one candidate (the home URL itself); this
    struct is the load-bearing slot for the *policy-discovery* stage that lands
    in a later requirement - it must already exist so the audit trail (every URL
    tried, its score, why it was rejected) is persisted from day one.

    v16 / P1-8 - the COMPLETE replayable discovery trail (F59)
    ---------------------------------------------------------
    The acceptance gate is "reconstruct WHY the selected policy won + why each
    runner-up lost PURELY from the persisted trail (no re-fetch)". For that, a
    candidate must carry - for the WINNER and for every LOSER - not just url/score/
    selected/rejection_reason but also the SOURCE that proposed it and the DOC
    VERDICT the fetch produced. Two fields are added (both default None so v2..v15
    records still decode):

      * ``source`` - the discovery MECHANISM that proposed this candidate:
        footer | path-probe | hub | header | policy_page | home_body | seed |
        common_path | tracker_radar | observed. The criterion-1 vocabulary; set BY
        the producing code (the source label can never be mislabeled - same
        discipline as the F16 TPObservation.source).
      * ``doc_verdict`` - the docvalidate verdict the candidate's FETCH produced
        (doc_class / is_privacy_policy / confidence / signals). None for a candidate
        that was rejected BEFORE any fetch (discovery-time reject: duplicate /
        cross-vendor / below-threshold) - that absence is itself replayable evidence
        ("rejected pre-fetch, no verdict"). A fetched candidate (winner OR a verdict-
        rejected loser) carries the verdict that justified its disposition.
    """
    url: str
    role: str = "home"                       # home | policy | cookie | ccpa | children | ...
    score: Optional[float] = None            # ranker score (null until ranker lands)
    selected: bool = False                   # did this candidate win the stage?
    rejection_reason: Optional[str] = None   # why rejected (null if selected/untried)
    http_status: Optional[int] = None
    note: Optional[str] = None
    # --- v16 / P1-8: complete replayable trail (source + fetch verdict) ------ #
    source: Optional[str] = None             # footer | path-probe | hub | header | ...
    doc_verdict: Optional[DocVerdict] = None  # the verdict the fetch produced (None pre-fetch)


class FallbackTransition(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One hop in the engine decision chain (F34-F37 reproducibility).

    Records WHY the chain advanced from one engine to the next, so a future
    audit can reconstruct the exact decision path without re-running.
    """
    from_engine: Optional[str]               # None for the first (primary) attempt
    to_engine: str
    trigger: str                             # e.g. "ok=False:wall", "underrender", "status>=400"
    failure_class: Optional[str] = None
    wall_vendor: Optional[str] = None
    note: Optional[str] = None


class EngineAttempt(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Per-attempt evidence for ONE engine on ONE url (matrix §0/§5, F15).

    Datadome/perimeterx are the hard vendors; keeping per-attempt evidence lets
    later requirements analyse them (carry-forward (c)). Note the two SEPARATE
    wall fields - this is the F15 / matrix-§0 split, encoded at the leaf level.
    """
    engine: str
    url: str
    final_url: Optional[str] = None
    status: Optional[int] = None
    ok: bool = False
    dns_path: Optional[str] = None           # curl-resolve | doh-native | map-fallback
    body_bytes: Optional[int] = None
    text_len: Optional[int] = None
    elapsed_s: Optional[float] = None
    redirect_hosts: List[str] = msgspec.field(default_factory=list)
    # --- the F15 split: marker fired vs fetch actually blocked --------------- #
    wall_detected: bool = False              # a wall/CMP/challenge MARKER fired
    wall_vendor: Optional[str] = None        # which vendor's marker (cosmetic or not)
    wall_blocking: bool = False              # the fetch was ACTUALLY blocked
    failure_class: Optional[str] = None
    error: Optional[str] = None


class FetchEvidence(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """HTTP-level evidence for the winning fetch (F32/F33 temporal + integrity)."""
    fetch_ts: str                            # ISO-8601 UTC, when WE fetched
    http_last_modified: Optional[str] = None # server Last-Modified header (F32/F33)
    http_etag: Optional[str] = None          # server ETag header (F32/F33)
    effective_date: Optional[str] = None     # structured "last updated" slot (F63/F66)
    content_type: Optional[str] = None
    # --- v8 / P0-9: effective-date KIND + evidence (docdates.extract_effective_date) -- #
    # The KIND of date (effective > last_updated > revised > unknown), the extractor's
    # confidence, whether day/month order was AMBIGUOUS (never guessed), and the text the
    # date was read from. effective_date stays the ISO value; these carry its provenance.
    date_kind: Optional[str] = None          # effective | last_updated | revised | unknown
    date_confidence: Optional[float] = None  # 0..1
    date_ambiguous: bool = False             # day/month order unresolved (flagged, not guessed)
    date_evidence: Optional[str] = None      # the snippet the date was read from


class CrawlContext(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Per-fetch crawl-vantage envelope (v7 / P0-7 criterion 2 + 3).

    Records WHAT regional variant was requested from WHERE, so a downstream consumer can
    tell why a doc carries the framing it does (F25/F27 - v1 recorded NONE of this).

      * ``crawl_vantage``    - WHERE we crawled from (the single physical egress; multi-
                               vantage is deferred - see schema note, criterion 5).
      * ``accept_language``  - the Accept-Language header SENT on the fetch.
      * ``browser_locale``   - the browser/context locale (e.g. "en-GB").
      * ``browser_timezone`` - the browser/context timezone (e.g. "Europe/Paris").
      * ``region_params_used`` - the URL region params/segments that selected this variant
                               (e.g. {"gl": "us", "hl": "en"} or {"locale_path": "en-us"}).
      * ``variant_mechanism`` - how a region variant was/could be derived for this URL:
                               gl_param | hl_param | locale_path | cctld |
                               country_subdomain | hreflang | none (no mechanism - honest).
      * ``variant_of``       - the sibling URL this record is a regional VARIANT of (set on
                               the secondary variants fetched alongside the canonical one).
      * ``variant_label``    - a short tag for the variant (e.g. "us", "eu", "uk").
    """
    crawl_vantage: str = "eu-datacenter"
    accept_language: Optional[str] = None
    browser_locale: Optional[str] = None
    browser_timezone: Optional[str] = None
    region_params_used: dict = msgspec.field(default_factory=dict)
    variant_mechanism: str = "none"
    variant_of: Optional[str] = None
    variant_label: Optional[str] = None


class Provenance(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Full reproducibility envelope for a record (F34-F37, F59, F61, F62).

    v16 / P1-8 - bounded-but-honest candidate trail (criterion 4)
    ------------------------------------------------------------
    ``candidates_tried`` holds the COMPLETE discovery attempt history (winner +
    every loser). A pathological page can mine thousands of footer anchors, so the
    list carries an EXPLICIT cap (``cap_candidate_trail``) - but truncation is never
    silent: ``candidates_overflow`` records how many candidates were dropped past the
    cap, so a consumer always knows the persisted list is a prefix of N+overflow real
    attempts. ``candidates_overflow == 0`` means the list is complete (the common
    case). This is the "large lists not truncated (explicit cap + overflow count if
    needed)" gate - a count, never a silent drop.
    """
    engine_used: Optional[str] = None        # winning engine (None if no fetch)
    dns_path: Optional[str] = None           # winning attempt's DNS strategy
    resolved_ips: List[str] = msgspec.field(default_factory=list)
    redirect_chain: List[str] = msgspec.field(default_factory=list)
    fallback_transitions: List[FallbackTransition] = msgspec.field(default_factory=list)
    candidates_tried: List[Candidate] = msgspec.field(default_factory=list)
    candidates_overflow: int = 0             # v16/P1-8: # candidates dropped past the cap (0 = complete)
    attempts: List[EngineAttempt] = msgspec.field(default_factory=list)
    stage_log: List[str] = msgspec.field(default_factory=list)  # human-readable trail


# --------------------------------------------------------------------------- #
# Device profile (v15 / P1-3) - the EXACT emulated device for a capture (F67)
# --------------------------------------------------------------------------- #

# Device-profile names - controlled vocabulary (NO site keys; generic device classes).
DEVICE_DESKTOP = "desktop"
DEVICE_MOBILE = "mobile"
DEVICE_NAMES = frozenset({DEVICE_DESKTOP, DEVICE_MOBILE})


class DeviceProfile(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The EXACT emulated device for a capture (v15 / P1-3, F67).

    Recorded on EVERY observation + capture (desktop AND mobile) so the viewport/UA
    actually used is ALWAYS in the record - v1's defect was a desktop-only crawl with no
    recorded viewport, making every observation un-reproducible AND mobile-only third
    parties (F38/F39) invisible. This struct is DATA the capture writes from the
    config-driven profile it LAUNCHED - never a hard-coded per-site value:

      * ``name``                 - desktop | mobile (the device class; generic).
      * ``user_agent``           - the exact navigator.userAgent the context emulated.
      * ``viewport_width`` / ``viewport_height`` - the exact context viewport (CSS px).
      * ``device_scale_factor``  - window.devicePixelRatio the context emulated.
      * ``is_mobile``            - the mobile meta-viewport flag passed to the context.
      * ``has_touch``            - whether touch was emulated (navigator.maxTouchPoints>0).
      * ``locale``               - (v19/P2-3, F71) the FIXED browser locale (e.g. "en-GB") the
                                   context emulated. PASSED to new_context AND recorded, held
                                   constant per profile (not drifting). Default None => v2..v18
                                   profiles (no locale key) still decode.
      * ``timezone``             - (v19/P2-3, F71) the FIXED IANA timezone (e.g. "Europe/Paris")
                                   the context emulated. Same fix/record discipline as locale.

    HONESTY: this records what was LAUNCHED. A mobile capture that FAILS still carries
    name="mobile" (the device is set by the producing code), so a desktop fetch can never
    be mislabeled mobile. v19: the locale+timezone are FIXED constants on the profile (F71) so
    the environment is held constant AND stamped on every record, not drifting per fetch.
    """
    name: str                                 # desktop | mobile
    user_agent: str
    viewport_width: int
    viewport_height: int
    device_scale_factor: float = 1.0
    is_mobile: bool = False
    has_touch: bool = False
    locale: Optional[str] = None              # v19/P2-3 F71: FIXED browser locale (e.g. "en-GB")
    timezone: Optional[str] = None            # v19/P2-3 F71: FIXED IANA timezone (e.g. "Europe/Paris")


# --------------------------------------------------------------------------- #
# Consent capture structs (v3 / P0-2) - two-phase third-party tracking evidence
# --------------------------------------------------------------------------- #

class TPObservation(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One phase's third-party footprint from a real browser session (P0-2).

    A *phase* is a fixed-duration network-quiet settle window: ``pre`` (before the
    consent click) or ``post`` (after click + scroll). The fields are exactly the
    P0-2 criterion-2 list:

      * ``tp_request_hosts`` - DISTINCT third-party request hosts, deduped to
        eTLD+1, where eTLD+1 != the site's eTLD+1. The load-bearing tracking signal.
      * ``tp_cookie_count`` / ``first_party_cookie_count`` - cookies in the browser
        context at the end of the window, split by eTLD+1 vs the site's eTLD+1.
      * ``tp_cookie_hosts`` - the third-party cookie owners (eTLD+1), for evidence.
      * ``image_requests_seen`` - count of image-typed requests in the window;
        PROVES images were NOT blocked (the v1 defect: blocked images killed pixels).
      * ``request_count`` - total requests observed in the window (all types).
      * ``window_s`` - the settle-window duration; equal pre/post is the control
        that makes post>pre attributable to the click, not extra wall-clock.
      * ``phase`` - "pre" | "post" | "noclick_control" | "static" | "interior".

    v9 / P1-2 additions
    -------------------
      * ``source`` - the ACTUAL mechanism that produced THIS observation's host list
        (F16): browser_network (real fired requests), static_html (parsed markup
        references - NOT fired requests, see sensitivity note), or none (no mechanism
        ran). The v1 mislabel is impossible: a static/fallback observation can NEVER
        carry source=browser_network because the source is set BY the producing code.
      * ``page_url`` / ``page_role`` - the page this observation came FROM (interior-page
        provenance, F47). The homepage observation carries page_role="home"; an interior
        observation carries page_role="interior" + the interior page URL.
      * ``static_sensitivity_note`` - set on a static_html observation: a candid statement
        that static parsing sees host REFERENCES in markup, not fired network requests
        (a script that is present but never executes still counts; a request fired only by
        JS at runtime is invisible). This is the honest residual the mandate requires.
    """
    phase: str                                          # pre | post | noclick_control | static | interior
    tp_request_hosts: List[str] = msgspec.field(default_factory=list)  # eTLD+1, deduped
    tp_request_host_count: int = 0
    tp_cookie_count: int = 0
    first_party_cookie_count: int = 0
    tp_cookie_hosts: List[str] = msgspec.field(default_factory=list)   # eTLD+1, deduped
    image_requests_seen: int = 0                        # >0 proves images unblocked
    request_count: int = 0
    window_s: float = 0.0
    # --- v9 / P1-2 source + interior-page provenance ------------------------- #
    source: str = TP_SOURCE_BROWSER                     # F16: browser_network | static_html | none
    page_url: Optional[str] = None                      # F47: which page this came from
    page_role: str = "home"                             # home | interior
    static_sensitivity_note: Optional[str] = None       # F17 honest residual on static obs
    # --- v15 / P1-3 device provenance (F67) ---------------------------------- #
    # The EXACT emulated device that produced THIS observation. Default None so a
    # v2..v14 observation (no key) STILL DECODES under the v15 decoder. Every NEW
    # capture sets it (desktop too), so the viewport/UA is recorded ALWAYS.
    device: Optional[DeviceProfile] = None              # F67: exact device for this observation


class RecipientTag(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Recipient-class tag for ONE observed third-party host (v9 / P1-2 F48).

    METADATA only - nothing is dropped. Every observed TP host (union across all
    phases + interior pages + static) gets exactly one tag from generic signals:

      * ``recipient_class`` - data_recipient | infrastructure | cmp | dual | unknown.
      * ``reason``          - the human-readable signal trail (what fired the class).
      * ``via_categories``  - the tracker categories that drove a data_recipient/dual.
      * ``is_cmp`` / ``is_infrastructure`` - the two boolean sub-signals (audit).
      * ``seen_request`` / ``seen_cookie`` - whether the host was seen as a request host
        and/or a cookie owner (a cookie-setting host is a stronger recipient signal).
    """
    tp_host: str                                        # the eTLD+1
    recipient_class: str = RECIPIENT_UNKNOWN
    reason: Optional[str] = None
    via_categories: List[str] = msgspec.field(default_factory=list)
    is_cmp: bool = False
    is_infrastructure: bool = False
    seen_request: bool = False
    seen_cookie: bool = False


# --------------------------------------------------------------------------- #
# Multi-load TP union + per-load provenance (v19 / P2-3 F60)
# --------------------------------------------------------------------------- #

class LoadProvenance(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One LOAD's contribution to the multi-load TP union (v19 / P2-3 F60).

    A capture session does MULTIPLE loads (home pre, home post, each interior page, the
    mobile device's loads). Each is one LoadProvenance so the union records WHICH load saw
    each TP. ``load_id`` is the stable "<device>/<page_role>/<phase>[:<tag>]" identifier
    (e.g. "desktop/home/post", "mobile/interior/article"). ``tp_host_count`` is this load's
    own TP count, so "union > any single load" is recomputable directly from these rows.
    """
    load_id: str
    device: str = DEVICE_DESKTOP                       # desktop | mobile
    page_role: str = "home"                            # home | interior | static
    phase: str = "pre"                                 # pre | post | interior | static | ...
    source: str = TP_SOURCE_BROWSER                    # F16 producing mechanism
    tp_host_count: int = 0
    tp_request_hosts: List[str] = msgspec.field(default_factory=list)


class MultiLoadUnion(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The multi-load THIRD-PARTY UNION across a site's loads (v19 / P2-3 criterion 1, F60).

    v1 reported a SINGLE load's TP set (unstable: a tracker firing on one load but not
    another was randomly present/absent). v2 reports the UNION across the loads the verified
    substrate already does (P0-2 pre/post + P1-2 interior + P1-3 mobile), and retains WHICH
    load saw each TP:

      * ``union_hosts``       - the REPORTED site-level TP set: the union of every load's TP
                               request hosts (eTLD+1). This is the F60 fix - a tracker seen on
                               ANY load is captured.
      * ``union_count``       - len(union_hosts).
      * ``host_provenance``   - host -> [load_id,...]: which load(s) saw each TP (the per-load
                               provenance the criterion mandates).
      * ``per_load``          - one LoadProvenance per load (id/device/role/phase/count/hosts).
      * ``cookie_union_hosts`` - the union of third-party COOKIE owners across loads.
      * ``max_single_load``   - the largest single-load TP count (the floor the union beats).
      * ``max_single_load_id`` - which load was the maximal single load.
      * ``union_gain``        - union_count - max_single_load (>=0): TP hosts the union adds
                               beyond the best single load (the F60 payload; >0 proves the
                               union captured a tracker no single load alone did).
      * ``devices``           - the device profiles that contributed loads (desktop[/mobile]).
    """
    union_hosts: List[str] = msgspec.field(default_factory=list)
    union_count: int = 0
    host_provenance: dict = msgspec.field(default_factory=dict)   # host -> [load_id,...]
    per_load: List[LoadProvenance] = msgspec.field(default_factory=list)
    cookie_union_hosts: List[str] = msgspec.field(default_factory=list)
    cookie_host_provenance: dict = msgspec.field(default_factory=dict)
    max_single_load: int = 0
    max_single_load_id: Optional[str] = None
    union_gain: int = 0
    n_loads: int = 0
    devices: List[str] = msgspec.field(default_factory=list)


# --------------------------------------------------------------------------- #
# Deterministic decode + scheme-downgrade provenance (v19 / P2-3 F14/F71)
# --------------------------------------------------------------------------- #

class DecodeProvenance(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The deterministic charset-resolution record for a decoded document (v19 / P2-3 F14/F71).

    v1 decoded bytes->text inconsistently (no fixed order, never recorded), so two runs of the
    SAME bytes could land on different text. v2 resolves the charset in a FIXED order and RECORDS
    the decision so it is reproducible + auditable (computed by ``scraper_v2.decode.decode_bytes``):

      * ``charset``          - the encoding actually used (normalized label).
      * ``charset_source``   - which step won: declared | bom | meta | heuristic | utf-8-default |
                              fallback (the FIXED resolution order).
      * ``declared_charset`` - the HTTP Content-Type charset the server sent (echoed; may be None).
      * ``candidates``       - every (source, charset) considered, IN ORDER (the audit trail).
      * ``resolution_order`` - the canonical fixed order (declared->bom->meta->heuristic->utf8->fallback).
      * ``had_replacement``  - did the winning decode need replacement chars (an honest "imperfect").
      * ``n_bytes``          - length of the decoded input.
    """
    charset: str
    charset_source: str
    declared_charset: Optional[str] = None
    candidates: List[List[str]] = msgspec.field(default_factory=list)  # [[source, charset], ...]
    resolution_order: List[str] = msgspec.field(default_factory=list)
    had_replacement: bool = False
    n_bytes: int = 0


class SchemeTransition(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One scheme-change hop in a fetch's redirect chain (v19 / P2-3 F14).

    Records a hop where the URL scheme CHANGED (https<->http). ``downgrade`` is True for the
    F14 defect: an https->http DOWNGRADE (a "secure" fetch silently finishing over plaintext).
    Every scheme-change hop is recorded so the chain is auditable; a same-scheme hop is not a
    transition (not recorded).
    """
    from_scheme: str
    to_scheme: str
    from_url: Optional[str] = None
    to_url: Optional[str] = None
    downgrade: bool = False


class ConsentEvidence(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """What CMP we saw and whether we clicked accept (P0-2 criterion 1f).

    ``cmp_vendor`` is the detected consent-manager (onetrust/cookiebot/didomi/
    quantcast/trustarc/usercentrics/cookieyes/tcf/generic) or None if no banner.
    ``selector_clicked`` is the exact selector or text-match used; ``click_ok`` is
    whether the accept click fired; ``dom_evidence`` is a human-readable trail.
    ``cmp_detected`` is True whenever a banner/container or TCF API was found, even
    if the click failed - so "detected but not clicked" is distinguishable from
    "no CMP at all" (the two non-improving dissection classes).
    """
    cmp_detected: bool = False
    cmp_vendor: Optional[str] = None
    selector_clicked: Optional[str] = None
    click_ok: bool = False
    tcf_present: bool = False
    dom_evidence: Optional[str] = None
    banner_container_id: Optional[str] = None


class ConsentCapture(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The per-site two-phase consent-capture record (P0-2 criterion 1/2/4).

    Holds BOTH phases separately (criterion 1f), the consent evidence, and the
    methodology fields that defend against the "post>pre is a caching/timing
    artifact" attack (criterion 4): equal settle windows (``settle_window_s``
    applied pre AND post) and an optional ``noclick_control`` phase from a SEPARATE
    no-click load of the same site (the delta must require the click).
    """
    captured: bool = False                              # did the browser session run?
    engine: str = "patchright-chromium-doh"             # capture engine identity
    site_etld1: Optional[str] = None
    final_url: Optional[str] = None
    http_status: Optional[int] = None
    settle_window_s: float = 0.0                         # equal pre/post settle (control)

    pre: Optional[TPObservation] = None                 # PRE-consent phase
    post: Optional[TPObservation] = None                # POST-consent phase
    noclick_control: Optional[TPObservation] = None     # separate no-click load (criterion 4)

    consent: ConsentEvidence = msgspec.field(default_factory=ConsentEvidence)

    # --- derived verdicts (computed by capture.py; persisted for auditors) ---- #
    superset_holds: bool = False        # post tp-hosts ⊇ pre tp-hosts (when clicked)
    strictly_larger: bool = False       # post tp-activity STRICTLY > pre
    delta_tp_hosts: List[str] = msgspec.field(default_factory=list)  # post - pre (eTLD+1)
    verdict_class: Optional[str] = None  # improved | no_cmp | consent_wall | tracker_free | click_failed | error
    elapsed_s: Optional[float] = None
    error: Optional[str] = None
    stage_log: List[str] = msgspec.field(default_factory=list)

    # --- v9 / P1-2: source + interior crawl + static + recipient_class ------- #
    # Default values keep v2..v8 records decodable under the v9 decoder (back-compat).
    #   * ``source`` - the homepage observation's producing mechanism (F16). On a
    #     browser-captured site = browser_network; on a curl/fallback-only path the
    #     capture caller substitutes a static observation and sets source=static_html.
    #     The v1 mislabel is structurally impossible - the field is set BY the producer.
    #   * ``static`` - the static_html TPObservation (F17), present when browser capture
    #     was unavailable OR as a corroborating extra observation; carries the
    #     sensitivity note (references, not fired requests).
    #   * ``interior_pages`` - per-interior-page TPObservations (F47), each with page_url
    #     + page_role="interior". The interior crawl unions these into the host total.
    #   * ``union_tp_hosts`` - the UNION of TP hosts across home(pre/post) + interior +
    #     static, deduped to eTLD+1. The honest site-level TP footprint (v1 was homepage
    #     post-only). ``added_tp_hosts_interior`` = hosts contributed ONLY by interior
    #     pages (the F47 added-TP demonstration).
    #   * ``recipient_tags`` - one RecipientTag per union host (F48 METADATA; nothing
    #     dropped). ``data_recipient_host_count`` is the count of genuine recipients.
    source: str = TP_SOURCE_BROWSER
    static: Optional[TPObservation] = None
    interior_pages: List[TPObservation] = msgspec.field(default_factory=list)
    union_tp_hosts: List[str] = msgspec.field(default_factory=list)       # all phases+pages
    added_tp_hosts_interior: List[str] = msgspec.field(default_factory=list)  # interior-only
    recipient_tags: List[RecipientTag] = msgspec.field(default_factory=list)
    data_recipient_host_count: int = 0
    interior_pages_crawled: int = 0

    # --- v15 / P1-3 device provenance (F38/F39 mobile + F67) ----------------- #
    # The EXACT emulated device for the WHOLE capture session. ``device_profile_name``
    # mirrors device.name for cheap filtering/aggregation. Defaults None so a v2..v14
    # record (no key) STILL DECODES. Set BY the producing code from the launched profile,
    # so a desktop fetch can never be mislabeled mobile (honest-residual mandate).
    device: Optional[DeviceProfile] = None
    device_profile_name: Optional[str] = None           # desktop | mobile (cheap filter)

    # --- multi-load TP union + per-load provenance (v19 / P2-3 F60) ---------- #
    # The UNION of TP request hosts across THIS capture's loads (home pre/post + interior +
    # static), with WHICH load saw each TP. v1's single-load TP set was unstable; this is the
    # F60 fix. ``union_tp_hosts`` above is the within-session host union (kept for back-compat);
    # ``multi_load_union`` adds the per-LOAD provenance + the union-vs-single-load gain. When a
    # site is captured on BOTH desktop AND mobile (P1-3), the cross-device union is computed by
    # ``tpunion.union_across_captures`` and stamped on a combined record by the caller. Default
    # None keeps v2..v18 records decodable under the v19 decoder (back-compat gate).
    multi_load_union: Optional[MultiLoadUnion] = None


# --------------------------------------------------------------------------- #
# Stub-suspect vendor render-escalation provenance (v10 / P1-9 F21)
# --------------------------------------------------------------------------- #

class ExpansionAction(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One GENERIC DOM-expansion action taken during a render escalation (F21 c.2).

    The expansion is heuristic, NOT site-keyed: each kind is a generic DOM SHAPE
    (aria-expanded=false toggles, <details> opened, show-more/read-more buttons clicked,
    collapsed/accordion class containers expanded). ``count`` is how many matched; a sample
    of the matched labels/selectors is kept for evidence. Recorded even when count==0 so the
    "we looked for this shape and found none" is auditable.
    """
    kind: str                                  # aria_expanded | details_summary | show_more | accordion_class | tab_panel
    count: int = 0                             # how many elements of this shape were acted on
    sample: List[str] = msgspec.field(default_factory=list)   # up to N matched labels/selectors


class EscalationProvenance(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The FULL provenance of a stub-suspect vendor render escalation (v10 / P1-9 F21).

    Recorded on a DocumentRecord whose ORIGINAL (curl-only / chain) fetch looked stub-
    suspect (short text vs expectation, accordion/collapsed DOM markers, a doc_verdict of
    stub_error / low confidence). Carries the WHOLE before/after story so the uplift is
    auditable AND a no-change case is honest:

      * ``triggered`` / ``trigger_reasons`` - did escalation run, and WHY (the stub-suspect
        signals that fired: short_text / stub_verdict / low_confidence / collapsed_dom).
      * ``before_text_len`` / ``before_word_count`` / ``before_doc_class`` /
        ``before_confidence`` - the ORIGINAL (pre-escalation) measurements.
      * ``after_text_len`` / ``after_word_count`` / ``after_doc_class`` /
        ``after_confidence`` - the RENDERED-AND-EXPANDED measurements. Populated ONLY from
        the genuinely-rendered text; on render failure they stay equal to ``before_*``
        (NO fabricated length).
      * ``expansion_actions`` - the GENERIC expansion actions taken (one ExpansionAction per
        shape) + ``total_expansions``. Evidence for criterion 2.
      * ``consent_clicked`` / ``consent_vendor`` - the consent click outcome during render.
      * ``engine_used`` - the render engine (dynamic browser); ``render_elapsed_s``.
      * ``outcome`` - ESC_EXPANDED | ESC_NO_CHANGE | ESC_RENDER_FAILED | ESC_NOT_TRIGGERED.
      * ``uplift_chars`` / ``uplift_words`` - after - before (>=0; 0 on no_change/failure).
      * ``adopted`` - did the pipeline ADOPT the rendered text as the document's text? Only
        when the render strictly improved AND the rendered verdict is at least as good.
      * ``stage_log`` - human-readable trail.
    """
    triggered: bool = False
    trigger_reasons: List[str] = msgspec.field(default_factory=list)
    # --- BEFORE (original curl-only / chain fetch) -------------------------- #
    before_text_len: int = 0
    before_word_count: int = 0
    before_doc_class: Optional[str] = None
    before_confidence: Optional[float] = None
    # --- AFTER (rendered + expanded) - only from genuinely-rendered text ----- #
    after_text_len: int = 0
    after_word_count: int = 0
    after_doc_class: Optional[str] = None
    after_confidence: Optional[float] = None
    # --- expansion evidence (criterion 2) ----------------------------------- #
    expansion_actions: List[ExpansionAction] = msgspec.field(default_factory=list)
    total_expansions: int = 0
    # --- consent + engine provenance ---------------------------------------- #
    consent_clicked: bool = False
    consent_vendor: Optional[str] = None
    engine_used: Optional[str] = None
    render_elapsed_s: Optional[float] = None
    # --- honest outcome ----------------------------------------------------- #
    outcome: str = ESC_NOT_TRIGGERED
    uplift_chars: int = 0
    uplift_words: int = 0
    adopted: bool = False
    error: Optional[str] = None
    stage_log: List[str] = msgspec.field(default_factory=list)


# --------------------------------------------------------------------------- #
# Document record (one fetched document; home page now, policy/PDF later)
# --------------------------------------------------------------------------- #

class DocumentRecord(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """A single fetched document and everything proving how it was obtained.

    The home page is captured as a DocumentRecord today; the policy / CCPA /
    cookie / PDF documents of later requirements are *additional* DocumentRecords
    attached to the same SiteRecord - multi-doc (F11/F42) plugs in with no schema
    rewrite.
    """
    role: str                                # home | policy | cookie | ccpa | children | pdf
    url_requested: str
    url_final: Optional[str] = None
    status: str = STATUS_FAILED              # per-doc status (see STATUS_* consts)
    http_status: Optional[int] = None

    # --- content + integrity (F32/F33/F63/F66) ------------------------------ #
    doc_type: Optional[str] = None           # html | pdf | redirect | error  (F25-F28)
    content_type: Optional[str] = None
    raw_bytes: Optional[int] = None
    raw_text_len: Optional[int] = None
    raw_sha256: Optional[str] = None         # sha256 of RAW fetched bytes  (F32/F33)
    cleaned_text_len: Optional[int] = None
    cleaned_sha256: Optional[str] = None     # sha256 of CLEANED text; null until cleaner lands
    cleaning_applied: bool = False           # v5/P0-3: did the cleaner change anything?

    # --- the F15 wall split, surfaced at the document level ----------------- #
    wall_detected: bool = False
    wall_vendor: Optional[str] = None
    wall_blocking: bool = False

    fetch_evidence: Optional[FetchEvidence] = None
    provenance: Provenance = msgspec.field(default_factory=Provenance)
    failure_class: Optional[str] = None
    error: Optional[str] = None

    # --- document-type verdict (v4 / P0-4) ---------------------------------- #
    # Default None => a v2/v3 record with no doc_verdict key STILL decodes under the
    # v4 decoder (back-compat gate). Recorded on every captured document; NEVER used
    # to discard here (rejection routing is later scope - measure, do not drop).
    doc_verdict: Optional[DocVerdict] = None

    # --- jurisdiction scopes + crawl context (v7 / P0-7) -------------------- #
    # Default None => a v2..v6 record (no jurisdiction_scope / crawl_context key) STILL
    # decodes under the v7 decoder (back-compat gate). jurisdiction_scope carries the
    # CONTENT+STRUCTURE-detected regulatory scopes (multi-scope is common); crawl_context
    # carries the per-fetch vantage envelope + region-variant provenance (F25/F27).
    jurisdiction_scope: Optional[JurisdictionScope] = None
    crawl_context: Optional[CrawlContext] = None

    # --- content-addressed archive pointer (v8 / P0-9 criterion 1) ---------- #
    # archive_ref is the sha256 of the RAW fetched bytes (== raw_sha256); the bytes are
    # persisted at archive/<aa>/<bb>/<sha256>[.gz] so cleaned_text is RE-DERIVABLE and any
    # auditor can verify-on-read. archive_encoding is identity|gzip; archive_stored is False
    # when archiving was disabled / cap-reached / the body was empty. Default None/False =>
    # v2..v7 records still decode (back-compat gate).
    archive_ref: Optional[str] = None
    archive_encoding: Optional[str] = None   # identity | gzip
    archive_stored: bool = False

    # --- stub-suspect render-escalation provenance (v10 / P1-9 F21) --------- #
    # Present ONLY on a document whose original fetch was stub-suspect and was escalated to
    # a full JS render + consent click + generic expansion. Carries the before/after lengths,
    # the generic expansion actions, and the HONEST outcome (a no-change render reports
    # after==before, never a fabricated length). Default None => a v2..v9 record (no
    # escalation key) STILL decodes under the v10 decoder (back-compat gate). When a doc was
    # escalated, the cleaned_text fields reflect the ADOPTED text (rendered when it strictly
    # improved, original otherwise) - escalation.adopted records which was kept.
    escalation: Optional[EscalationProvenance] = None

    # --- language detection + word_count + single-point filter (v12 / P1-4) ---- #
    # Run on the SAME cleaned text downstream consumes (the ADOPTED text after any P1-9
    # escalation). EVERY captured document carries these - home/policy/companion AND
    # vendor/TP docs alike (the F19 parity fix: v1's TP cache had no language field, so
    # non-English vendor policies leaked into the English-only research). Defaults keep
    # v2..v11 records decodable under the v12 decoder (back-compat gate).
    #   * ``language``            - langid code (en/de/fr/.../ja/...) or "unknown"
    #     (short/empty/ambiguous -> unknown; NEVER a fabricated confident tag).
    #   * ``language_confidence`` - langid confidence 0..1 (0.0 on unknown).
    #   * ``language_method``     - which signal decided (script|stopword|...|short).
    #   * ``word_count``          - first-class token count of the cleaned text (criterion 2).
    #   * ``language_filtered``   - the SINGLE-POINT, config-driven FILTER MARKING (F23/F46):
    #     True iff this document's language is NOT in the run's research_languages set.
    #     METADATA ONLY - the document is NEVER dropped; the marking is applied identically
    #     on FP, companion AND vendor paths (apply_language_filter, one code path).
    #   * ``language_filter_reason`` - the human-readable filter adjudication.
    language: str = "unknown"
    language_confidence: float = 0.0
    language_method: Optional[str] = None
    word_count: Optional[int] = None
    language_filtered: bool = False
    language_filter_reason: Optional[str] = None

    # --- web-archive source class (v13 / P1-10 F22) ------------------------- #
    # The SOURCE CLASS of this document. ``source_type`` is "web_archive" for any document
    # whose URL or redirect chain touched a canonical web-archive SERVICE (wayback /
    # archive.today / google-cache / memento) in a snapshot shape; else "direct". A web-
    # archive snapshot is NEVER stored as direct (F22 impossible by construction). The
    # snapshot_date is PARSED from the archive URL's timestamp (None, not a guess, when the
    # timestamp is absent/unparseable). archive_service names the service; archive_original_url
    # is the URL the snapshot is OF. archive_candidate flags a DISCOVERY candidate pointing at
    # an archive (criterion 2: flagged, never silently attached as current). Defaults keep
    # v2..v12 records decodable under the v13 decoder (source_type defaults to "direct").
    source_type: str = "direct"               # direct | web_archive (criterion 1)
    snapshot_date: Optional[str] = None       # ISO snapshot date parsed from the archive URL
    archive_service: Optional[str] = None     # wayback | archive_today | google_cache | memento
    archive_original_url: Optional[str] = None  # the URL the snapshot is OF
    archive_candidate: bool = False           # a discovery candidate that points at an archive

    # --- policy_url provenance: HOW the doc was obtained (v17 / P1-6 F37) ---- #
    # A DETERMINISTIC PROJECTION of role + source_type set BY the producing code via
    # ``derive_how_obtained`` (no new data, no site keys): direct_discovery | companion |
    # vendor_lookup | archive | override | unknown. Every captured document carries one so
    # the F37 completeness audit reads ONE field across ALL roles. Default None keeps
    # v2..v16 records decodable under the v17 decoder (back-compat gate).
    how_obtained: Optional[str] = None

    # --- deterministic decode + scheme-downgrade provenance (v19 / P2-3 F14/F71) ---- #
    # decode_provenance records HOW the bytes were decoded to text (the FIXED charset order
    # declared->bom->meta->heuristic->utf-8->fallback, which step won, the candidates tried),
    # so two runs of the same bytes decode identically + auditably. scheme_downgraded flags an
    # https->http DOWNGRADE in the redirect chain (F14: a "secure" fetch silently finishing over
    # plaintext) - FLAGGED, not silently followed; scheme_transitions records every scheme-change
    # hop. Defaults (None / False / [] / None) keep v2..v18 records decodable under the v19 decoder.
    decode_provenance: Optional[DecodeProvenance] = None
    scheme_downgraded: bool = False                      # F14: any https->http hop in the chain
    scheme_transitions: List[SchemeTransition] = msgspec.field(default_factory=list)
    initial_scheme: Optional[str] = None                 # the request URL's scheme
    final_scheme: Optional[str] = None                   # the final URL's scheme

    # --- privacy-portion segmentation of giant legal hubs (v20 / P2-4 F57) ---- #
    # When a captured document is a CONCATENATED legal hub (terms + privacy + cookie
    # + EULA + ... up to a 685k-word doc), ``segment_info`` records the PRIVACY PORTION
    # isolated via generic structure + the P0-4 privacy markers, with its char offsets
    # in the ORIGINAL text. The cleaned_text/cleaned_sha256/word_count + doc_verdict on
    # THIS record reflect the SEGMENT (the privacy text downstream consumes); the FULL
    # raw is NEVER lost - raw_sha256/raw_bytes + the content-addressed archive store the
    # whole original, and segment_info.char_start/char_end + original_chars let any
    # auditor recover it. A PURE privacy policy passes WHOLE (segmented=False, the
    # segment IS the whole doc); an oversize doc whose privacy section cannot be isolated
    # is kept whole and flagged oversize_unsegmented (NEVER truncated). Default None keeps
    # v2..v19 records decodable under the v20 decoder (back-compat gate).
    segment_info: Optional[SegmentInfo] = None


# --------------------------------------------------------------------------- #
# Third-party (vendor) record (v6 / P0-1) - one per observed third-party domain.
# Carries the OBSERVED tracking evidence + the evidence-based VendorMapping + (when
# fetched) the vendor policy DocumentRecord. This is the home of THE #1 research-defect
# fix: the vendor policy is mapped to the policy that GOVERNS THE SERVICE, flagged
# parent_corporate when only the corporate doc exists, and HARD-REJECTED when the
# candidate policy's controller cannot govern the tp domain.
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# Vendor-coverage-floor structs (v11 / P1-5).
# --------------------------------------------------------------------------- #

class VendorLookupCandidate(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One URL tried during live own-domain vendor-policy lookup (F59 trail)."""
    url: str
    source: str = "common_path"              # common_path | footer | homepage
    fetched: bool = False
    http_status: Optional[int] = None
    final_url: Optional[str] = None
    doc_class: Optional[str] = None
    is_privacy_policy: Optional[bool] = None
    aligned: Optional[bool] = None           # entity-aligned to the tp_domain?
    selected: bool = False                   # accepted as the mapping?
    rejection_reason: Optional[str] = None
    note: Optional[str] = None


class VendorLookupTrail(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The live-lookup result for a previously-UNMAPPED tp_domain (v11 / P1-5 F18).

      * ``outcome``        - the honest census class: mapped_validated | no_policy_found |
                             validation_failed | unreachable | infrastructure_non_recipient.
      * ``policy_url``     - the validated, entity-aligned policy (None unless mapped).
      * ``candidates``     - every URL tried with its verdict + reject reason (F59).
      * ``mapping_signals`` - the vendormap evidence trail for the accepted mapping.
    """
    outcome: str
    policy_url: Optional[str] = None
    governs_service: Optional[str] = None
    service_specific: bool = False
    confidence: float = 0.0
    n_fetches: int = 0
    elapsed_s: float = 0.0
    candidates: List[VendorLookupCandidate] = msgspec.field(default_factory=list)
    mapping_signals: List[str] = msgspec.field(default_factory=list)
    note: Optional[str] = None


class IndexProvenanceRecord(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Tracker Radar / TrackerDB index provenance carried in every run (v11 / P1-5 F52).

    Records the OLD provenance (the index file + the F52 absence of any embedded version)
    AND the NEW provenance (the current upstream commit/date) when the refresh reached the
    source. The refresh is evidence: refresh_status records whether it succeeded.
    """
    name: str
    path: str
    exists: bool
    size_bytes: Optional[int] = None
    n_entries: Optional[int] = None
    file_mtime_iso: Optional[str] = None
    embedded_version: Optional[dict] = None       # F52: usually None (the defect)
    upstream_source: Optional[str] = None         # e.g. duckduckgo/tracker-radar
    upstream_commit: Optional[str] = None         # CURRENT upstream commit (refresh)
    upstream_committed_at: Optional[str] = None
    refresh_status: str = "not_attempted"         # not_attempted | refreshed | unreachable
    f52_note: Optional[str] = None


class ThirdPartyRecord(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """One observed third-party domain on a site + its vendor-policy mapping (P0-1).

      * ``tp_domain``      - the third-party eTLD+1 observed on the site.
      * ``observed_entity`` - the crawl's tracker-attributed owner (Tracker Radar). This
                             is OBSERVED evidence about ownership (the same fact a human
                             reads off the tracker DB); it feeds entity-ALIGNMENT, never
                             a policy-URL lookup.
      * ``categories`` / ``prevalence`` - observed tracking metadata.
      * ``mapping``        - the VendorMapping (governs_service, service_specific,
                             confidence, rejection_reason, signals). ALWAYS present so a
                             flagged parent_corporate AND a rejected mapping are both
                             persisted with provenance (criterion 5).
      * ``policy_document`` - the fetched vendor policy DocumentRecord (via the shared
                             fetch_document unit, PDF inherited), with its doc_verdict -
                             present ONLY when a policy was admissibly mapped + fetched.
                             A rejected / unknown mapping carries no policy_document.
    """
    tp_domain: str
    observed_entity: Optional[str] = None
    categories: List[str] = msgspec.field(default_factory=list)
    prevalence: Optional[float] = None
    mapping: VendorMapping
    policy_document: Optional["DocumentRecord"] = None

    # --- jurisdiction_mismatch flag (v7 / P0-7 criterion 4) ----------------- #
    # The CONSERVATIVE site-doc/vendor-doc scope-pair flag: True ONLY when the site's
    # jurisdiction scopes and this vendor policy's scopes are DISJOINT (eu-only site vs
    # us-only vendor = the F25 case). Overlapping or global scopes never mismatch; a side
    # with unknown/empty scopes never fires. mismatch_reason carries the human-readable
    # adjudication. Both default to a no-mismatch state so v2..v6 records still decode.
    jurisdiction_mismatch: bool = False
    mismatch_reason: Optional[str] = None
    site_scopes: List[str] = msgspec.field(default_factory=list)   # the site doc's scopes (for audit)
    vendor_scopes: List[str] = msgspec.field(default_factory=list)  # this vendor doc's scopes

    # --- temporal-alignment flag (v8 / P0-9 criterion 4) -------------------- #
    # CONSERVATIVE: temporal_mismatch is True ONLY when BOTH the site doc and this vendor
    # doc carry effective-date EVIDENCE and the two dates diverge beyond the config
    # threshold (default >365 days). A side with no date never fires (no fabrication).
    # site_effective_date / vendor_effective_date record the two dates compared; the
    # reason carries the day-delta adjudication. Defaults => v2..v7 records still decode.
    temporal_mismatch: bool = False
    temporal_mismatch_reason: Optional[str] = None
    site_effective_date: Optional[str] = None     # the site doc's effective date (ISO)
    vendor_effective_date: Optional[str] = None    # this vendor doc's effective date (ISO)

    # --- vendor-coverage floor (v11 / P1-5) --------------------------------- #
    # mapping_status: revalidation verdict for an EXISTING mapping (live_valid | dead |
    # redirected_revalidated | redirected_invalid | unreachable | unmapped). lookup: the
    # live-lookup trail for a previously-UNMAPPED domain (F18). Both default to no-op
    # (None) so v2..v10 records still decode under the v11 decoder (back-compat gate).
    mapping_status: Optional[str] = None
    lookup: Optional[VendorLookupTrail] = None


# --------------------------------------------------------------------------- #
# Top-level site record (the unit the pipeline emits, one per site)
# --------------------------------------------------------------------------- #

class SiteRecord(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The versioned unit of output: one site, one record.

    Required (no default): the identity + version fields. Everything else has a
    default so the schema is forward-compatible - later requirements add fields
    with defaults and old records still decode.
    """
    schema_version: int                      # = SCHEMA_VERSION (F34-F37)
    site: str                                # the input domain (e.g. "fox.com")
    run_id: str                              # ties record to run_manifest.json (F61/F62)

    # --- classification / vantage (F25-F28) --------------------------------- #
    crawl_vantage: str = "eu-datacenter"   # WHERE we crawled from
    jurisdiction: Optional[str] = None        # best-effort jurisdiction hint (TLD/redirect)
    stratum: Optional[str] = None             # demo/test stratum or tags (provenance of the input)
    category: Optional[str] = None            # v1 category if known (informational)

    # --- first-party entity carried through the manifest boundary (v14 / P1-7) -- #
    # F29: v1 DROPPED site_first_party_entity at the manifest boundary (computed upstream,
    # never emitted). v2 makes it FIRST-CLASS so pair-construction can match a first-party
    # self-reference ("Sedo collects ...") to the first party. The *_canonical field is the
    # entitynorm canonical form (F30) so the SAME first party spelled different ways
    # aggregates as one entity. Both default None => v2..v13 records still decode.
    site_first_party_entity: Optional[str] = None
    site_first_party_entity_canonical: Optional[str] = None

    # --- crawl-context envelope (v7 / P0-7 criterion 2) --------------------- #
    # The site-level default crawl vantage (Accept-Language sent, browser locale/timezone,
    # the single physical egress). Per-document crawl_context carries the variant-specific
    # detail; this is the site-wide default. Default None => v2..v6 records still decode.
    crawl_context: Optional[CrawlContext] = None

    # --- lifecycle ---------------------------------------------------------- #
    status: str = STATUS_FAILED               # site-level outcome (STATUS_* consts)
    quarantined: bool = False                 # short-circuited via quarantine.json?
    quarantine_reason: Optional[str] = None
    failure_class: Optional[str] = None

    # --- timing ------------------------------------------------------------- #
    started_ts: Optional[str] = None
    finished_ts: Optional[str] = None
    elapsed_s: Optional[float] = None

    # --- DNS pre-flight (matrix PRE-FLIGHT) --------------------------------- #
    resolved: bool = False
    resolved_ips: List[str] = msgspec.field(default_factory=list)

    # --- documents (home now; policy/pdf/multi-doc later) ------------------- #
    documents: List[DocumentRecord] = msgspec.field(default_factory=list)

    # --- consent two-phase capture (v3 / P0-2) ------------------------------ #
    # Default None => a v2 (FND-2) record with no consent_capture key STILL decodes
    # under the v3 decoder (the missing key takes this default). Back-compat gate.
    consent_capture: Optional[ConsentCapture] = None

    # --- third-party vendor-policy mappings (v6 / P0-1) --------------------- #
    # Default [] => a v2..v5 record with no third_parties key STILL decodes under the v6
    # decoder (the missing key takes this default). Back-compat gate, same rule as every
    # prior bump (ADD an optional field, never rename/retype). Each entry carries the
    # evidence-based VendorMapping; flagged parent_corporate AND rejected mappings are
    # persisted here with their signals (criterion 5).
    third_parties: List[ThirdPartyRecord] = msgspec.field(default_factory=list)

    # --- tracker-index provenance carried in every run (v11 / P1-5 F52) ----- #
    # The Tracker Radar / TrackerDB index provenance used for this run (old + refreshed).
    # Default [] => v2..v10 records still decode under the v11 decoder (back-compat gate).
    index_provenance: List[IndexProvenanceRecord] = msgspec.field(default_factory=list)

    # --- robust first-party policy DISCOVERY outcome (v18 / P2-1, F43-F69) --- #
    # v1 had 861 discovery_failures (home loaded fine, policy never found). P2-1 BUILDS
    # the first-party primary-policy discovery (footer SHAPES + JS await/scroll +
    # multilingual/non-Latin paths + best-of-N + docvalidate). This flag records whether
    # THIS site's primary policy was discovered+validated by the pipeline itself (True),
    # honestly not-found (False), or discovery was not run (None - operator override or
    # disabled). The full per-candidate trail lives in the policy/home doc's
    # provenance.candidates_tried (P1-8). Default None => v2..v17 records still decode.
    policy_discovered: Optional[bool] = None

    # --- shard/worker bookkeeping ------------------------------------------- #
    shard: Optional[int] = None
    node: Optional[str] = None
    slurm_job: Optional[str] = None


# --------------------------------------------------------------------------- #
# Encode / decode helpers - the schema gate
# --------------------------------------------------------------------------- #

_ENCODER = msgspec.json.Encoder()
_SITE_DECODER = msgspec.json.Decoder(SiteRecord)


def encode_record(rec: SiteRecord) -> bytes:
    """Serialise a SiteRecord to a single JSON line (no trailing newline)."""
    return _ENCODER.encode(rec)


def decode_record(data: bytes | str) -> SiteRecord:
    """Decode + VALIDATE one JSON line into a SiteRecord.

    Raises ``msgspec.ValidationError`` (or DecodeError) on any drift - unknown
    field, wrong type, missing required field. This IS the schema gate the
    acceptance criteria check.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _SITE_DECODER.decode(data)


def validate_record(rec: SiteRecord) -> SiteRecord:
    """Round-trip a record through encode+decode to prove it validates.

    Returns the decoded record (must equal the input). Used by the pipeline as a
    self-check before writing, and by the pytest round-trip test.
    """
    return decode_record(encode_record(rec))


def require_version(rec: SiteRecord, *allowed: int) -> SiteRecord:
    """Explicit version gate: raise if ``rec.schema_version`` is not in ``allowed``.

    ``decode_record`` is a strict STRUCT decode (it validates shape, not version
    value), so by design it decodes BOTH v2 (FND-2) and v3 (P0-2) records. Use
    this helper where a caller needs to assert a specific version - e.g. the P0-2
    pipeline asserts it emits v3, while the regression test asserts old demo
    records are still decodable as v2 OR v3.
    """
    allowed = allowed or (SCHEMA_VERSION,)
    if rec.schema_version not in allowed:
        raise ValueError(
            f"schema_version {rec.schema_version} not in allowed {allowed}")
    return rec


def utc_now_iso() -> str:
    """ISO-8601 UTC timestamp with offset (matches FND-1 results.jsonl ts shape)."""
    return _dt.datetime.now(_dt.timezone.utc).isoformat()
