"""
scraper_v2.docdates - effective-date extraction for privacy policies (P0-9 / F63/F66).

v1 extracted NO structured effective date from any policy, so the research compared
documents whose real-world versions were years apart without knowing it. This module
fills ``FetchEvidence.effective_date``: given a document's CLEANED text (+ an optional
language hint), it returns the document's authoritative date as ISO-8601 with the KIND
of date (effective vs last_updated vs revised) and the evidence that justifies it.

CONTRACT (criterion 2)
----------------------
``extract_effective_date(cleaned_text, language_hint=None) -> dict`` with keys:
    effective_date    : "YYYY-MM-DD" | "YYYY-MM" | "YYYY" | None
    date_kind         : "effective" | "last_updated" | "revised" | "unknown"
    confidence        : float 0..1
    evidence_snippet  : str | None       (the text the date was read from)
    ambiguous         : bool             (day/month order could not be resolved)
    signals           : list[str]        (audit trail: anchors hit, all candidates)
    all_candidates    : list[dict]       (every anchored date found, for auditors)

DESIGN (per DESIGN GUIDANCE)
----------------------------
1. ANCHOR-FIRST. We scan for anchor phrases ("effective date", "last updated",
   "dernière mise à jour", "zuletzt aktualisiert", "última actualización",
   "ultimo aggiornamento", "última atualização", "laatst bijgewerkt", "revised",
   "in effect as of"...) in 8+ languages. A date is "anchored" when it sits within
   a small character window AFTER (or, for trailing-colon forms, AROUND) an anchor.
2. PARSE near the anchor. Month-name dates (per-language month tables), numeric
   dd/mm/yyyy / mm/dd/yyyy / yyyy-mm-dd, and bare "Month YYYY" / "YYYY".
3. AMBIGUITY GUARD. An ISO ``2025-03-04`` or textual ``4 March 2025`` is unambiguous.
   A bare numeric ``03/04/2025`` is AMBIGUOUS unless (a) one field > 12 fixes the
   order, or (b) the document elsewhere shows an UNAMBIGUOUS numeric date that fixes
   the locale convention (day-first vs month-first), or (c) a strong locale signal
   (language is clearly day-first European / month-first US). When still ambiguous we
   emit ``ambiguous=True`` and DO NOT guess a day/month - we keep the YEAR-MONTH or
   YEAR only if even that is uncertain, never a fabricated full date.
4. COPYRIGHT TRAP. Bare years adjacent to ©/copyright/"all rights reserved" are NOT
   treated as effective dates. Anchored dates always beat bare years.
5. KIND PRIORITY. Multiple anchored dates -> choose the most authoritative KIND
   (effective > last_updated > revised > unknown); ties break on position (earliest
   strong anchor) and on completeness (full date beats year-only). All candidates are
   recorded in ``all_candidates``.
6. NO FABRICATION. A dateless document returns ``effective_date=None,
   date_kind="unknown"`` - null, not a guess (criterion 5 null-precision).

The module is stdlib-only (re + datetime) - no schema import, no third-party dep.
"""
from __future__ import annotations

import datetime as _dt
import re
import unicodedata
from typing import Dict, List, Optional, Tuple

# P1-10 (VF3 closure): the archived-display past-tense signal lives in archivesource
# (the single owner of archive shapes). docdates DEMOTES a date whose sentence DISPLAYS
# itself as an archived/past version ("the following rules were in effect as of <date>
# (archived)") so an archived-display page cannot fabricate an effective date. The import
# is one-directional (archivesource is stdlib+msgspec only) - no cycle.
try:
    from scraper_v2.archivesource import ARCHIVED_DISPLAY_RX
except ImportError:  # pragma: no cover  (allows standalone import in odd test layouts)
    # NOTE: per-alternative \b (NOT a single outer \b(...)\b wrap): the parenthetical
    # "(archived)" leads with '(' which is a non-word char, so an outer leading \b would
    # never let it match. Each word-leading alternative carries its own \b instead. This
    # mirrors archivesource.ARCHIVED_DISPLAY_RX; the import above is the live path.
    ARCHIVED_DISPLAY_RX = re.compile(
        r"\b(?:were|was|had\s+been)\s+in\s+effect\s+(?:as\s+of|on|from|until)\b|"
        r"\b(?:this|the)\s+(?:archived|previous|prior|former|historical|superseded)\s+"
        r"(?:version|policy|notice|page)\b|"
        r"\barchived\s+(?:version|copy|page|on)\b|"
        r"\(\s*archived\s*\)|"
        r"\bno\s+longer\s+in\s+effect\b", re.I)

# --------------------------------------------------------------------------- #
# Month-name tables (lowercased, accents stripped at match time). Each language
# maps a name/abbreviation -> month number. English names are accepted in every
# language (policies frequently mix English month names into localized text).
# --------------------------------------------------------------------------- #

_EN = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11,
    "december": 12, "jan": 1, "feb": 2, "mar": 3, "apr": 4, "jun": 6, "jul": 7,
    "aug": 8, "sep": 9, "sept": 9, "oct": 10, "nov": 11, "dec": 12,
}
_FR = {
    "janvier": 1, "fevrier": 2, "mars": 3, "avril": 4, "mai": 5, "juin": 6,
    "juillet": 7, "aout": 8, "septembre": 9, "octobre": 10, "novembre": 11,
    "decembre": 12, "fevr": 2, "avr": 4, "juil": 7, "sept": 9,
}
_DE = {
    "januar": 1, "februar": 2, "marz": 3, "maerz": 3, "april": 4, "mai": 5,
    "juni": 6, "juli": 7, "august": 8, "september": 9, "oktober": 10,
    "november": 11, "dezember": 12, "jan": 1, "feb": 2, "mrz": 3, "okt": 10,
    "dez": 12,
}
_ES = {
    "enero": 1, "febrero": 2, "marzo": 3, "abril": 4, "mayo": 5, "junio": 6,
    "julio": 7, "agosto": 8, "septiembre": 9, "setiembre": 9, "octubre": 10,
    "noviembre": 11, "diciembre": 12, "ene": 1, "abr": 4, "ago": 8, "dic": 12,
}
_IT = {
    "gennaio": 1, "febbraio": 2, "marzo": 3, "aprile": 4, "maggio": 5,
    "giugno": 6, "luglio": 7, "agosto": 8, "settembre": 9, "ottobre": 10,
    "novembre": 11, "dicembre": 12, "gen": 1, "mag": 5, "giu": 6, "lug": 7,
    "set": 9, "ott": 10, "dic": 12,
}
_PT = {
    "janeiro": 1, "fevereiro": 2, "marco": 3, "abril": 4, "maio": 5, "junho": 6,
    "julho": 7, "agosto": 8, "setembro": 9, "outubro": 10, "novembro": 11,
    "dezembro": 12, "fev": 2, "abr": 4, "ago": 8, "set": 9, "out": 10, "dez": 12,
}
_NL = {
    "januari": 1, "februari": 2, "maart": 3, "april": 4, "mei": 5, "juni": 6,
    "juli": 7, "augustus": 8, "september": 9, "oktober": 10, "november": 11,
    "december": 12, "mrt": 3, "okt": 10,
}
# Indonesian/Malay (the v1 corpus has many .id/.co.id policies); month names differ
# enough from Dutch/Portuguese to warrant their own table. English is also accepted.
_ID = {
    "januari": 1, "februari": 2, "maret": 3, "april": 4, "mei": 5, "juni": 6,
    "juli": 7, "agustus": 8, "september": 9, "oktober": 10, "november": 11,
    "desember": 12, "agt": 8, "des": 12,
}

# Master month lookup: union of all tables (English always available). When two
# languages disagree on an abbreviation we prefer the longer/explicit forms; the
# overlaps here are consistent (e.g. "april"=4 everywhere).
_MONTHS: Dict[str, int] = {}
for _t in (_EN, _NL, _ID, _PT, _IT, _ES, _DE, _FR):  # later wins on conflict; EN base then locals refine
    for k, v in _t.items():
        _MONTHS.setdefault(k, v)
# ensure the unambiguous canonical names always map correctly regardless of order
for _t in (_EN, _FR, _DE, _ES, _IT, _PT, _NL, _ID):
    _MONTHS.update(_t)

_MONTH_ALT = sorted(_MONTHS.keys(), key=len, reverse=True)
_MONTH_RX = re.compile(r"\b(" + "|".join(re.escape(m) for m in _MONTH_ALT) + r")\b")

# --------------------------------------------------------------------------- #
# Anchor phrases per kind. Lowercased, accent-stripped. Order within a kind does
# not matter; longest-match is enforced by the combined regex alternation.
# --------------------------------------------------------------------------- #

_ANCHORS_EFFECTIVE = [
    # en - bare "effective" is safe (anchor only WINS if a date is within the window;
    # "we change the effective date of the notice" has no nearby date so won't fire).
    # This catches the "Effective: October1, 2025" / "Effective April 2, 2025" header form.
    "effective date", "effective as of", "effective from", "effective on", "effective",
    "in effect as of", "in effect from", "comes into effect", "takes effect",
    "this policy is effective", "date of entry into force", "entry into force",
    # fr - future tense "entrera en vigueur" + established forms
    "date d'entree en vigueur", "entree en vigueur", "entrera en vigueur",
    "en vigueur a compter du", "en vigueur le", "prend effet le", "date d'effet",
    # de
    "in kraft", "gultig ab", "wirksam ab", "wirksamkeitsdatum", "inkrafttreten",
    # es - future tense "entrara en vigor" (normalized form of "entrará en vigor")
    # as well as the noun "entrada en vigor" which was already present.
    "fecha de entrada en vigor", "entrara en vigor", "entrada en vigor",
    "vigencia", "en vigor a partir", "fecha de vigencia",
    # it - future "entrera in vigore" + noun "entrata in vigore"
    "data di entrata in vigore", "entrera in vigore", "entrata in vigore",
    "in vigore dal", "decorrenza",
    # pt - future "entrara em vigor" + noun "entrada em vigor"
    "data de entrada em vigor", "entrara em vigor", "entrada em vigor",
    "em vigor a partir", "vigencia a partir",
    # nl
    "van kracht", "ingangsdatum", "treedt in werking", "geldig vanaf",
]
_ANCHORS_LASTUPDATED = [
    # en
    "last updated", "last update", "date last updated", "updated on", "updated as of",
    "last modified", "date of last update", "current as of", "as of",
    "this policy was last updated", "last updated on", "policy was last updated",
    # fr
    "derniere mise a jour", "mise a jour le", "mise a jour", "derniere modification",
    "actualise le", "date de mise a jour",
    # de - note the SEPARATED form "zuletzt ... aktualisiert": anchor on each side so the
    # back-window catches a date sitting BEFORE "aktualisiert" (t-online: "zuletzt am
    # 17.10.2025 aktualisiert"). "stand" is the canonical german date label.
    "zuletzt aktualisiert", "letzte aktualisierung", "stand", "letzte anderung",
    "aktualisiert am", "fassung vom", "aktualisiert", "zuletzt am",
    # es - include FEMININE forms (revisada/actualizada agree with "politica"/"version")
    "ultima actualizacion", "actualizado el", "actualizada el", "fecha de actualizacion",
    "ultima modificacion", "actualizado por ultima vez", "actualizada por ultima vez",
    # it
    "ultimo aggiornamento", "aggiornato il", "aggiornata il", "data di aggiornamento",
    "ultima modifica", "ultima revisione del",
    # pt - bare "atualizacao:" colon-label + BOTH genders (atualizado/atualizada)
    "ultima atualizacao", "atualizado em", "atualizada em", "data de atualizacao",
    "atualizado pela ultima vez", "atualizada pela ultima vez", "ultima modificacao",
    "atualizacao",
    # nl - "laatste wijzigingen ... doorgevoerd" (uva.nl) + the canonical bijgewerkt forms
    "laatst bijgewerkt", "laatste update", "bijgewerkt op", "voor het laatst bijgewerkt",
    "laatst gewijzigd", "laatste wijzigingen", "doorgevoerd",
    # id/ms
    "pembaharuan terakhir", "terakhir diubah", "terakhir diperbarui", "diperbarui pada",
]
_ANCHORS_REVISED = [
    # en - NOTE: bare "published on"/"date published" are DELIBERATELY EXCLUDED. On news/
    # press text they fire on article/report publication dates ("report published on 19
    # October 2022") and FABRICATE a policy date - the alibabacloud failure class. We keep
    # only explicit DOCUMENT-version labels here; explicit "publication date" labels live
    # under their localized colon-forms (publicatiedatum/publicado el) which are policy-scoped.
    "last revised", "revised", "revision date", "date revised", "revised on",
    "review date", "this version", "version date",
    # fr
    "revise le", "date de revision", "revision", "date de publication", "version :",
    # de
    "uberarbeitet", "revidiert", "uberarbeitungsdatum", "version vom",
    # es - feminine "revisada por ultima vez" (eltiempo): "revisada" agrees with "politica"
    "revisado el", "revisada el", "revisada por ultima vez", "fecha de revision",
    "revision", "publicado el", "fecha de publicacion",
    # it - "versione del DD.MM.YYYY" (corriere): explicit document-version label. Bare
    # "versione" is safe as a revised anchor because the anchor only WINS if a date sits
    # within the 80-char window - "questa versione della policy" has no nearby date.
    "revisionato il", "data di revisione", "revisione", "versione del", "versione",
    "data di pubblicazione",
    # pt
    "revisado em", "data de revisao", "revisao", "publicado em", "data de publicacao",
    # nl - "publicatiedatum:" is an explicit POLICY publication label (hln/buienradar)
    "herzien op", "datum van herziening", "herzien", "gepubliceerd op", "publicatiedatum",
]

_KIND_PRIORITY = {"effective": 3, "last_updated": 2, "revised": 1, "unknown": 0}

# Changelog/version-history structure markers. When the document contains a list of
# many dated entries under a section with these headings, the MOST RECENT date (not
# the earliest-positioned one) should win among candidates of the same kind.
# FIX 3: this prevents a 2010 changelog entry from beating a 2025 header date.
_CHANGELOG_MARKERS_RX = re.compile(
    r"\b(change\s*log|changelog|version\s+history|revision\s+history|"
    r"update\s+history|historique\s+des\s+modifications|historico\s+de\s+cambios|"
    r"cronologia|verlauf)\b", re.I)
# A "dated-list" document has >= 2 dated entries of the same kind under a changelog heading.
# (threshold=2 catches a changelog with just 2 "revised" entries like Automattic's changelog,
# which has entries spanning 2010-2018 where the most recent must win.)
_DATED_LIST_THRESHOLD = 2


def _is_dated_list_context(ntext: str, cands: "List[_Cand]") -> bool:
    """Return True when the document shows a version-history/changelog structure.

    FIX 3: detect a dated-list context so we can prefer the MOST RECENT date
    within a kind rather than the EARLIEST-POSITIONED one. A dated-list context
    requires (a) a changelog/version-history heading marker AND (b) >=3 anchored
    candidates of the same kind, which indicates a multi-entry changelog.

    This is intentionally conservative: only fires when both conditions hold so
    that normal docs with a single 'revised on X' anchor are never affected.
    """
    if not _CHANGELOG_MARKERS_RX.search(ntext):
        return False
    # count candidates per kind
    from collections import Counter
    kind_counts = Counter(c.kind for c in cands)
    return any(v >= _DATED_LIST_THRESHOLD for v in kind_counts.values())


def _anchor_rx(phrases: List[str]) -> re.Pattern:
    """Build an anchor regex with word boundaries around each alternative.

    FIX 2: plain alternation without boundaries caused "stand" to fire inside
    "estandar" (Spanish "standard"). Each phrase is wrapped in \\b...\\b so it
    only matches at a real word boundary. Phrases that already start/end with a
    non-word character (punctuation, space) still work because \\b is zero-width
    and the first/last character of the phrase determines whether a boundary exists.
    """
    alt = sorted(set(phrases), key=len, reverse=True)
    return re.compile(r"(?<!\w)(" + "|".join(re.escape(p) for p in alt) + r")(?!\w)")


_RX_EFFECTIVE = _anchor_rx(_ANCHORS_EFFECTIVE)
_RX_LASTUPDATED = _anchor_rx(_ANCHORS_LASTUPDATED)
_RX_REVISED = _anchor_rx(_ANCHORS_REVISED)

# Copyright-context markers - bare years near these are NOT effective dates.
_COPYRIGHT_RX = re.compile(r"(©|\(c\)|copyright|all rights reserved|tous droits|"
                           r"alle rechte|todos los derechos|tutti i diritti|"
                           r"todos os direitos|alle rechten)")

# --------------------------------------------------------------------------- #
# ITERATION 3 - INVERTED POSITIVE-EVIDENCE DESIGN.
#
# A date becomes an effective/updated date ONLY when the anchored sentence carries
# POSITIVE THIS-DOCUMENT evidence: the date refers to THE DOCUMENT ITSELF, not to a
# third-party instrument it cites. We DO NOT enumerate specific laws. Instead we:
#   (P) ACCEPT a date that has this-document evidence: either the anchor sits as a
#       LABEL immediately adjacent to the date ("Last Updated: <date>", "Stand: <date>",
#       "Effective <date>", "Versione del <date>") with no instrument subject between
#       them, OR the anchored sentence names THE DOCUMENT as its subject ("this/cette/
#       diese/esta/questa/deze/la présente ... policy/notice/statement/...").
#   (N) REJECT a date whose anchored sentence's SUBJECT is a THIRD-PARTY INSTRUMENT,
#       detected GENERICALLY: an instrument noun (regulation/directive/act/standard/
#       ruling/agreement/framework/Gesetz/Reglamento/Norma/Loi/Decreto/judgment/Code…)
#       ADJACENT to an instrument identifier (number/year like 2016/679, ISO 27001,
#       C-311/18, a § symbol, "Section/Article/Artículo/Articolo N"), i.e. a NAMED
#       instrument. A named instrument as the date's subject => the date is a CITATION.
# When neither positive evidence nor a header position exists => NULL (conservative).
# --------------------------------------------------------------------------- #

# Generic instrument NOUNS (multilingual). On their own a bare noun does not reject a
# date - it must be NAMED (paired with an identifier, see _INSTRUMENT_ID_RX) so that a
# document calling ITSELF "this notice/statement" is never mistaken for an instrument.
_INSTRUMENT_NOUN_RX = re.compile(
    r"\b("
    r"regulation|regulations|directive|directives|act|acts|statute|standard|standards|"
    r"ruling|judgment|judgement|decision|agreement|framework|convention|treaty|code|"
    r"law|laws|ordinance|decree|charter|protocol|provision|provisions|"
    # es / pt
    r"reglamento|reglamentos|directiva|directivas|ley|leyes|lei|leis|norma|normas|"
    r"decreto|decretos|sentencia|reglamentaci[oó]n|c[oó]digo|convenio|"
    # fr
    r"r[eè]glement|r[eè]glements|directive|loi|lois|d[eé]cret|d[eé]crets|norme|normes|"
    r"arr[eê]t[eé]|convention|jugement|"
    # de / it / nl
    r"verordnung|richtlinie|gesetz|gesetze|norm|urteil|"
    r"regolamento|regolamenti|direttiva|legge|leggi|decreto|d\.?lgs|sentenza|norma|"
    r"verordening|wet|wetten|richtlijn|besluit|uitspraak"
    r")\b", re.I)

# Generic instrument IDENTIFIERS - what turns a noun into a NAMED instrument. These are
# the patterns a citation carries: number/year couplings, standard numbers, case numbers,
# section/article references, paragraph symbols. NOT specific law names.
_INSTRUMENT_ID_RX = re.compile(
    r"("
    r"\b\d{2,4}\s*/\s*\d{1,4}\b|"            # 2016/679, 95/46, 196/2003, 78-17 → see below
    r"\b\d{1,4}\s*-\s*\d{1,4}\b|"            # 78-17, C-311/18 partial
    r"\bc[-‑]?\s*\d{1,4}/\d{1,4}\b|"    # C-311/18 (CJEU case)
    r"\biso\s*/?\s*iec\b|\biso\s+\d{3,5}\b|" # ISO 27001, ISO/IEC
    r"\bno\.?\s*\d{1,4}\b|\bn[°º]\s*\d{1,4}\b|"  # No. 123, n° 123
    r"§\s*\d+|\bsec(?:tion|ci[oó]n|tion)?\.?\s*\d|"
    r"\bart(?:icle|icolo|[ií]culo|igo|ikel|\.)?\s*\d|"
    r"\bparagraph\s*\d|\bparagraf\w*\s*\d|"
    r"\(ue\)|\(eu\)|\(ce\)|\(ec\)|\b/ec\b|\b/ce\b|\b/eu\b|\b/ue\b|"  # (EU)/(EC) and /EC /EU suffixes
    r"\bds[\s-]?gvo\b|\bgdpr\b|\bccpa\b|\bbdsg\b|\blgpd\b|\blopd\b|\bhipaa\b"  # well-known acronyms
    r")", re.I)

# Some instruments are NAMED purely by a recognised acronym/title that subsumes the noun
# (e.g. "Bundesdatenschutzgesetz", "California Consumer Privacy Act", "Estandar Comun de
# Reporte de la OCDE"). These are compound instrument titles: a multi-word proper phrase
# ending in / containing an instrument noun, or a standards-body acronym. Detected
# generically as a capitalised multi-word run adjacent to an instrument noun in the RAW
# (un-normalised) text, OR a standards/treaty body acronym.
_INSTRUMENT_BODY_RX = re.compile(
    r"\b(ocde|oecd|fatca|iso|iec|ieee|nist|w3c|ietf|wipo|icann|"
    r"crs|common\s+reporting|estandar\s+comun|standard\s+comun)\b", re.I)

# Instrument ACRONYMS that name a complete statute/standard ON THEIR OWN - no companion
# noun required. These are well-known data-protection/standards acronyms; each IS the
# instrument name. (German compound nouns like "Bundesdatenschutzgesetz" embed the noun
# and so are caught here via their acronym rather than the \bgesetz\b boundary.) This is
# still a SHAPE/class signal, not an enumeration of arbitrary statutes.
_INSTRUMENT_ACRONYM_RX = re.compile(
    r"\b(gdpr|ccpa|cpra|bdsg|ds[\s-]?gvo|dsgvo|lgpd|lopd|hipaa|coppa|pipeda|appi|"
    r"pdpa|popia|ferpa|glba|sox|pci[\s-]?dss|ePrivacy)\b", re.I)
# German/Dutch/Nordic compound statute nouns embed the noun at the END of a long word.
# Match the trailing noun even without a leading word boundary so "Bundesdatenschutzgesetz"
# / "Telekommunikationsgesetz" / "Mediawet" / "Auftragsverarbeitungsvertrag" are recognised
# as instrument nouns. ITER 5 CLOSURE 2: 'vertrag' and 'vereinbarung' added so that German
# compound contract nouns (Auftragsverarbeitungsvertrag, Datenverarbeitungsvertrag, …) are
# caught by the named-instrument check even without a companion numeric identifier.
_INSTRUMENT_COMPOUND_NOUN_RX = re.compile(
    r"(gesetz|gesetze|verordnung|richtlinie|gesetzbuch|wetboek|wetgeving|"
    r"vertrag|vereinbarung)\b", re.I)

# SUBJECT-TYPE instrument nouns - third-party-instrument CONCEPTS that, when they are the
# subject governing the anchor (e.g. "the standard was published on <date>", "el estandar
# fue publicado el <date>"), make the date the instrument's, not the document's. These
# are detected as a SUBJECT even WITHOUT a number/year id (a standard/regulation/law is
# inherently a third-party thing). 'estandar'/'standard'/'norma'/'norme' included so the
# iter-2 'estandar' case is covered GENERICALLY (it is the generic word for 'standard').
#
# ITER 4 HOLE A: Add instrument-class proper-noun labels (Code, Program, Principles,
# Shield, Seal, Addendum, Compact, Pledge) that name named frameworks/codes without a
# numeric ID. "the NAI Code of Conduct, which became effective on..." - 'code' as a
# labelled framework noun makes it a named instrument even without a number identifier.
# These are matched as SUBJECT nouns (i.e. they are third-party instruments that govern
# dates, not document-self anchors). 'addendum' also covers DPA-addendum dates.
#
# ITER 5 CLOSURE 1: Add plain framework nouns without companion IDs (FA1 class):
# 'program', 'scheme', 'certification', 'initiative' - when these appear as the
# subject of an effective-date predicate (e.g. "the TrustArc program, effective …",
# "the ISO 27001 certification … renewed on …", "the loyalty scheme became
# effective …") they name a third-party instrument/program, not this document.
# CLOSURE 2: Multilingual contract/instrument nouns (FA2 class): 'vertrag'/
# 'vereinbarung' (German), 'contrat' (French), 'contrato' (Spanish/Portuguese),
# 'contratto' (Italian) - contract-type instruments whose dates are NOT the
# document's own date. German compound 'Auftragsverarbeitungsvertrag' embeds
# 'vertrag'; the _INSTRUMENT_COMPOUND_NOUN_RX extension catches it.
_SUBJECT_INSTRUMENT_NOUN_RX = re.compile(
    r"\b("
    r"standard|standards|estandar|estandard|norm|norms|norma|normas|norme|normes|"
    r"regulation|regulations|reglamento|r[eè]glement|verordnung|regolamento|"
    r"directive|directiva|direttiva|richtlinie|"
    r"statute|statutes|ordinance|decree|decreto|d[eé]cret|"
    r"ruling|judgment|judgement|sentencia|sentenza|jugement|urteil|"
    r"convention|treaty|protocol|framework|agreement|charter|"
    # HOLE A: instrument-class proper-noun labels for named frameworks/codes without IDs.
    # These appear capitalized in real documents (e.g. "NAI Code of Conduct", "Privacy
    # Shield Framework", "Data Processing Addendum") and function as named instruments.
    r"code\s+of\s+conduct|code\s+of\s+practice|code\s+of\s+ethics|"
    r"addendum|program\s+requirements|privacy\s+shield|"
    r"principles|seal\s+program|pledge|compact|"
    # ITER 5 CLOSURE 1: plain framework/program nouns (FA1 class)
    r"program|scheme|certification|initiative|"
    # ITER 5 CLOSURE 2: multilingual contract nouns (FA2 class)
    r"vertrag|vereinbarung|contrat|contrato|contratto"
    r")\b", re.I)

# ITER 4 HOLE C: Prior-version self-reference patterns. Dates governed by these verbs/
# phrases refer to a PREVIOUS document version, NOT the current document's date.
# "This policy replaces the previous Privacy Policy of January 2019" -> 2019 is the OLD
# doc's date; the current document has no stated date. Demote such dates.
# ITER 5 CLOSURE 4: Add passive successor-reference forms (the integrity verifier's
# pre-existing gap): "was replaced by", "wurde ersetzt durch", "has been superseded by".
_PRIOR_VERSION_RX = re.compile(
    r"\b("
    r"replaces?|supersede[sd]?|superseding|superseded\s+by|"
    r"was\s+replaced\s+by|has\s+been\s+replaced\s+by|"
    r"has\s+been\s+superseded\s+by|have\s+been\s+superseded\s+by|"
    r"wurde\s+ersetzt|wird\s+ersetzt|"
    r"previous\s+(?:version|policy|notice|statement|document|agreement)|"
    r"former\s+(?:version|policy|notice|statement|document|agreement)|"
    r"earlier\s+(?:version|policy|notice|statement|document|agreement)|"
    r"prior\s+(?:version|policy|notice|statement|document|agreement)|"
    r"old(?:er)?\s+(?:version|policy|notice|statement|document|agreement)|"
    r"prior\s+version|previous\s+version|former\s+version"
    r")\b", re.I)

# ITER 4 HOLE B: Third-party context labels that mark a date as NOT the document's own
# date even in the header band. A press-release date, certification date, or compliance
# deadline in the opening lines is not the document's effective date.
_HEADER_THIRD_PARTY_RX = re.compile(
    r"\b("
    r"press\s+release|news\s+release|media\s+release|"
    r"certifi(?:ed|cation|cate)\s+(?:under|by|on|to)|"
    r"compliance\s+deadline|regulatory\s+deadline|"
    r"deadline\s+(?:for|of|under)|"
    r"as\s+amended|amendment\s+date|addendum\s+date"
    r")\b", re.I)


def _instrument_noun_governs_anchor(sentence: str, anchor_start: int,
                                    anchor_end: int) -> bool:
    """True when a SUBJECT-TYPE instrument noun (standard/regulation/norm/law/ruling/...)
    sits BEFORE the anchor within the same sentence/clause - i.e. the instrument is the
    subject of which the anchored date is predicated. Restricted to the text PRECEDING the
    anchor (the subject position) and to the same clause (no intervening sentence break),
    so "Last Updated: <date>. This standard ..." in a later clause does not block a clean
    label earlier.

    ITER 5 CLOSURE 2: also checks _INSTRUMENT_COMPOUND_NOUN_RX (no leading \\b) so that
    German compound contract nouns like 'Auftragsverarbeitungsvertrag' (embedding 'vertrag'
    without a left word boundary) are detected as instrument-class subjects."""
    pre = sentence[:anchor_start]
    # only the nearest clause before the anchor (after the last comma/colon/semicolon is
    # fine too, but a subject can precede a comma - keep the whole pre-anchor span).
    return bool(_SUBJECT_INSTRUMENT_NOUN_RX.search(pre)
                or _INSTRUMENT_COMPOUND_NOUN_RX.search(pre))

# A subject is THE DOCUMENT itself when a demonstrative/"present"/possessive points at a
# document noun. This is the POSITIVE this-document signal (subject analysis).
_THIS_DOC_RX = re.compile(
    r"\b("
    # en
    r"this\s+(?:privacy\s+)?(?:policy|notice|statement|page|document|agreement|"
    r"cookie\s+policy|privacy\s+policy|privacy\s+notice|terms)|"
    r"the\s+present\s+(?:policy|notice|statement|document|agreement)|"
    r"our\s+(?:privacy\s+)?(?:policy|notice|statement)|"
    r"(?:privacy\s+)?(?:policy|notice|statement)\s+(?:is|was|has\s+been|will\s+be|takes|comes|becomes)|"
    # fr
    r"(?:la\s+)?pr[eé]sente\s+(?:politique|d[eé]claration|charte|notice|version)|"
    r"cette\s+(?:politique|d[eé]claration|charte|notice)|"
    r"(?:notre|la)\s+politique\s+de\s+confidentialit[eé]|"
    # de
    r"diese\s+(?:datenschutzerkl[aä]rung|erkl[aä]rung|richtlinie|datenschutzhinweise|"
    r"datenschutzbestimmung\w*)|"
    r"(?:unsere|die\s+vorliegende)\s+datenschutzerkl[aä]rung|datenschutzhinweise|"
    # es
    r"(?:la\s+)?presente\s+(?:pol[ií]tica|declaraci[oó]n|aviso|versi[oó]n)|"
    r"esta\s+(?:pol[ií]tica|declaraci[oó]n|aviso)|este\s+aviso|"
    r"(?:nuestra|la)\s+pol[ií]tica\s+de\s+privacidad|"
    # it
    r"(?:la\s+)?presente\s+(?:informativa|politica|dichiarazione|versione|policy)|"
    r"questa\s+(?:informativa|politica|policy)|"
    # pt
    r"(?:a\s+)?presente\s+(?:pol[ií]tica|declara[cç][aã]o|vers[aã]o)|"
    r"esta\s+(?:pol[ií]tica|declara[cç][aã]o)|"
    # nl
    r"(?:dit|deze)\s+(?:privacybeleid|beleid|verklaring|privacyverklaring|"
    r"privacy\s*statement|cookiebeleid)|"
    # id/ms
    r"(?:kebijakan|pemberitahuan)\s+privasi\s+ini"
    r")", re.I)

# Sentence-boundary detector: split on sentence terminators (. ! ? or double-newline)
# that are NOT part of a decimal number or abbreviation. Used by the evidence guards.
_SENT_SPLIT_RX = re.compile(r"[.!?](?:\s|$)|\n\n")

# ITER 4: German/EU ordinal-dot pattern: a digit followed by '.' then a month name
# (e.g. "25. Mai 2018", "1. Januar 2020") must NOT be treated as a sentence boundary.
# We detect these in the pre-anchor scan and skip them.
_ORDINAL_DOT_RX = re.compile(
    r"\b\d{1,2}\s*\.\s*(?:" + "|".join(re.escape(m) for m in [
        "januar", "februar", "marz", "maerz", "april", "mai", "juni",
        "juli", "august", "september", "oktober", "november", "dezember",
        "january", "february", "march", "april", "may", "june", "july",
        "august", "september", "october", "november", "december",
        "janvier", "fevrier", "mars", "avril", "juin", "juillet", "aout",
        "septembre", "octobre", "novembre", "decembre",
    ]) + r")\b", re.I)


def _sentence_bounds(ntext: str, pos: int, mend: int) -> Tuple[int, int]:
    """Return (sent_start, sent_end) absolute offsets of the sentence containing the
    span [pos, mend), scanning up to 300 chars each way for sentence terminators.

    ITER 4: hardened against ordinal dots before month names in German/EU date formats.
    A match like '25. Mai' in 'vom 25. Mai 2018' must not split the sentence at '25.'."""
    lo = max(0, pos - 300)
    pre = ntext[lo:pos]
    # Build set of ordinal-dot positions that must NOT be treated as sentence ends.
    ordinal_dot_ends = set()
    for m in _ORDINAL_DOT_RX.finditer(pre):
        # The '.' is the first '.' in the matched token; find it.
        dot_pos = pre.index('.', m.start())
        ordinal_dot_ends.add(dot_pos + 1)  # position just after the dot (where split ends)
    last_term = -1
    for m in _SENT_SPLIT_RX.finditer(pre):
        if m.start() in ordinal_dot_ends or m.end() in ordinal_dot_ends:
            continue  # skip: this '.' is part of an ordinal date token
        last_term = m.end()
    sent_start = lo + last_term if last_term >= 0 else lo

    hi = min(len(ntext), mend + 300)
    post = ntext[mend:hi]
    first_term = hi - mend
    for m in _SENT_SPLIT_RX.finditer(post):
        first_term = m.start()
        break
    sent_end = mend + first_term
    return sent_start, sent_end


def _statute_sentence_ctx(ntext: str, pos: int, mend: int) -> str:
    """The full sentence text containing positions [pos, mend)."""
    s, e = _sentence_bounds(ntext, pos, mend)
    return ntext[s:e]


def _named_instrument_in(text: str) -> bool:
    """GENERIC named-instrument detector (negative evidence).

    Returns True when ``text`` contains a third-party NAMED instrument: an instrument
    noun (regulation/act/standard/judgment/Gesetz/Reglamento/...) AND an instrument
    identifier (number/year, ISO/case number, §, Section/Article N, well-known acronym),
    OR a recognised standards/treaty body acronym (ISO/OECD/FATCA/...) which on its own
    names an instrument. We do NOT enumerate specific statutes - the *shape* of a citation
    (noun + identifier) is what marks the date's subject as an instrument, not the policy.

    German compounds embed the noun (Bundesdatenschutz**gesetz**); the noun regex's word
    boundary still matches the trailing 'gesetz' via the alternation, and the BDSG/DS-GVO
    acronym supplies the identifier.
    """
    # A recognised statute/standard ACRONYM names a complete instrument on its own.
    if _INSTRUMENT_ACRONYM_RX.search(text):
        return True
    # A standards/treaty BODY acronym (ISO/OECD/FATCA/CRS…) names an instrument on its own
    # (e.g. "ISO 27001:2013", "norme OCDE", "Estandar Comun de Reporte de la OCDE").
    if _INSTRUMENT_BODY_RX.search(text):
        return True
    # Otherwise require BOTH an instrument noun AND an identifier (the citation shape):
    has_noun = bool(_INSTRUMENT_NOUN_RX.search(text)
                    or _INSTRUMENT_COMPOUND_NOUN_RX.search(text))
    has_id = bool(_INSTRUMENT_ID_RX.search(text))
    return has_noun and has_id


def _this_doc_evidence_in(text: str) -> bool:
    """POSITIVE this-document subject detector. True when the sentence names THE DOCUMENT
    (this/present/our + policy/notice/statement/... in any supported language)."""
    return bool(_THIS_DOC_RX.search(text))


# How close (chars) the anchor end must be to the date start for the anchor to count as a
# LABEL for the date ("Last Updated: <date>", "Stand: <date>", "Effective <date>"). The
# label form is positive this-document evidence ON ITS OWN provided no NAMED instrument
# sits between the anchor and the date.
_LABEL_MAX_GAP = 16


def _is_label_adjacent(ntext: str, anchor_start: int, anchor_end: int,
                       date_pos: int, date_end: int) -> bool:
    """True when the anchor functions as a LABEL immediately preceding the date.

    The text between the anchor end and the date start must be short (≤ _LABEL_MAX_GAP)
    and contain only label glue (':', '-', whitespace, words like 'on/le/el/il/em/am/
    der/du/pada/het', short particles), and NO named instrument. A date sitting just
    after 'Last Updated:' / 'Stand:' / 'Versione del' is the value of that label.
    """
    if not (anchor_end <= date_pos):
        return False
    gap = ntext[anchor_end:date_pos]
    if len(gap) > _LABEL_MAX_GAP:
        return False
    # gap must be only glue: punctuation, whitespace, and short connective words.
    glue = re.sub(r"[\s:;,.\-–\N{EM DASH}()\"'»«*]", " ", gap)
    glue_words = [w for w in glue.split() if w]
    _ALLOWED_GLUE = {
        "on", "of", "as", "le", "la", "el", "il", "em", "en", "du", "de", "del",
        "am", "der", "des", "vom", "op", "pada", "il", "lo", "the", "this", "a",
        "ce", "v", "v4", "no", "nr",
    }
    if any(w.lower() not in _ALLOWED_GLUE for w in glue_words):
        return False
    return True

# Day-first vs month-first locale hint by language.
_DAYFIRST_LANGS = {"fr", "de", "es", "it", "pt", "nl"}
_MONTHFIRST_LANGS = {"en"}  # en is mixed; treated as UNKNOWN order for bare numeric (see below)

# --------------------------------------------------------------------------- #
# Numeric / textual date token regexes
# --------------------------------------------------------------------------- #

_ISO_RX = re.compile(r"\b(\d{4})-(\d{1,2})-(\d{1,2})\b")
_ISO_YM_RX = re.compile(r"\b(\d{4})-(\d{1,2})\b")
_NUM_RX = re.compile(r"\b(\d{1,4})[./](\d{1,2})[./](\d{1,4})\b")
# textual: "4 March 2025", "March 4, 2025", "4 de marzo de 2025", "4. März 2025"
_DMY_TEXT_RX = re.compile(
    r"\b(\d{1,2})(?:\s*(?:st|nd|rd|th|\.|er|o|º|ª))?\s*(?:de\s+|d['']|di\s+|of\s+)?"
    r"(" + "|".join(re.escape(m) for m in _MONTH_ALT) + r")"
    r"(?:\s+de|\s+del|\s+di|\.)?\s*,?\s*(\d{4})\b")
# Month-Day-Year. The day digit may be GLUED to the month name ("October1, 2025" - a
# common text-cleaning artifact where a space was dropped), so allow \s* not \s+.
_MDY_TEXT_RX = re.compile(
    r"\b(" + "|".join(re.escape(m) for m in _MONTH_ALT) + r")\s*(\d{1,2})"
    r"(?:st|nd|rd|th)?\s*,?\s*(\d{4})\b")
_MY_TEXT_RX = re.compile(
    r"\b(" + "|".join(re.escape(m) for m in _MONTH_ALT) + r")\s+(\d{4})\b")
_YM_TEXT_RX = re.compile(
    r"\b(\d{4})\s+(" + "|".join(re.escape(m) for m in _MONTH_ALT) + r")\b")
_YEAR_RX = re.compile(r"\b(19[7-9]\d|20[0-3]\d)\b")

_MIN_YEAR = 1990
_MAX_YEAR = _dt.date.today().year + 2  # tolerate a policy dated slightly in the future


def _strip_accents(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", s)
                   if not unicodedata.combining(c))


# Markdown/emphasis markers that the text-cleaner frequently leaves GLUED to date tokens
# ("LAST UPDATED **December****2025**", "*Versione * *del 25.05.2018*"). We map each of
# these to a SPACE during normalisation - a 1:1 length-preserving substitution that lets
# the date/anchor regexes' \s* / \s+ bridge the marker run, WITHOUT shifting any offset.
# (Backtick, asterisk, underscore, the markdown-strikethrough tilde.) This is a general
# text-artifact fix, not a per-document patch.
_EMPHASIS_CHARS = set("*_`~")


def _norm(text: str) -> str:
    """Lowercase + strip accents for anchor/month matching, GUARANTEEING 1:1 length
    so character offsets in the normalised string map back to the raw string exactly.

    For each char we take its NFKD decomposition's first non-combining base char (so
    'é'->'e', 'ä'->'a', 'ç'->'c'), lowercased. If decomposition is empty/odd we keep
    the original lowercased char. Markdown emphasis markers (* _ ` ~) are mapped to a
    SPACE (still exactly one char out per char in) so that a date or anchor split by a
    bold/italic run - the cleaner artifact in 'december****2025' / '*Versione * *del …*' -
    parses normally. This is per-character and ALWAYS emits exactly one char per input
    char - no length drift, so anchor/date positions stay aligned even on docs with
    ligatures or fullwidth forms (the e_monsite/accent bug)."""
    out = []
    for ch in text:
        if ch in _EMPHASIS_CHARS:
            out.append(" ")
            continue
        d = unicodedata.normalize("NFKD", ch)
        base = next((c for c in d if not unicodedata.combining(c)), ch)
        out.append(base.lower())
    return "".join(out)


def _valid_ymd(y: int, m: int, d: int) -> bool:
    if not (_MIN_YEAR <= y <= _MAX_YEAR):
        return False
    if not (1 <= m <= 12):
        return False
    try:
        _dt.date(y, m, d)
        return True
    except ValueError:
        return False


class _Cand:
    __slots__ = ("iso", "kind", "precision", "ambiguous", "pos", "snippet",
                 "anchored", "via")

    def __init__(self, iso, kind, precision, ambiguous, pos, snippet, anchored, via):
        self.iso = iso            # "YYYY-MM-DD" | "YYYY-MM" | "YYYY"
        self.kind = kind          # effective | last_updated | revised | unknown
        self.precision = precision  # 3=day 2=month 1=year
        self.ambiguous = ambiguous
        self.pos = pos
        self.snippet = snippet
        self.anchored = anchored
        self.via = via            # parser id for audit

    def as_dict(self):
        return {"effective_date": self.iso, "date_kind": self.kind,
                "precision": self.precision, "ambiguous": self.ambiguous,
                "anchored": self.anchored, "via": self.via,
                "evidence_snippet": self.snippet}


def _snippet(text: str, a: int, b: int, pad: int = 50) -> str:
    s = text[max(0, a - pad): min(len(text), b + pad)]
    return re.sub(r"\s+", " ", s).strip()


def _detect_numeric_convention(ntext: str) -> Optional[str]:
    """Infer day-first vs month-first from UNAMBIGUOUS numeric dates in the doc.

    Returns 'day_first' | 'month_first' | None. We scan every dd/mm/yyyy-ish token
    and look for one where exactly one of the first two fields is >12 (which fixes
    the order). If the doc has only ambiguous ones, returns None.
    """
    votes = {"day_first": 0, "month_first": 0}
    for m in _NUM_RX.finditer(ntext):
        a, b, c = m.group(1), m.group(2), m.group(3)
        # only consider dd/mm/yyyy or mm/dd/yyyy shapes (4-digit year last)
        if len(c) == 4:
            try:
                f1, f2 = int(a), int(b)
            except ValueError:
                continue
            if f1 > 12 and f2 <= 12:
                votes["day_first"] += 1
            elif f2 > 12 and f1 <= 12:
                votes["month_first"] += 1
    if votes["day_first"] and not votes["month_first"]:
        return "day_first"
    if votes["month_first"] and not votes["day_first"]:
        return "month_first"
    return None


def _parse_numeric(a: str, b: str, c: str, lang_conv: Optional[str],
                   doc_conv: Optional[str]) -> Tuple[Optional[str], int, bool]:
    """Parse a numeric date triple -> (iso, precision, ambiguous).

    Handles yyyy/mm/dd (4-digit first), and dd?/mm?/yyyy. Resolves day/month order
    using: self-disambiguation (a field >12), then doc_conv, then lang_conv. If none
    resolve it, returns ambiguous=True with a year-only iso (never a guessed day)."""
    # yyyy-first
    if len(a) == 4:
        try:
            y, m, d = int(a), int(b), int(c)
        except ValueError:
            return None, 0, False
        if _valid_ymd(y, m, d):
            return f"{y:04d}-{m:02d}-{d:02d}", 3, False
        return None, 0, False
    if len(c) != 4:
        return None, 0, False
    try:
        f1, f2, y = int(a), int(b), int(c)
    except ValueError:
        return None, 0, False
    if not (_MIN_YEAR <= y <= _MAX_YEAR):
        return None, 0, False
    # self-disambiguation
    if f1 > 12 and f2 <= 12:
        if _valid_ymd(y, f2, f1):
            return f"{y:04d}-{f2:02d}-{f1:02d}", 3, False
    if f2 > 12 and f1 <= 12:
        if _valid_ymd(y, f1, f2):
            return f"{y:04d}-{f1:02d}-{f2:02d}", 3, False
    if f1 == f2 and f1 <= 12:  # e.g. 03/03 - order irrelevant
        if _valid_ymd(y, f1, f2):
            return f"{y:04d}-{f1:02d}-{f2:02d}", 3, False
    if f1 > 12 and f2 > 12:
        return None, 0, False  # impossible
    # both <=12: genuinely ambiguous unless a convention fixes it
    conv = doc_conv or lang_conv
    if conv == "day_first" and _valid_ymd(y, f2, f1):
        return f"{y:04d}-{f2:02d}-{f1:02d}", 3, False
    if conv == "month_first" and _valid_ymd(y, f1, f2):
        return f"{y:04d}-{f1:02d}-{f2:02d}", 3, False
    # unresolved -> keep year-month is itself ambiguous; emit YEAR only, flagged.
    return f"{y:04d}", 1, True


def _month_num(token: str) -> Optional[int]:
    return _MONTHS.get(token.lower())


def _find_dates_in_span(ntext: str, raw: str, span_a: int, span_b: int,
                        lang_conv: Optional[str], doc_conv: Optional[str]
                        ) -> List[Tuple[str, int, bool, int, str, str]]:
    """Find date tokens within [span_a, span_b). Returns list of
    (iso, precision, ambiguous, pos, snippet, via)."""
    sub = ntext[span_a:span_b]
    found = []

    def emit(iso, prec, amb, mstart, mend, via):
        if iso is None:
            return
        pos = span_a + mstart
        abs_mend = span_a + mend
        # ITER 3: the citation/this-document EVIDENCE decision is made by the caller
        # (it needs the anchor position for label-adjacency). Here we only collect the
        # raw date tokens with their absolute end position so the caller can adjudicate.
        found.append((iso, prec, amb, pos, _snippet(raw, pos, abs_mend), via, abs_mend))

    # ISO full
    for m in _ISO_RX.finditer(sub):
        y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if _valid_ymd(y, mo, d):
            emit(f"{y:04d}-{mo:02d}-{d:02d}", 3, False, m.start(), m.end(), "iso")
    # textual D Month Y
    for m in _DMY_TEXT_RX.finditer(sub):
        d = int(m.group(1)); mo = _month_num(m.group(2)); y = int(m.group(3))
        if mo and _valid_ymd(y, mo, d):
            emit(f"{y:04d}-{mo:02d}-{d:02d}", 3, False, m.start(), m.end(), "dmy_text")
    # textual Month D, Y
    for m in _MDY_TEXT_RX.finditer(sub):
        mo = _month_num(m.group(1)); d = int(m.group(2)); y = int(m.group(3))
        if mo and _valid_ymd(y, mo, d):
            emit(f"{y:04d}-{mo:02d}-{d:02d}", 3, False, m.start(), m.end(), "mdy_text")
    # numeric
    for m in _NUM_RX.finditer(sub):
        iso, prec, amb = _parse_numeric(m.group(1), m.group(2), m.group(3),
                                        lang_conv, doc_conv)
        if iso:
            emit(iso, prec, amb, m.start(), m.end(), "numeric")
    # ISO year-month
    for m in _ISO_YM_RX.finditer(sub):
        y, mo = int(m.group(1)), int(m.group(2))
        if _MIN_YEAR <= y <= _MAX_YEAR and 1 <= mo <= 12:
            emit(f"{y:04d}-{mo:02d}", 2, False, m.start(), m.end(), "iso_ym")
    # textual Month Y  (e.g. "March 2025", "marzo 2025")
    for m in _MY_TEXT_RX.finditer(sub):
        mo = _month_num(m.group(1)); y = int(m.group(2))
        if mo and _MIN_YEAR <= y <= _MAX_YEAR:
            emit(f"{y:04d}-{mo:02d}", 2, False, m.start(), m.end(), "my_text")
    for m in _YM_TEXT_RX.finditer(sub):
        y = int(m.group(1)); mo = _month_num(m.group(2))
        if mo and _MIN_YEAR <= y <= _MAX_YEAR:
            emit(f"{y:04d}-{mo:02d}", 2, False, m.start(), m.end(), "ym_text")

    # de-dup: a day-precision date subsumes a month/year one at the same position.
    found.sort(key=lambda t: (t[3], -t[1]))
    deduped = []
    for f in found:
        if any(abs(f[3] - g[3]) < 4 and g[1] >= f[1] for g in deduped):
            continue
        deduped.append(f)
    return deduped


# WEAK anchors - surface forms that frequently appear in RUNNING PROSE as temporal
# prepositions/adverbials rather than as document date-labels ("As of June 2024, creators
# can ...", "PNJ as of February 10, 2026"). For a weak anchor, label-adjacency (P1) is NOT
# sufficient on its own: it must ALSO have this-document evidence, a colon-label, or a
# header position. Strong anchors ("last updated", "stand:", "ultimo aggiornamento",
# "effective date", "derniere mise a jour", ...) keep the plain label path.
_WEAK_ANCHORS = {"as of", "effective", "revised", "version", "versione", "stand",
                 "current as of", "revision"}


def _anchor_is_weak_label(ntext: str, anchor_start: int, anchor_end: int,
                          anchor_text: str, date_pos: int = -1,
                          date_end: int = -1) -> bool:
    """A weak anchor is 'rescued' to label-strength when it is either:
      (a) COLON-labelled ("Effective: <date>", "Stand: <date>") - an explicit field
          label; OR
      (b) a STANDALONE ANCHORED LINE: the anchor begins its own line and that line holds
          essentially nothing but the anchor + the date (+ glue). This is the document's
          own header/date line ("Effective April 2, 2025", "Versione del 25.05.2018",
          "Effective March 1, 2027") - positive this-document evidence per the redesign's
          "standalone anchored line" clause. It is NOT running prose ("As of June 2024,
          creators can …"), which the line-content check below excludes.
    Otherwise a weak anchor cannot rely on label-adjacency alone."""
    surf = anchor_text.strip().lower()
    if surf not in _WEAK_ANCHORS:
        return True  # strong anchor: label path allowed
    # (a) weak anchor: a colon immediately after rescues it to a true label.
    tail = ntext[anchor_end:anchor_end + 3]
    if tail.lstrip().startswith(":"):
        return True
    # (b) standalone anchored line: anchor at (≈) start of its line, and the line is just
    # the anchor + the date (+ glue) - nothing else of substance. We require the date span
    # to be known so we can confirm the line ends right after it.
    if date_pos < 0 or date_end < 0:
        return False
    line_start = ntext.rfind("\n", 0, anchor_start) + 1
    line_end = ntext.find("\n", date_end)
    if line_end == -1:
        line_end = len(ntext)
    # anchor must START the line (only glue/markup before it)
    pre = ntext[line_start:anchor_start]
    if pre.strip(" \t:;-–\N{EM DASH}.()\"'»«"):
        return False
    # everything on the line OTHER than the anchor span and the date span must be pure
    # glue (no other words) - this excludes running-prose sentences that merely happen to
    # begin with "As of …".
    remainder = (ntext[anchor_end:date_pos] + " " + ntext[date_end:line_end])
    leftover = re.sub(r"[\s:;,.\-–\N{EM DASH}()\"'»«*_/]", " ", remainder)
    leftover_words = [w for w in leftover.split() if w]
    _ALLOWED_LINE_GLUE = {
        "on", "of", "as", "le", "la", "el", "il", "em", "en", "du", "de", "del",
        "am", "der", "des", "vom", "op", "pada", "lo", "the", "this", "a", "ce",
        "v", "no", "nr", "dal", "al",
    }
    if any(w.lower() not in _ALLOWED_LINE_GLUE for w in leftover_words):
        return False
    return True


def _anchored_date_has_doc_evidence(
        ntext: str, anchor_start: int, anchor_end: int,
        date_pos: int, date_end: int, in_changelog: bool = False,
        anchor_text: str = "") -> bool:
    """ITER 3 core: does this anchored date carry POSITIVE this-document evidence?

    ACCEPT (returns True) when ANY of:
      (P1) the anchor is a LABEL immediately preceding the date (no named instrument in
           the gap), e.g. "Last Updated: <date>", "Stand: <date>", "Versione del <date>",
           "Effective <date>"; OR
      (P2) the anchored SENTENCE names THE DOCUMENT itself as subject ("this policy",
           "la présente politique", "diese Datenschutzerklärung", "Este Aviso", ...); OR
      (P3) the doc is a CHANGELOG/version-history and this is a dated entry under it (the
           document's OWN revision history) with no named instrument in the line.
    REJECT (returns False) when the anchored sentence's subject is a NAMED THIRD-PARTY
    INSTRUMENT (regulation/act/standard/ruling/Gesetz/... + identifier) and there is no
    label-adjacency or this-document subject pulling the date back to the document.

    The label-adjacency path is itself gated on no named instrument sitting between the
    anchor and the date, so "Act ... effective <date>" (instrument between anchor concept
    and date) cannot sneak through as a label.
    """
    sent_start, sent_end = _sentence_bounds(ntext, date_pos, date_end)
    sentence = ntext[sent_start:sent_end]
    this_doc = _this_doc_evidence_in(sentence)

    # ---- P1-10 VF3 CLOSURE: archived-display past-tense demotion. A sentence that
    # DISPLAYS itself as an archived/past version ("the following rules were in effect as
    # of <date>", "this archived version was effective <date>", "(archived)") names the
    # date a SUPERSEDED version was in effect - NOT the current document's date. Demote it
    # unconditionally (blocks even label-adjacency P1), so an archived-display page cannot
    # fabricate an effective date. ``_norm`` lowercases/strips accents 1:1 so the raw-text
    # ARCHIVED_DISPLAY_RX matches against a slightly wider window (the sentence may be
    # short; we also scan ~120 chars of leading context for a "(archived)" header marker).
    _vf3_ctx = ntext[max(0, sent_start - 120):sent_end]
    if ARCHIVED_DISPLAY_RX.search(_vf3_ctx):
        return False

    instrument_here = _named_instrument_in(sentence)
    doc_closer = (_doc_subject_closer_than_instrument(
        sentence, date_pos - sent_start, date_end - sent_start)
        if (instrument_here and this_doc) else False)

    # An INSTRUMENT-NOUN SUBJECT directly governs the anchor: e.g. "el nuevo estandar de
    # calidad fue publicado el <date>", "the standard was published on <date>". Here the
    # date's subject is a standard/regulation/norm/law (a third-party instrument concept),
    # NOT the document. When such a subject precedes the anchor AND there is no this-
    # document evidence, the date is a citation. This generalises the iter-2 'estandar'
    # case WITHOUT enumerating it (it is the generic instrument noun 'standard/norma').
    if (not this_doc
            and _instrument_noun_governs_anchor(sentence,
                                                anchor_start - sent_start,
                                                anchor_end - sent_start)):
        return False

    # (P1) label-adjacency: anchor directly labels the date ("Last Updated: <date>").
    # This is positive evidence ONLY when the date's LOCAL SUBJECT is not a named
    # third-party instrument: a sentence that names an instrument (e.g. "the Act became
    # effective <date>") is a citation even though the anchor abuts the date. We accept
    # the label form when the sentence has NO named instrument, OR the this-document
    # subject is closer to the date than the instrument.
    #
    # ITER 4 HOLE A (P1 gate): a SUBJECT-TYPE instrument noun in the pre-anchor region
    # (e.g. "the Data Processing Addendum became effective on <date>", "the NAI Code of
    # Conduct ... effective on <date>") governs the anchor as its SUBJECT - the date is
    # the INSTRUMENT's date, not the document's. This must block P1 even when a
    # this-document phrase ('this agreement') appears LATER in the sentence, because the
    # primary subject of the effective-date predicate is the instrument, not the document.
    # NOTE: the top-level 'if (not this_doc and _instrument_noun_governs_anchor...)' check
    # already handles the 'no this_doc' branch. This check specifically handles the case
    # where a far-away 'this X' phrase misleadingly sets this_doc=True but the actual
    # subject of the dated clause is a third-party instrument.
    _pre_anchor = sentence[:anchor_start - sent_start]
    if ((_SUBJECT_INSTRUMENT_NOUN_RX.search(_pre_anchor)
            or _INSTRUMENT_COMPOUND_NOUN_RX.search(_pre_anchor))
            and not _this_doc_evidence_in(_pre_anchor)):
        # An instrument-class noun (or German/Dutch compound embedding one) governs the
        # anchor AND no this-document phrase precedes the anchor (a trailing 'this
        # agreement' does not rescue it). ITER 5: compound noun check added for FA2-class
        # German DPA compound words (Auftragsverarbeitungsvertrag embeds 'vertrag').
        return False

    # ITER 4 HOLE C / ITER 5 FA7 FIX: prior-version self-reference check.
    # "This policy replaces the previous Privacy Policy of January 2019" has this-document
    # evidence but the date belongs to the OLD document. The check is position-aware:
    # if the prior-version phrase (replaces/supersedes/wurde ersetzt…) ends BEFORE the
    # date start in the sentence, the date is the referent of the prior-version clause
    # (the old document's date) → demote unconditionally, blocking even P1.
    # If the prior-version phrase starts AFTER the date (FA7: "effective Jan 5, 2026 -
    # replaces version of March 2024"), the date precedes the "replaces" tail → it is
    # the current document's own date; do NOT demote it via P1, but also do not rescue
    # via P2 unless this-document evidence is present.
    # Placed BEFORE P1 so that a label-adjacent anchor on an old-version date (e.g.
    # "version vom 1. Jan 2022" in "wurde ersetzt durch die version vom 1. Jan 2022")
    # is demoted even though it appears label-adjacent. P1 must not override a prior-
    # version demote when the prior-version phrase precedes the date.
    _pv_match = _PRIOR_VERSION_RX.search(sentence)
    _date_start_in_sent = date_pos - sent_start
    if _pv_match:
        pv_end_in_sent = _pv_match.end()
        # Case A: prior-version phrase PRECEDES the date → demote unconditionally.
        # This blocks P1 as well (the date is the old document's, regardless of label).
        if pv_end_in_sent <= _date_start_in_sent:
            return False
        # Case B: prior-version phrase comes AFTER the date → current date is own date.
        # P1 is still allowed to fire (the date is anchored before the "replaces" tail).
        # If P2 (this-document) is absent, also demote conservatively.
        # (P1 check below; P2 check further below will handle the this-doc rescue.)
        _pv_after_date = True
    else:
        _pv_after_date = False

    if (_is_label_adjacent(ntext, anchor_start, anchor_end, date_pos, date_end)
            and _anchor_is_weak_label(ntext, anchor_start, anchor_end, anchor_text,
                                      date_pos, date_end)):
        gap = ntext[anchor_end:date_pos]
        if not _named_instrument_in(gap) and (not instrument_here or doc_closer):
            # P1 fires via label-adjacency. If a prior-version phrase comes AFTER the
            # date but the anchor is a colon-labelled field ("Effective: Oct 1, 2025
            # View previous version") the date IS this document's own date - the tail
            # text is an informational link, not a governing prior-version clause.
            # A colon-rescued weak anchor (or any strong anchor) is sufficient proof.
            # Only when there is no this-doc evidence AND no colon-label rescue do we
            # let the "pv_after_date" tail impose conservatism.
            if _pv_after_date:
                # Check if the anchor has a colon rescue (explicit field label)
                tail = ntext[anchor_end:anchor_end + 3]
                _has_colon_label = tail.lstrip().startswith(":")
                if _has_colon_label or _this_doc_evidence_in(sentence):
                    return True
                # weak anchor, no colon, no this-doc evidence: fall through to pv check
                pass
            else:
                return True

    # Prior-version: if the pv phrase came AFTER the date and no this-doc evidence and
    # no colon-rescued label, the sentence is ambiguous - be conservative and demote.
    if _pv_after_date and not _this_doc_evidence_in(sentence):
        return False

    # (P2) this-document subject anywhere in the sentence, AND the sentence is not
    # PRIMARILY an instrument citation. A document-subject sentence that ALSO names an
    # instrument is rejected ONLY when the instrument is the subject of the dated clause.
    if _this_doc_evidence_in(sentence):
        if not instrument_here:
            return True
        # this-doc phrase present BUT a named instrument also present: accept only if the
        # this-document phrase is closer to the date than the instrument identifier
        # (the date's local subject is the document, not the instrument).
        if _doc_subject_closer_than_instrument(sentence, date_pos - sent_start,
                                               date_end - sent_start):
            return True
        return False

    # (P3) changelog/version-history entry: the document's own revision log. A dated
    # entry under a changelog heading is this-document evidence - UNLESS the entry line
    # itself cites a named instrument.
    if in_changelog and not instrument_here:
        # restrict to the immediate ENTRY line (between newlines) so a far-away instrument
        # citation elsewhere in the doc never blocks a clean changelog entry.
        line_start = ntext.rfind("\n", 0, date_pos) + 1
        line_end = ntext.find("\n", date_end)
        line_end = line_end if line_end != -1 else date_end + 1
        line = ntext[line_start:line_end]
        if not _named_instrument_in(line):
            return True

    # No this-document subject and no clean label => not this document's date.
    return False


def _doc_subject_closer_than_instrument(sentence: str, dpos: int, dend: int) -> bool:
    """Tie-break for sentences carrying BOTH a this-document phrase and a named
    instrument: return True iff the nearest this-document phrase is closer to the date
    than the nearest instrument identifier. This keeps the document's OWN dated clause
    (e.g. 'This policy is effective <date>. It implements Directive 95/46.') while
    rejecting 'This policy complies with Directive 95/46/EC of <date>'.

    ITER 4 HOLE B fix: also include _INSTRUMENT_ACRONYM_RX in the instrument-proximity
    search so that 'CCPA compliance deadline: January 1, 2020\\nThis notice ...' does NOT
    pass (CCPA acronym is the closest instrument marker, 'this notice' is far after the
    date; the doc-subject phrase must be closer than the acronym too)."""
    def _nearest(rx, anchor_pos):
        best = None
        for m in rx.finditer(sentence):
            d = min(abs(m.start() - anchor_pos), abs(m.end() - anchor_pos))
            if best is None or d < best:
                best = d
        return best
    target = (dpos + dend) // 2
    doc_d = _nearest(_THIS_DOC_RX, target)
    inst_d = _nearest(_INSTRUMENT_ID_RX, target)
    body_d = _nearest(_INSTRUMENT_BODY_RX, target)
    # HOLE B: also check acronyms (CCPA/GDPR/...) which name complete instruments
    acro_d = _nearest(_INSTRUMENT_ACRONYM_RX, target)
    inst_min = min([x for x in (inst_d, body_d, acro_d) if x is not None], default=None)
    if doc_d is None:
        return False
    if inst_min is None:
        return True
    return doc_d <= inst_min


# Window (chars) after an anchor in which a date is considered "anchored".
_ANCHOR_WINDOW = 80
_ANCHOR_BACK = 30  # also look slightly BEFORE (e.g. "1 Jan 2025 - effective date")
# Header band: a date within the first _HEADER_CHARS chars (title + first lines) with no
# named-instrument subject is the document's own header date (positive header evidence).
_HEADER_CHARS = 400


def extract_effective_date(cleaned_text: Optional[str],
                           language_hint: Optional[str] = None) -> Dict:
    """Extract the document's authoritative effective date (see module docstring)."""
    empty = {
        "effective_date": None, "date_kind": "unknown", "confidence": 0.0,
        "evidence_snippet": None, "ambiguous": False, "signals": [],
        "all_candidates": [],
    }
    if not cleaned_text or not cleaned_text.strip():
        return empty

    raw = cleaned_text
    ntext = _norm(raw)
    if len(ntext) != len(raw):  # safety: offsets must align
        ntext = raw.lower()

    lang = (language_hint or "").lower() or None
    lang_conv = ("day_first" if lang in _DAYFIRST_LANGS
                 else ("month_first" if lang in _MONTHFIRST_LANGS else None))
    # en is genuinely mixed; do NOT let language alone resolve bare numeric en dates.
    if lang == "en":
        lang_conv = None
    doc_conv = _detect_numeric_convention(ntext)

    signals: List[str] = []
    candidates: List[_Cand] = []

    # ---- anchored search per kind ---------------------------------------- #
    # Pre-detect changelog context so we can adapt per-anchor date selection.
    # We pass a placeholder empty list and re-detect after collecting candidates.
    # For the per-anchor _key, we need a pre-scan just for structure detection.
    _doc_has_changelog = bool(_CHANGELOG_MARKERS_RX.search(ntext))

    rejected_citations = 0
    for kind, rx in (("effective", _RX_EFFECTIVE),
                     ("last_updated", _RX_LASTUPDATED),
                     ("revised", _RX_REVISED)):
        for am in rx.finditer(ntext):
            a_start, a_end = am.start(), am.end()
            win_a = max(0, a_start - _ANCHOR_BACK)
            win_b = min(len(ntext), a_end + _ANCHOR_WINDOW)
            hits = _find_dates_in_span(ntext, raw, win_a, win_b, lang_conv, doc_conv)
            if not hits:
                continue
            # ITER 3 - POSITIVE-EVIDENCE FILTER. Keep only date hits that carry
            # this-document evidence (label-adjacency to THIS anchor, or this-document
            # subject in the sentence). Hits whose sentence subject is a NAMED THIRD-PARTY
            # INSTRUMENT are citations and are dropped. This INVERTS the old "accept unless
            # blocklisted" logic: a date must EARN acceptance, it is no longer accepted by
            # default.
            kept = []
            anchor_text = am.group(0)
            for h in hits:
                iso, prec, amb, pos, snip, via, abs_mend = h
                if _anchored_date_has_doc_evidence(ntext, a_start, a_end, pos, abs_mend,
                                                   in_changelog=_doc_has_changelog,
                                                   anchor_text=anchor_text):
                    kept.append(h)
                else:
                    rejected_citations += 1
            if not kept:
                continue
            signals.append(f"anchor[{kind}]='{am.group(0).strip()}'@{a_start}")
            # choose the date hit CLOSEST to the anchor end, preferring AFTER.
            # FIX 3: in a changelog context, also collect the best date BEFORE the anchor
            # (which is the typical "DATE: anchor description" format in changelogs).
            # We keep both and let the global ranking resolve via ISO recency.
            def _key(h, _a_end=a_end):
                pos = h[3]
                after = pos >= _a_end
                dist = abs(pos - _a_end)
                return (0 if after else 1, dist, -h[1])
            if _doc_has_changelog:
                # In a changelog doc: emit ALL nearby dates as separate candidates so
                # the global ranking (by ISO recency in dated-list mode) can pick the
                # most recent overall. This prevents the "after-anchor" preference from
                # hiding an older date that sits after a more recent anchor.
                for h in kept:
                    iso, prec, amb, pos, snip, via, _abs_mend = h
                    candidates.append(_Cand(iso, kind, prec, amb, pos, snip, True, via))
            else:
                best = sorted(kept, key=_key)[0]
                iso, prec, amb, pos, snip, via, _abs_mend = best
                candidates.append(_Cand(iso, kind, prec, amb, pos, snip, True, via))
    if rejected_citations:
        signals.append(f"rejected {rejected_citations} citation date(s) "
                       f"(named-instrument subject, no this-document evidence)")

    # ---- choose the winner among anchored candidates --------------------- #
    if candidates:
        # FIX 3: in a dated-list (changelog/version-history) context, within a given kind,
        # prefer the MOST RECENT date (highest ISO string) rather than the earliest-positioned
        # one. A lone old entry in a long dated-list must not beat a clearly-current header.
        dated_list = _is_dated_list_context(ntext, candidates)

        def _rank(c: _Cand):
            # changelog context: break ties within same kind by ISO date (most recent wins).
            # Non-changelog: break by position (earliest position = most prominent header).
            recency_key = c.iso if dated_list else ""
            return (_KIND_PRIORITY[c.kind], c.precision, not c.ambiguous,
                    recency_key, -c.pos)
        winner = sorted(candidates, key=_rank, reverse=True)[0]
        if dated_list:
            signals.append(f"dated_list_context: preferring most-recent within kind={winner.kind}")
        conf = _confidence(winner, anchored=True, doc_conv=doc_conv)
        return {
            "effective_date": winner.iso,
            "date_kind": winner.kind,
            "confidence": conf,
            "evidence_snippet": winner.snippet,
            "ambiguous": winner.ambiguous,
            "signals": signals + [f"chosen kind={winner.kind} via={winner.via} "
                                  f"prec={winner.precision} amb={winner.ambiguous}"],
            "all_candidates": [c.as_dict() for c in candidates],
        }

    # ---- NO anchored date. POSITIVE HEADER-POSITION evidence path. ---------- #
    # ITER 5 STRUCTURAL FIX - LABEL-REQUIRED HEADER PATH (supervisor decision).
    # A date in the header band is accepted ONLY when it carries an explicit policy-date
    # anchor LABEL (one of the effective/last_updated/revised anchor phrases) within a
    # short lookback window immediately before the date. Bare/unlabeled dates near the top
    # of the document are NEVER accepted positionally - positional acceptance without a
    # label was the root cause of FA6-class fabrications ("Cookie audit completed: Sep 14,
    # 2023") and FA1-class leaks (TrustArc program leaking via the header path after
    # failing the anchored evidence filter).
    #
    # PC4 compatibility: "Privacy Policy\nEffective: April 30, 2026" → "effective" with
    # a colon label fires in the ANCHORED path above (colon rescues the weak anchor, P1
    # passes), so it never reaches this header fallback. The label-required restriction
    # here only affects the FALLBACK path (no anchored candidates survived the evidence
    # filter). All real header dates that carry a recognized label ("Last updated: …",
    # "Stand: …", "Effective: …", "Date last updated: …") are already caught by the
    # anchored path; this fallback now returns null for anything without a label.
    #
    # Recall cost expectation: near zero - real header dates carry labels. Any real doc
    # that loses its date here is dissected in the recall-cost report.
    # --------------------------------------------------------------------- #
    # We do NOT scan for header dates at all: the label-required design means the header
    # fallback is closed. If the anchored path produced no candidates, the result is null.
    signals.append("no anchored date; label-required header path yields null (no fabrication)")
    return {**empty, "signals": signals}


def _confidence(c: "_Cand", anchored: bool, doc_conv: Optional[str]) -> float:
    """Confidence heuristic. Anchored + unambiguous full date is high; bare/ambiguous low."""
    base = 0.55 if anchored else 0.3
    if anchored:
        base += {"effective": 0.3, "last_updated": 0.25, "revised": 0.2,
                 "unknown": 0.1}.get(c.kind, 0.1)
    base += {3: 0.1, 2: 0.04, 1: 0.0}.get(c.precision, 0.0)
    if c.ambiguous:
        base -= 0.25
    return round(max(0.05, min(0.98, base)), 3)


# Convenience for callers that only want the ISO string.
def effective_date_iso(cleaned_text: Optional[str],
                       language_hint: Optional[str] = None) -> Optional[str]:
    return extract_effective_date(cleaned_text, language_hint)["effective_date"]


# --------------------------------------------------------------------------- #
# Temporal-alignment flag (P0-9 criterion 4). CONSERVATIVE: fires only when BOTH
# sides carry a date and they diverge beyond a config threshold. Never fabricates.
# --------------------------------------------------------------------------- #

ALIGN_DEFAULT_THRESHOLD_DAYS = 365


def _iso_to_date(iso: Optional[str]):
    """Parse an ISO date (YYYY | YYYY-MM | YYYY-MM-DD) to a (date, precision) pair.

    Partial dates are anchored to the FIRST day of the period for delta math, with the
    precision recorded so the caller knows the comparison's granularity."""
    if not iso:
        return None, 0
    parts = iso.split("-")
    try:
        y = int(parts[0])
        m = int(parts[1]) if len(parts) > 1 else 1
        d = int(parts[2]) if len(parts) > 2 else 1
        return _dt.date(y, m, d), len(parts)
    except (ValueError, IndexError):
        return None, 0


# --------------------------------------------------------------------------- #
# Archive temporal-scope policy (P1-10 criterion 3). The DEFAULT is "exclude":
# a web_archive document is OUT-OF-SCOPE for current-pair temporal_mismatch (a 2024
# snapshot must NOT be paired against a 2026 observation as if it were current); the doc
# stays in records, the pair is simply marked out-of-scope. "align" keeps the archive doc
# IN-SCOPE but uses its SNAPSHOT_DATE (not a fetch ts / current effective date) as the
# date that travels into the comparison. The policy is config-driven, never hardcoded.
# --------------------------------------------------------------------------- #
ARCHIVE_SCOPE_EXCLUDE = "exclude"
ARCHIVE_SCOPE_ALIGN = "align"
DEFAULT_ARCHIVE_SCOPE = ARCHIVE_SCOPE_EXCLUDE


def temporal_alignment(site_date: Optional[str], vendor_date: Optional[str],
                       *, threshold_days: int = ALIGN_DEFAULT_THRESHOLD_DAYS,
                       site_fetch_ts: Optional[str] = None,
                       vendor_fetch_ts: Optional[str] = None,
                       site_source_type: str = "direct",
                       vendor_source_type: str = "direct",
                       site_snapshot_date: Optional[str] = None,
                       vendor_snapshot_date: Optional[str] = None,
                       archive_scope: str = DEFAULT_ARCHIVE_SCOPE) -> Dict:
    """Conservative temporal-mismatch adjudication for a site-doc / vendor-doc pair.

    Returns {mismatch: bool, reason: str|None, delta_days: int|None, site_date,
             vendor_date, basis, archive_scope, out_of_scope}. ``mismatch`` is True ONLY
    when BOTH dates are present AND |delta| > threshold_days. Missing either date => no
    mismatch (a side with no evidence never fires - no fabrication).

    P1-10 ARCHIVE INTEGRATION (criterion 3): when EITHER side is source_type=web_archive,
    the ``archive_scope`` policy decides:
      * "exclude" (DEFAULT) - the pair is OUT-OF-SCOPE for current temporal_mismatch (a
        stale archive snapshot must not be paired against a current observation as if
        live). mismatch stays False; out_of_scope=True; the doc remains in records.
      * "align" - the archive side is kept IN-SCOPE but its SNAPSHOT_DATE replaces its
        effective date as the comparison date (the date the archived version actually
        reflects), so the delta is computed against the snapshot, not a fetch ts.
    """
    # --- P1-10: resolve the per-side comparison date + archive scoping --------- #
    site_is_archive = site_source_type == "web_archive"
    vendor_is_archive = vendor_source_type == "web_archive"
    out = {"mismatch": False, "reason": None, "delta_days": None,
           "site_date": site_date, "vendor_date": vendor_date,
           "basis": "effective_dates", "threshold_days": threshold_days,
           "archive_scope": archive_scope, "out_of_scope": False}
    if site_is_archive or vendor_is_archive:
        if archive_scope == ARCHIVE_SCOPE_EXCLUDE:
            out["out_of_scope"] = True
            who = ("site" if site_is_archive else "") + (
                "+vendor" if (site_is_archive and vendor_is_archive)
                else ("vendor" if vendor_is_archive else ""))
            out["reason"] = (
                f"web_archive doc(s) [{who}] OUT-OF-SCOPE for current temporal pair "
                f"(archive_scope=exclude); snapshot not paired against current observation. "
                f"Doc retained in records.")
            out["basis"] = "archive_excluded"
            return out
        # align: use the snapshot date as the archive side's comparison date.
        if site_is_archive and site_snapshot_date:
            site_date = site_snapshot_date
            out["site_date"] = site_date
        if vendor_is_archive and vendor_snapshot_date:
            vendor_date = vendor_snapshot_date
            out["vendor_date"] = vendor_date
        out["basis"] = "archive_aligned_snapshot_date"

    sd, sp = _iso_to_date(site_date)
    vd, vp = _iso_to_date(vendor_date)
    if sd is None or vd is None:
        out["reason"] = ("one or both docs carry no effective-date evidence -> "
                         "no temporal mismatch asserted (conservative)")
        return out
    delta = abs((sd - vd).days)
    out["delta_days"] = delta
    if delta > threshold_days:
        out["mismatch"] = True
        out["reason"] = (f"effective dates {site_date} vs {vendor_date} diverge by "
                         f"{delta} days (> {threshold_days}d threshold)")
    else:
        out["reason"] = (f"effective dates {site_date} vs {vendor_date} within "
                         f"{threshold_days}d ({delta}d) -> aligned")
    return out
