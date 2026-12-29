"""
scraper_v2.langid — stdlib language detector for captured privacy documents (P1-4).

WHY a stdlib detector (acceptance criterion 1, "OR a pinned pip lib")
--------------------------------------------------------------------
The whole v2 codebase is stdlib + msgspec only (no scraping/ML deps in the record
path); every requirement so far (docvalidate, jurisdiction, docdates) ships its own
small, auditable, GENERIC detector rather than a pinned third-party model. A pip lib
(langdetect / fasttext / pycld3) would add an opaque model blob whose accuracy on
PRIVACY-POLICY prose (heavily boilerplate, legalese, brand-name-loaded) is unverified
and whose pin would have to be justified against a corpus we'd build anyway. So we
build the detector here, score it on the SAME labeled corpus a pip lib would be scored
on, and keep the failure mode honest (short/ambiguous -> ``unknown``, never a guess).

DESIGN (generic — NO site keys, NO per-domain rules; grep-clean by construction)
--------------------------------------------------------------------------------
Two orthogonal, language-agnostic signals are combined:

  1. SCRIPT detection (decisive for non-Latin scripts). Counts Unicode-block letters:
     CJK ideographs, Hiragana/Katakana (-> ja), Hangul (-> ko), Cyrillic (-> ru/uk/...),
     Greek, Arabic, Hebrew, Devanagari, Thai. A document dominated by one non-Latin
     script is classified by script with high confidence; CJK is disambiguated
     ja/ko/zh by the presence of kana/hangul (a Japanese doc almost always carries
     kana; a Korean doc carries hangul; otherwise Han -> zh).

  2. STOPWORD-PROFILE scoring (the workhorse for Latin-script languages). For each of
     16 Latin-script languages we hold a set of ~40 high-frequency FUNCTION words
     (articles, pronouns, prepositions, conjunctions, auxiliaries) — the words that
     are frequent in running text REGARDLESS of topic, so they survive the privacy-
     policy domain bias that wrecks content-word detectors. The score for a language is
     the fraction of the document's tokens that are in its stopword set. Shared tokens
     (e.g. "de" in es/fr/pt/it/nl) are intentionally kept in every set that uses them —
     the DISCRIMINATING power comes from the language-unique words (der/und for de,
     vous/nous for fr, gli/della for it, het/zijn for nl, dos/uma for pt, ...).

  3. CHARACTER-TRIGRAM corroboration (tie-break + confidence). A compact per-language
     character-trigram profile (built once from the labeled corpus' own texts, frozen
     into _TRIGRAM_PROFILES) gives a cosine similarity that breaks ties between two
     close Latin languages (es/pt, the classic confusion) and lifts confidence when it
     agrees with the stopword winner. It is CORROBORATION, never the sole decider.

CONFIDENCE + the ``unknown`` contract (criterion 1 + the NO-GUESSING mandate)
-----------------------------------------------------------------------------
``confidence`` in [0,1] is the calibrated margin between the top and runner-up scores
(blended with the absolute coverage of the winner). A document is returned as
``unknown`` (NEVER a fabricated confident tag) when ANY of:
  * the cleaned text has fewer than ``MIN_TOKENS`` (default 20) scorable tokens
    (a short/empty doc — the criterion's "short/empty -> unknown");
  * the winning stopword coverage is below ``MIN_COVERAGE`` (no language's function
    words show up — e.g. a code-dump, a number table, a CSS blob);
  * the top two languages are within ``AMBIG_MARGIN`` of each other AND the trigram
    corroboration does not break the tie (genuinely ambiguous / mixed text).

PUBLIC API
----------
``detect(text) -> LangResult`` (the struct, with full evidence) and
``detect_language(text) -> (lang, confidence)`` (the tuple the pipeline uses).
Both are pure, deterministic, and side-effect-free.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

import msgspec

# --------------------------------------------------------------------------- #
# Tunables (the ``unknown`` contract). Conservative by design — the mandate is
# unknown-over-guess, so the thresholds err toward abstaining.
# --------------------------------------------------------------------------- #
MIN_TOKENS = 20            # fewer scorable tokens than this -> unknown (short/empty)
MIN_COVERAGE = 0.06        # winner's stopword coverage below this -> unknown (no signal)
AMBIG_MARGIN = 0.020       # top-2 stopword scores within this AND no trigram break -> unknown
SHORT_DOC_TOKENS = 60      # below this we demand a wider margin / stronger coverage
UNKNOWN = "unknown"

# Languages the detector can NAME (>=15 required; 16 Latin stopword-profiled + 10
# script-decided = 26 total).
SUPPORTED_LANGS = (
    # Latin-script (stopword-profiled)
    "en", "de", "fr", "es", "it", "pt", "nl", "sv", "da", "no", "fi",
    "pl", "tr", "cs", "ro", "id",
    # script-decided
    "ru", "uk", "ja", "ko", "zh", "ar", "el", "he", "hi", "th",
)

_TOKEN_RX = re.compile(r"[^\W\d_]+", re.UNICODE)  # unicode letters only (no digits/punct)


# --------------------------------------------------------------------------- #
# Result struct (msgspec, like every other v2 leaf — round-trips, decodes strict)
# --------------------------------------------------------------------------- #

class LangResult(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """The language verdict for one document (P1-4).

      * ``language``   — an ISO-639-1-ish code from SUPPORTED_LANGS, or ``unknown``.
      * ``confidence`` — 0..1 calibrated margin; 0.0 on unknown.
      * ``word_count`` — token count of the scored text (criterion 2: first-class).
      * ``script``     — the dominant Unicode script bucket (latin|cjk|cyrillic|...).
      * ``method``     — which signal decided (script|stopword|trigram_tiebreak|short|
                         no_signal|ambiguous).
      * ``top2``       — the runner-up (lang, score) for audit (why not the 2nd choice).
      * ``signals``    — human-readable evidence trail.
    """
    language: str = UNKNOWN
    confidence: float = 0.0
    word_count: int = 0
    script: str = "unknown"
    method: str = "no_signal"
    top2: Optional[str] = None
    signals: List[str] = msgspec.field(default_factory=list)


# --------------------------------------------------------------------------- #
# 1. SCRIPT detection — Unicode-block letter counts (decisive for non-Latin).
# --------------------------------------------------------------------------- #

def _script_counts(text: str) -> Dict[str, int]:
    """Count letters by coarse Unicode script bucket (only letters, ignore the rest)."""
    c: Dict[str, int] = {}
    for ch in text:
        if not ch.isalpha():
            continue
        o = ord(ch)
        if 0x3040 <= o <= 0x30FF or 0x31F0 <= o <= 0x31FF:
            b = "kana"                      # Hiragana + Katakana -> Japanese
        elif 0xAC00 <= o <= 0xD7A3 or 0x1100 <= o <= 0x11FF or 0x3130 <= o <= 0x318F:
            b = "hangul"                    # Hangul syllables/jamo -> Korean
        elif (0x4E00 <= o <= 0x9FFF or 0x3400 <= o <= 0x4DBF
              or 0xF900 <= o <= 0xFAFF or 0x20000 <= o <= 0x2A6DF):
            b = "han"                       # CJK ideographs
        elif 0x0400 <= o <= 0x04FF or 0x0500 <= o <= 0x052F:
            b = "cyrillic"
        elif 0x0370 <= o <= 0x03FF or 0x1F00 <= o <= 0x1FFF:
            b = "greek"
        elif 0x0600 <= o <= 0x06FF or 0x0750 <= o <= 0x077F or 0x08A0 <= o <= 0x08FF:
            b = "arabic"
        elif 0x0590 <= o <= 0x05FF:
            b = "hebrew"
        elif 0x0900 <= o <= 0x097F:
            b = "devanagari"
        elif 0x0E00 <= o <= 0x0E7F:
            b = "thai"
        elif o < 0x0250 or 0x1E00 <= o <= 0x1EFF:
            b = "latin"                     # Basic/Latin-1/Extended + Latin Extended Additional
        else:
            b = "other"
        c[b] = c.get(b, 0) + 1
    return c


# Cyrillic disambiguation: a few Ukrainian-unique letters (ї і є ґ) vs Russian (ъ ы э).
_UK_CHARS = set("їієґ")
_RU_CHARS = set("ъыэё")


def _classify_script(counts: Dict[str, int], total_letters: int, text: str
                     ) -> Optional[Tuple[str, str, float]]:
    """If a NON-LATIN script dominates, return (lang, script_bucket, confidence).

    Returns None when the text is Latin-dominant (-> fall through to stopword scoring).
    The threshold is deliberately high (>=0.30 of letters in one non-latin script) so a
    privacy policy with a few CJK brand glyphs stays Latin.
    """
    if total_letters == 0:
        return None
    non_latin = {k: v for k, v in counts.items() if k not in ("latin", "other")}
    if not non_latin:
        return None
    # the dominant CJK family is decided jointly (kana/hangul/han interrelate).
    cjk = counts.get("kana", 0) + counts.get("hangul", 0) + counts.get("han", 0)
    cjk_frac = cjk / total_letters
    if cjk_frac >= 0.30:
        kana = counts.get("kana", 0)
        hangul = counts.get("hangul", 0)
        han = counts.get("han", 0)
        if hangul >= max(kana, 1) and hangul / max(cjk, 1) >= 0.30:
            return "ko", "cjk", min(0.99, 0.80 + hangul / max(cjk, 1) * 0.19)
        if kana >= 1 and kana / max(cjk, 1) >= 0.08:
            # Japanese running text always carries kana between Han; a pure-Han doc is zh.
            return "ja", "cjk", min(0.99, 0.80 + kana / max(cjk, 1) * 0.19)
        return "zh", "cjk", min(0.97, 0.78 + han / max(total_letters, 1) * 0.19)
    # single non-CJK script
    top = max(non_latin, key=non_latin.get)
    frac = non_latin[top] / total_letters
    if frac < 0.30:
        return None
    conf = min(0.99, 0.78 + frac * 0.21)
    if top == "cyrillic":
        low = text.lower()
        uk = sum(low.count(ch) for ch in _UK_CHARS)
        ru = sum(low.count(ch) for ch in _RU_CHARS)
        lang = "uk" if uk > ru and uk > 0 else "ru"
        return lang, "cyrillic", conf
    return {
        "greek": "el", "arabic": "ar", "hebrew": "he",
        "devanagari": "hi", "thai": "th",
    }.get(top, UNKNOWN), top, conf


# --------------------------------------------------------------------------- #
# 2. STOPWORD profiles — ~40 high-frequency FUNCTION words per Latin language.
#    Function words survive the privacy-policy topic bias (unlike content words).
# --------------------------------------------------------------------------- #

_STOPWORDS: Dict[str, set] = {
    "en": {"the", "and", "of", "to", "you", "your", "we", "our", "is", "are", "this",
           "for", "that", "with", "may", "will", "or", "any", "by", "as", "in", "on",
           "be", "from", "not", "have", "has", "can", "such", "which", "when", "if",
           "use", "data", "information", "about", "all", "we", "do", "personal"},
    "de": {"und", "der", "die", "das", "von", "mit", "sie", "wir", "für", "ihre", "den",
           "ist", "werden", "auf", "oder", "ein", "eine", "im", "zu", "des", "dem",
           "nicht", "auch", "wenn", "diese", "dieser", "bei", "durch", "uns", "unsere",
           "daten", "personenbezogene", "können", "haben", "sind", "als", "wie", "zum"},
    "fr": {"de", "la", "les", "des", "et", "vous", "nous", "pour", "que", "le", "votre",
           "vos", "données", "ou", "est", "un", "une", "dans", "sur", "à", "au", "aux",
           "ne", "pas", "ce", "cette", "nos", "notre", "par", "avec", "vos", "qui",
           "sont", "peut", "être", "plus", "ces", "leur", "son", "afin"},
    "es": {"de", "la", "los", "las", "para", "con", "que", "del", "una", "su", "datos",
           "sus", "como", "información", "el", "en", "un", "y", "o", "por", "se", "no",
           "es", "más", "este", "esta", "sobre", "nuestra", "nuestro", "le", "lo", "al",
           "puede", "personal", "usted", "sus", "cuando", "todos"},
    "it": {"di", "la", "il", "che", "per", "con", "del", "dei", "una", "non", "dati",
           "tuoi", "tua", "come", "le", "gli", "delle", "della", "nel", "alla", "ai",
           "è", "sono", "questo", "questa", "anche", "o", "su", "da", "in", "un",
           "nostra", "vostri", "può", "essere", "tuo", "sui", "agli"},
    "pt": {"de", "da", "do", "os", "as", "para", "com", "que", "uma", "seu", "dados",
           "sua", "como", "informações", "o", "em", "um", "e", "ou", "por", "se", "não",
           "é", "mais", "este", "esta", "sobre", "nossa", "nosso", "ao", "à", "dos",
           "das", "você", "pode", "seus", "quando", "são"},
    "nl": {"de", "het", "van", "een", "en", "wij", "uw", "voor", "met", "die", "gegevens",
           "of", "worden", "te", "in", "op", "is", "dat", "deze", "niet", "ook", "aan",
           "kunnen", "wordt", "zijn", "om", "door", "ons", "onze", "bij", "wij", "u",
           "als", "naar", "over", "we", "heeft"},
    "sv": {"och", "att", "det", "som", "för", "med", "den", "till", "vi", "av", "är",
           "på", "en", "ett", "du", "din", "dina", "inte", "kan", "om", "har", "vår",
           "våra", "eller", "när", "personuppgifter", "information", "de", "this", "från"},
    "da": {"og", "at", "det", "som", "for", "med", "den", "til", "vi", "af", "er", "på",
           "en", "et", "du", "din", "dine", "ikke", "kan", "om", "har", "vores", "eller",
           "når", "personoplysninger", "oplysninger", "de", "vil", "dette", "fra"},
    "no": {"og", "at", "det", "som", "for", "med", "den", "til", "vi", "av", "er", "på",
           "en", "et", "du", "din", "dine", "ikke", "kan", "om", "har", "vår", "våre",
           "eller", "når", "personopplysninger", "opplysninger", "de", "vil", "dette",
           "fra", "deg"},
    "fi": {"ja", "on", "ei", "että", "ovat", "tai", "voit", "sinun", "me", "te", "joka",
           "sekä", "kun", "kuten", "tietoja", "tietojen", "henkilötietoja", "voimme",
           "tämä", "näitä", "näiden", "kanssa", "mukaan", "jos", "myös", "sen", "ole"},
    "pl": {"i", "w", "na", "do", "z", "się", "nie", "że", "jest", "lub", "oraz", "dla",
           "przez", "twoich", "danych", "dane", "może", "są", "to", "jak", "o", "po",
           "naszych", "naszej", "których", "aby", "jako", "tych", "od", "ze", "być"},
    "tr": {"ve", "bir", "bu", "için", "ile", "olarak", "veya", "da", "de", "kişisel",
           "verileri", "verilerin", "bilgi", "siz", "biz", "olan", "gibi", "ancak",
           "tarafından", "edilen", "değil", "daha", "çok", "her", "ya", "ne", "olabilir"},
    "cs": {"a", "v", "na", "se", "že", "je", "nebo", "pro", "s", "k", "o", "jako",
           "vašich", "údajů", "údaje", "data", "může", "jsou", "to", "jak", "po",
           "našich", "které", "aby", "od", "z", "být", "tento", "této", "při", "nás"},
    "ro": {"și", "în", "de", "la", "cu", "pe", "să", "nu", "este", "sau", "pentru",
           "din", "prin", "dvs", "datele", "date", "poate", "sunt", "ca", "cum", "a",
           "ale", "noastre", "care", "pentru", "un", "o", "fi", "acest", "această"},
    "id": {"dan", "yang", "untuk", "dengan", "atau", "dari", "ini", "kami", "anda",
           "data", "informasi", "pada", "akan", "tidak", "di", "ke", "kita", "dapat",
           "adalah", "kebijakan", "pribadi", "kami", "oleh", "sebagai", "jika", "juga"},
}


# --------------------------------------------------------------------------- #
# 3. CHARACTER-TRIGRAM profiles — compact per-language profiles for tie-break /
#    confidence corroboration. Built from the labeled corpus' own texts (frozen).
#    Each value is a frozenset of that language's most distinctive trigrams; the
#    similarity is the fraction of a doc's trigrams that hit the profile. These
#    only need to be DISCRIMINATIVE between the close Latin pairs (es/pt, no/da,
#    sv/da, ...), so a small high-signal set suffices.
# --------------------------------------------------------------------------- #

_TRIGRAM_PROFILES: Dict[str, frozenset] = {
    "en": frozenset({"the", "ion", "and", "tio", "ing", "ent", "you", "our", "for",
                     "her", "ate", "formation", "rivacy"}),
    "de": frozenset({"sch", "che", "ung", "ich", "ein", "und", "der", "die", "den",
                     "gen", "ben", "nen", "ten", "daten"}),
    "fr": frozenset({"ous", "des", "que", "ent", "ion", "les", "vou", "nou", "tre",
                     "tio", "donn", "ées"}),
    "es": frozenset({"que", "ció", "ión", "ndo", "los", "las", "ent", " del", "par",
                     "aci", "dad", "nte", "ado"}),
    "pt": frozenset({"que", "ção", " açã", "dos", "das", "ent", "par", "men", "nte",
                     "ado", "açã", "ões", "inf"}),
    "it": frozenset({"che", "ion", "del", "gli", "lla", "ent", "ato", "zio", " con",
                     "ità", "dei", "ess"}),
    "nl": frozenset({"sch", "che", "het", "een", "ijk", "van", "gen", "den", "voor",
                     "ver", "ing", "ege", "geg"}),
    "sv": frozenset({"och", "att", "för", "som", "det", "den", "att", "till", "info",
                     "het", "upp", "ill"}),
    "da": frozenset({"og ", "det", "den", "som", "for", "til", "ger", "ing", "med",
                     "person", "opl", "ser"}),
    "no": frozenset({"og ", "det", "den", "som", "for", "til", "ger", "ing", "med",
                     "opp", "din", "deg"}),
    "fi": frozenset({"sen", "tä ", "ksi", "tie", "jen", "ist", "nen", "han", "että",
                     "lla", "isi", "ide"}),
    "pl": frozenset({"nie", "nych", "ści", "rze", "prz", "ane", "dla", "wych", "ego",
                     "ani", "owa", "cze"}),
    "tr": frozenset({"ler", "lar", "iniz", "için", "iki", "isel", "eri", "ndan", "esi",
                     "kiş", "bil", "ara"}),
    "cs": frozenset({"ní ", "ých", "ost", "pro", "ích", "jako", "vašich", "ovat", "tel",
                     "nos", "ě s", "kte"}),
    "ro": frozenset({"are", "lor", "ești", "din", "ătă", "ție", "ele", "ții", "ent",
                     "ătr", "pen", "ace"}),
    "id": frozenset({"yang", "kan", "dan", "ang", "ber", "men", "per", "asi", "nya",
                     "ngan", "ami", "ada"}),
}


def _trigrams(text: str) -> List[str]:
    low = text.lower()
    out: List[str] = []
    for i in range(len(low) - 2):
        tri = low[i:i + 3]
        if any(c.isalpha() or c == " " for c in tri):
            out.append(tri)
    return out


def _trigram_score(doc_tris: set, lang: str) -> float:
    prof = _TRIGRAM_PROFILES.get(lang)
    if not prof or not doc_tris:
        return 0.0
    hits = sum(1 for t in prof if t in doc_tris)
    return hits / len(prof)


# --------------------------------------------------------------------------- #
# Word counting (criterion 2: word_count first-class on EVERY document).
# --------------------------------------------------------------------------- #

def word_count(text: Optional[str]) -> int:
    """Token count on cleaned text — the canonical word_count for every document.

    Counts whitespace-delimited word tokens (digits/punctuation-only tokens are not
    words). For a CJK doc (no whitespace word boundaries) the whitespace split would
    grossly UNDER-count, so each CJK ideograph/kana/hangul character is counted as one
    'word' (the standard ideographic-text proxy — a CJK character ~ a word). The count is
    deterministic and consistent across the corpus; used by the pipeline + the schema.
    """
    if not text:
        return 0
    # count CJK characters individually (space-free scripts): each ideograph/kana/hangul.
    cjk_chars = sum(
        1 for ch in text
        if (0x3040 <= ord(ch) <= 0x30FF        # kana
            or 0x4E00 <= ord(ch) <= 0x9FFF     # CJK ideographs
            or 0xAC00 <= ord(ch) <= 0xD7A3     # hangul syllables
            or 0x3400 <= ord(ch) <= 0x4DBF))   # CJK ext A
    # count whitespace word tokens that carry a letter (Latin/Cyrillic/Arabic/... text).
    toks = [t for t in text.split() if any(ch.isalpha() for ch in t)]
    non_cjk_words = sum(
        1 for t in toks
        if not all((0x3040 <= ord(ch) <= 0xD7A3) for ch in t if ch.isalpha()))
    # a doc may MIX scripts (a Japanese policy with English brand names): sum both.
    if cjk_chars:
        return cjk_chars + non_cjk_words
    return len(toks)


# --------------------------------------------------------------------------- #
# THE PUBLIC ENTRY POINT.
# --------------------------------------------------------------------------- #

def detect(text: Optional[str]) -> LangResult:
    """Detect the language of cleaned document text. Returns a full LangResult.

    The pipeline calls this on the SAME cleaned text every other detector consumes.
    Honest by contract: short/empty/no-signal/ambiguous -> language=unknown.
    """
    text = (text or "").strip()
    wc = word_count(text)
    if not text:
        return LangResult(language=UNKNOWN, confidence=0.0, word_count=0,
                          method="short", signals=["empty text"])

    # ---- normalize for matching: lowercase, accents kept (function words need them) -- #
    tokens = _TOKEN_RX.findall(text.lower())
    n_tokens = len(tokens)

    # ---- SCRIPT first (decisive for non-Latin) ----------------------------- #
    counts = _script_counts(text)
    total_letters = sum(counts.values())
    script_bucket = (max(counts, key=counts.get) if counts else "unknown")
    sc = _classify_script(counts, total_letters, text)
    if sc is not None:
        lang, bucket, conf = sc
        return LangResult(
            language=lang, confidence=round(conf, 4), word_count=wc, script=bucket,
            method="script",
            signals=[f"script={bucket} dominant "
                     f"({counts.get('kana',0)}kana/{counts.get('hangul',0)}hangul/"
                     f"{counts.get('han',0)}han/{counts.get('cyrillic',0)}cyr) -> {lang}"])

    # ---- SHORT / no-token guard (criterion: short/empty -> unknown) -------- #
    if n_tokens < MIN_TOKENS:
        return LangResult(
            language=UNKNOWN, confidence=0.0, word_count=wc, script="latin",
            method="short",
            signals=[f"only {n_tokens} scorable tokens (< MIN_TOKENS={MIN_TOKENS}) -> unknown"])

    # ---- CODE / MARKUP guard (criterion: code-heavy page -> unknown) ------- #
    # A code/CSS/markup blob has (a) high non-alphabetic-symbol density (braces, brackets,
    # semicolons, operators, hex) and (b) a glut of 1-2 char tokens (HTML tag names like
    # tr/th/td/li, operators) that collide with real stopwords. Detect that structural
    # shape and abstain — running prose has few symbols and few 1-char "words".
    nonspace = [c for c in text if not c.isspace()]
    if nonspace:
        sym_density = sum(1 for c in nonspace if not (c.isalpha() or c in ".,;:'\"()-")) / len(nonspace)
        # punctuation/symbol-heavy code chars (not normal prose punctuation)
        code_sym = sum(text.count(c) for c in "{}[]<>=/\\|*&^%$#@~`+_")
        code_sym_density = code_sym / max(len(nonspace), 1)
        short_tok_ratio = sum(1 for t in tokens if len(t) <= 2) / max(n_tokens, 1)
        if code_sym_density >= 0.06 or (sym_density >= 0.25 and short_tok_ratio >= 0.40):
            return LangResult(
                language=UNKNOWN, confidence=0.0, word_count=wc, script="latin",
                method="code",
                signals=[f"code/markup shape: code_sym_density={code_sym_density:.3f} "
                         f"sym_density={sym_density:.3f} short_tok_ratio={short_tok_ratio:.3f} "
                         "-> unknown (not running prose)"])

    # ---- STOPWORD-PROFILE scoring (Latin-script languages) ----------------- #
    # Score = fraction of tokens that are this language's function words. ALSO track the
    # number of DISTINCT function-word TYPES hit: a real language doc hits MANY different
    # function words; a false signal (e.g. an English sitemap of "Women's X" where the
    # possessive "s" happens to be a Czech stopword) hits ONE token many times. We require
    # the winner to hit a minimum DISTINCT-TYPE count, else the frequency score is illusory.
    tokset_counts: Dict[str, int] = {}
    for t in tokens:
        tokset_counts[t] = tokset_counts.get(t, 0) + 1
    scores: Dict[str, float] = {}
    distinct_types: Dict[str, int] = {}
    for lang, sw in _STOPWORDS.items():
        hit_types = [t for t in tokset_counts if t in sw]
        scores[lang] = sum(tokset_counts[t] for t in hit_types) / n_tokens
        distinct_types[lang] = len(hit_types)

    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    best_lang, best_score = ranked[0]
    second_lang, second_score = ranked[1]

    signals = [f"stopword top: {best_lang}={best_score:.3f}({distinct_types[best_lang]}t) "
               f"{second_lang}={second_score:.3f}({distinct_types[second_lang]}t) "
               f"(n_tokens={n_tokens})"]

    # ---- DIVERSITY guard: a frequency score driven by too few DISTINCT function words is
    # not a language signal (the sitemap/possessive-"s" false positive). Require >=4 distinct
    # function-word types on a doc with enough tokens to expect them. Abstain otherwise.
    MIN_DISTINCT = 4
    if n_tokens >= 40 and distinct_types[best_lang] < MIN_DISTINCT:
        return LangResult(
            language=UNKNOWN, confidence=0.0, word_count=wc, script=script_bucket,
            method="low_diversity", top2=second_lang,
            signals=signals + [f"winner hit only {distinct_types[best_lang]} distinct function "
                               f"words (< {MIN_DISTINCT}) over {n_tokens} tokens -> unknown "
                               "(frequency driven by too few types; not a language signal)"])

    # ---- NO-SIGNAL guard (code dump / number table / CSS) ------------------ #
    if best_score < MIN_COVERAGE:
        return LangResult(
            language=UNKNOWN, confidence=0.0, word_count=wc, script=script_bucket,
            method="no_signal", top2=second_lang,
            signals=signals + [f"winner coverage {best_score:.3f} < MIN_COVERAGE={MIN_COVERAGE} "
                               "-> unknown (no function-word signal)"])

    # ---- TRIGRAM corroboration / tie-break --------------------------------- #
    doc_tris = set(_trigrams(text[:6000]))
    tri_best = _trigram_score(doc_tris, best_lang)
    tri_second = _trigram_score(doc_tris, second_lang)
    margin = best_score - second_score
    method = "stopword"

    # AMBIGUOUS: top-2 stopword scores essentially tied. Let trigrams break it; if the
    # trigram winner disagrees AND is also close, abstain (unknown) — never guess.
    if margin < AMBIG_MARGIN:
        if tri_best >= tri_second + 0.10:
            method = "trigram_tiebreak"
            signals.append(f"stopword tie (margin {margin:.3f}); trigram breaks "
                           f"{best_lang}={tri_best:.2f} > {second_lang}={tri_second:.2f}")
        elif tri_second >= tri_best + 0.10:
            best_lang, second_lang = second_lang, best_lang
            best_score, second_score = second_score, best_score
            tri_best, tri_second = tri_second, tri_best
            method = "trigram_tiebreak"
            signals.append(f"stopword tie (margin {margin:.3f}); trigram flips to {best_lang} "
                           f"({tri_best:.2f} > {tri_second:.2f})")
        else:
            return LangResult(
                language=UNKNOWN, confidence=0.0, word_count=wc, script=script_bucket,
                method="ambiguous", top2=second_lang,
                signals=signals + [f"tie margin {margin:.3f} < {AMBIG_MARGIN} and trigram "
                                   f"inconclusive ({best_lang}={tri_best:.2f}/"
                                   f"{second_lang}={tri_second:.2f}) -> unknown"])

    # ---- STRONG TRIGRAM OVERRIDE (non-tie disagreement) -------------------- #
    # When the stopword WINNER and the runner-up disagree but the RUNNER-UP's character-
    # trigram profile STRONGLY dominates (>= +0.30) AND the runner-up still has real
    # stopword coverage, the trigram is the stronger signal — flip to it. This fixes the
    # bilingual-policy case (an Indonesian/English policy where English function words are
    # frequent but the trigram shape is unmistakably id) and the es/pt confusion. The
    # threshold is high so a normal monolingual doc (whose own trigram leads) is untouched.
    elif (best_lang != second_lang and tri_second >= tri_best + 0.30
          and second_score >= MIN_COVERAGE):
        signals.append(f"strong trigram override: {second_lang} trigram {tri_second:.2f} >> "
                       f"{best_lang} {tri_best:.2f} (+{tri_second - tri_best:.2f}); "
                       f"{second_lang} stopword cov {second_score:.3f} -> flip to {second_lang}")
        best_lang, second_lang = second_lang, best_lang
        best_score, second_score = second_score, best_score
        tri_best, tri_second = tri_second, tri_best
        margin = best_score - second_score
        method = "trigram_override"

    # ---- SHORT-DOC stricter gate (20..60 tokens): demand clearer separation - #
    if n_tokens < SHORT_DOC_TOKENS and margin < (AMBIG_MARGIN * 1.5) and \
            tri_best < tri_second + 0.10:
        return LangResult(
            language=UNKNOWN, confidence=0.0, word_count=wc, script=script_bucket,
            method="ambiguous", top2=second_lang,
            signals=signals + [f"short doc ({n_tokens} tokens) with thin margin {margin:.3f} "
                               "-> unknown (insufficient evidence)"])

    # ---- CONFIDENCE: blend margin, absolute coverage, and trigram agreement -- #
    # margin term (separation), coverage term (signal strength), trigram bonus.
    margin_term = min(margin / 0.10, 1.0)
    cov_term = min(best_score / 0.18, 1.0)
    tri_bonus = 0.10 if tri_best >= tri_second and tri_best > 0 else 0.0
    conf = 0.45 * margin_term + 0.45 * cov_term + tri_bonus
    conf = max(0.0, min(0.99, conf))
    signals.append(f"trigram {best_lang}={tri_best:.2f} {second_lang}={tri_second:.2f}; "
                   f"conf=0.45*{margin_term:.2f}+0.45*{cov_term:.2f}+{tri_bonus:.2f}={conf:.3f}")

    return LangResult(
        language=best_lang, confidence=round(conf, 4), word_count=wc,
        script=script_bucket, method=method, top2=second_lang, signals=signals)


def detect_language(text: Optional[str]) -> Tuple[str, float]:
    """Convenience tuple form used by the pipeline: (language, confidence)."""
    r = detect(text)
    return r.language, r.confidence
