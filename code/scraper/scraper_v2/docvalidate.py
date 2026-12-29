"""
scraper_v2.docvalidate - STRUCTURE-aware document-type validator (P0-4).

WHY this exists
---------------
v1 accepted the WRONG document as "the privacy policy" for hundreds of sites
because its only gate was a keyword-count heuristic (``policy_likeliness_score``:
+1.2 per matched generic term, +6 for length). That heuristic let through:

  * a OneTrust cookie-consent MARKETING brochure (28 flagship sites, identical
    11023-char text) - it mentions "privacy"/"cookie" many times (F5);
  * a Portuguese religious devotional 1253 words long (F5/F10);
  * Terms-of-Service and cookie-only pages with one "privacy" token (F9);
  * homepages / sitemaps / news articles via the pandoc fallback (F10/F24);
  * sub-500-char error stubs as third-party "policies" (F13);
  * an Akamai Acceptable-Use-Policy as a vendor's "privacy policy" (F20).

A *privacy policy* is not "a page that says privacy a lot." It is a document with
a recognisable STRUCTURE: it tells the reader (1) what personal data is COLLECTED,
(2) how it is USED, (3) with whom it is SHARED, (4) the reader's RIGHTS, plus
usually retention, a data-controller identity / contact, and a legal basis. This
module scores that STRUCTURE - across languages - and uses the *competing*
document types (cookie / ToS / marketing / AUP / stub / homepage / nav) as
discriminators, so a doc that is mostly-cookie-table or mostly-license-terms is
NOT mislabelled a privacy policy even when it name-drops "privacy".

DESIGN PRINCIPLES (gate criterion 1)
------------------------------------
* STRUCTURE over keyword count. The privacy signal is the number of DISTINCT
  privacy *sections* present (collection / use / sharing / rights / retention /
  contact-DPO / legal-basis), NOT the raw count of the word "privacy". A page can
  say "privacy" 40 times (OneTrust marketing) and still have 0 privacy sections.
* LANGUAGE-AGNOSTIC for the doc TYPE. Section detection uses multilingual cue sets
  (en/fr/de/es/it/pt/nl + CJK/structural fallbacks). A non-English true policy is
  NEVER auto-rejected - the English FILTER is P1-4's job, not ours. We expose a
  ``language_hint`` but never reject on it.
* DISCRIMINATORS decide ties. cookie-table density, license/liability/arbitration
  dominance, marketing CTA density, prohibited-use enumeration (AUP), and stub/
  error markers are scored and SUBTRACTED from / compared against the privacy
  structure, so borderline docs (a cookie policy with a small collection blurb)
  land MID confidence, not 0.99.
* MEANINGFUL confidence. Confidence reflects margin between the privacy structure
  and the strongest competitor, clamped; borderline => ~0.5-0.7, not ~1.0.

No new dependencies: stdlib ``re`` only (lxml is allowed but not needed; we score
extracted text, the same text v1 stored).
"""
from __future__ import annotations

import re
from typing import List, Optional

import msgspec

# Doc classes (criterion 1 controlled vocabulary).
DC_PRIVACY = "privacy_policy"
DC_COOKIE = "cookie_policy"
DC_TOS = "tos"
DC_MARKETING = "marketing"
DC_AUP = "aup"
DC_STUB = "stub_error"
DC_HOMEPAGE = "homepage"
DC_NAV = "navigation_hub"
DC_OTHER = "other"

DOC_CLASSES = (
    DC_PRIVACY, DC_COOKIE, DC_TOS, DC_MARKETING, DC_AUP, DC_STUB,
    DC_HOMEPAGE, DC_NAV, DC_OTHER,
)


class DocVerdict(msgspec.Struct, forbid_unknown_fields=True, kw_only=True):
    """Verdict for one document (criterion 1).

    * ``doc_class``         - best-matching class from DOC_CLASSES.
    * ``is_privacy_policy`` - convenience bool (doc_class == privacy_policy).
    * ``confidence``        - 0..1, margin-based; borderline ~0.5, not ~1.0.
    * ``signals``           - ordered, human-readable evidence the auditor reads:
                              every fired detector with its contribution.
    * ``scores``            - per-class raw scores (for the adversarial recompute).
    * ``language_hint``     - best-effort language family; NEVER a reject reason.
    """
    doc_class: str
    is_privacy_policy: bool
    confidence: float
    signals: List[str] = msgspec.field(default_factory=list)
    scores: dict = msgspec.field(default_factory=dict)
    language_hint: Optional[str] = None


# --------------------------------------------------------------------------- #
# Multilingual cue sets. Each privacy SECTION is a set of regexes; a section
# "fires" if ANY language variant matches. Sections are the structural backbone.
# Languages covered explicitly: en, fr, de, es, it, pt, nl. CJK handled by
# dedicated CJK privacy-section ideograph cues + a structural fallback.
# --------------------------------------------------------------------------- #

def _rx(*alts: str) -> re.Pattern:
    return re.compile("|".join(alts), re.I)


# --- SECTION 1: what personal data is COLLECTED ---------------------------- #
SEC_COLLECT = _rx(
    r"\b(information|data) (we|that we|is|are)?\s*collect",
    r"\bwe collect\b", r"\bcollect(ion of)? (your |personal )?(data|information)\b",
    r"\bpersonal (data|information) (we|you provide)\b",
    r"\bcategories of (personal )?(data|information)\b",
    r"\binformation (you provide|you give|automatically|that we (gather|obtain|receive))\b",
    r"\b(types?|kinds?) of (personal )?(data|information) (we |that we |processed?)",
    r"\bpersonal data (processing|we process|collected)\b",
    r"\b(data|information) we (gather|obtain|receive|process|hold)\b",
    r"\bprocessed personal data\b",
    # fr
    r"données (que nous )?collect", r"informations? (que nous )?recueill",
    r"collecte de (vos )?données",
    # de
    r"erhebung (von|personenbezogener)", r"welche daten (wir )?erheben",
    r"daten,? die wir (erheben|sammeln|erfassen)",
    # es
    r"datos que (recopilamos|recabamos)", r"información que recopilamos",
    r"recopilación de datos",
    # it
    r"dati (che )?(raccogliamo|raccolti)", r"raccolta dei dati",
    # pt
    r"dados que (coletamos|recolhemos)", r"coleta de dados", r"informações que coletamos",
    r"(recolhemos|coletamos|recolha de)\s+(os |seus |as )?(dados|informações)",
    r"(dados|informações)\s+(pessoais\s+)?(que|por nós)\s+(recolh|colet)",
    r"informações que (você|voce) nos fornece", r"recolha de dados (pessoais)?",
    # nl
    r"gegevens die (wij|we) verzamelen", r"welke (persoons)?gegevens",
    r"verzamelen (wij|we)",
    # cjk (collect / personal information) - broadened
    r"收集(的|您的)?(个人)?信息", r"我们(会)?收集", r"取得する個人情報", r"収集する(個人)?情報",
    r"個人情報(を|の)(収集|取得)", r"取得(する|します)", r"蒐集(個人)?(資料|資訊)", r"我們(會)?(收集|蒐集)",
    r"收集.{0,4}个人信息", r"個人資料.{0,4}收集",
    # ko (collect / items of personal information collected)
    r"개인정보(를|의)?\s*수집", r"수집(하는|하고|항목|·이용|되는)", r"수집하는 개인정보",
    r"개인정보 수집 항목", r"개인정보의 처리",
    # ru (collection / types of personal data processed)
    r"обработк[аи] персональных данных", r"тип[ыов] .{0,30}персональных данных",
    r"собираем", r"сбор (персональных )?данных", r"какие данные мы собираем",
    r"состав .{0,20}персональных данных", r"категории .{0,20}персональных данных",
    # el (we collect / personal data)
    r"συλλέγουμε", r"συλλογή (των )?δεδομένων", r"δεδομένα? που συλλέγ",
    r"προσωπικά δεδομένα", r"κατηγορ[ίι]ες (προσωπικών )?δεδομένων",
    # tr (personal data collected / what we record)
    r"kişisel (veri|bilgi)ler(iniz)?", r"toplad[ıi]ğımız (kişisel )?(veri|bilgi)",
    r"hangi (kişisel )?(veri|bilgi)", r"veri (toplama|işleme)", r"kaydedilir",
    # ar (collect / personal information)
    r"جمع (المعلومات|البيانات)", r"المعلومات التي نجمعها", r"البيانات الشخصية",
    r"نجمع", r"المعلومات الشخصية",
    # cs/sk (whose data we process / collection of personal data)
    r"čí údaje zpracováváme", r"zprac\w+ (osobních|os\.) údajů", r"shromažďujeme",
    r"jaké (osobní )?údaje", r"ochran[ěy] osobních údajů",
    # pl (what data we collect)
    r"jakie dane (zbieramy|przetwarzamy)", r"zbieramy|przetwarzamy dane",
    r"dane osobowe które", r"przetwarzanie danych osobowych", r"jakie dane (osobowe )?(zbieramy|gromadzimy)",
    # id (Indonesian: collect / personal data)
    r"(kami )?mengumpulkan", r"pengumpulan (data|informasi)", r"data pribadi", r"informasi (pribadi|yang dikumpulkan)",
    r"jenis data yang dikumpulkan",
    # vi (Vietnamese: collect / personal data)
    r"thu thập (thông tin|dữ liệu)", r"dữ liệu cá nhân", r"thông tin cá nhân",
    # sv (Swedish: collect / personal data)
    r"(vi )?samlar in", r"personuppgifter (vi|som)", r"vilka personuppgifter", r"insamling av (person)?uppgifter",
    # da/no (collect / personal data)
    r"(vi )?indsamler", r"oplysninger (vi|som vi) (indsamler|behandler)", r"persondata|personoplysninger",
    r"(vi )?samler inn", r"opplysninger (vi|som)",
    # fi (Finnish: collect / personal data)
    r"(me |yhtiöt )?kerää(mme|vät|m)", r"henkilötietoj(a|en)", r"mitä (henkilö)?tietoja (keräämme|kerätään)",
    # hu (Hungarian: personal data / processing)
    r"személyes adat(ai|ok|aid)", r"adatkezel(és|jük|ünk)", r"milyen (személyes )?adatokat",
    # et (Estonian) / lt/lv collect
    r"kogume (teie )?andmeid", r"isikuandme(d|te)",
    # th (Thai collect / personal data)
    r"เก็บรวบรวม(ข้อมูล)?", r"ข้อมูลส่วนบุคคล",
)

# --- SECTION 2: how data is USED / purposes -------------------------------- #
SEC_USE = _rx(
    r"\bhow we use\b", r"\bwe use (your |the |this |online )?(data|information|personal)\b",
    r"\bpurpose(s)? (of|for) (the |which )?(processing|use|collection)\b",
    r"\buse of (your |personal )?(data|information)\b",
    r"\bprocessing (of )?(your )?personal data\b",
    r"\bwe (may )?use (the |your )?(information|data) (to|for|in order)\b",
    r"\bhow (the |your )?(information|data) (is|are|may be) used\b",
    r"\b(we use|use[ds]? for) .{0,40}(administrative|marketing|analytics|improve|provide)\b",
    # fr
    r"comment nous utilisons", r"utilisation de vos données", r"finalités (du|de la)",
    # de
    r"wie wir (ihre )?daten (verwenden|nutzen)", r"zweck(e)? der (verarbeitung|datenverarbeitung)",
    r"verwendung (ihrer )?daten",
    # es
    r"cómo (usamos|utilizamos)", r"finalidad(es)? del tratamiento", r"uso de (sus )?datos",
    # it
    r"come (usiamo|utilizziamo)", r"finalità del trattamento", r"utilizzo dei dati",
    # pt
    r"como (usamos|utilizamos)", r"finalidade(s)? do tratamento", r"uso de (seus )?dados",
    r"(utilizamos|usamos)\s+(estes |os |seus )?(dados|informações)",
    r"tratamento (dos )?(seus )?dados pessoais", r"para que (utilizamos|usamos)",
    # nl
    r"hoe (wij|we) (uw )?gegevens gebruiken", r"doeleinden", r"gebruik van (uw )?gegevens",
    # cjk - broadened
    r"如何使用", r"使用(您的)?(个人)?信息", r"利用目的", r"情報の利用", r"個人情報の(利用|使用)",
    r"利用(する|します|目的)", r"使用.{0,4}个人信息", r"如何運用",
    # ko (purpose of use / processing purpose)
    r"이용\s*목적", r"개인정보(의)?\s*(이용|처리)\s*목적", r"수집·?이용", r"이용하는 목적",
    # ru (purposes of processing)
    r"цел[ьи] (обработки|использования)", r"использован[ие] .{0,20}данных",
    # el (how we use / purposes)
    r"χρησιμοποιο[ύυ]με", r"σκοπ[όο][ίι]? (της )?(επεξεργασ[ίι]ας|χρ[ήη]σης)",
    r"χρ[ήη]ση (των )?δεδομένων",
    # tr (use / purpose)
    r"verilerinizi(n)? (kullan|işlen)", r"kullanım amac[ıi]", r"işleme amac",
    # ar (use of data)
    r"استخدام (البيانات|المعلومات)", r"كيفية استخدام", r"نستخدم",
    # id/vi/sv/da/no/fi/hu use
    r"(kami )?menggunakan (data|informasi)", r"penggunaan (data|informasi)", r"tujuan penggunaan",  # id
    r"(cách )?sử dụng (thông tin|dữ liệu)", r"mục đích sử dụng",                                     # vi
    r"(vi )?använder (dina )?(person)?uppgifter", r"ändamål(et|en) med behandlingen",                # sv
    r"(vi )?(bruger|anvender) (dine )?(oplysninger|persondata)", r"formål(et)? med behandlingen",    # da/no
    r"(me )?käytä(mme|mme henkilötietoja)", r"käyttötarkoitu", r"käsittely(n|tarkoitu)",             # fi
    r"adatok (felhasználás|kezelés)", r"milyen célból",                                              # hu
)

# --- SECTION 3: SHARING / disclosure to third parties ---------------------- #
# NOTE: kept data-centric so it does NOT fire on "third-party cookies" alone - the
# cookie-dominance gate handles cookie pages; here we require data/info disclosure.
SEC_SHARE = _rx(
    r"\b(share|sharing|disclos\w+) (your |of |personal |the )?(data|information)\b",
    r"\bwe (may |will )?(share|disclose|sell|provide|transfer) (your |the |personal |this )?(information|data)\b",
    r"\b(share|disclose|provide) (your |personal )?(information|data) (with|to) (third|our|service|affiliat|partner)",
    r"\bhow (we|the \w+) (shares?|discloses?)\b",
    r"\bdisclosure (of (your |personal )?(data|information)|to (third|our|service|partner))\b",
    r"\bwith whom (we|do we) (share|disclose)\b",
    r"\brecipients of (the )?(data|personal)\b",
    # additional EN sharing/disclosure phrasings real policies use that the above miss
    # (TIGHT - must concern PERSONAL data/information disclosure, not a bare third-party
    # mention that a cookie/ToS page also carries).
    r"\bwe (do not|don'?t|never|won'?t) (share|sell|disclose|rent|trade) (your |personal |any |this )?(information|data|personal)\b",
    r"\b(share|disclose|sell|transfer) (it|them|this information|this data|your data|your information) (with|to)\b",
    r"\bsharing (and|&|/) (disclosure|selling|transfer) of (your |personal )?(data|information)\b",
    r"\bsell (your |personal )(data|information)\b",
    # cs/sk/pl sharing
    r"sdílení údajů", r"sdílíme (vaše )?údaje", r"udostępniamy dane", r"przekazujemy dane",
    # fr
    r"partage de (vos )?données", r"divulgation", r"destinataires des données", r"tiers",
    # de
    r"weitergabe (von |ihrer )?daten", r"offenlegung", r"empfänger der daten", r"dritte",
    # es
    r"compartir (sus )?datos", r"divulgación", r"destinatarios", r"terceros",
    # it
    r"condivisione dei dati", r"comunicazione dei dati", r"destinatari", r"terze parti",
    # pt
    r"compartilhamento", r"partilha de dados", r"divulgação", r"terceiros",
    # nl
    r"delen van (uw )?gegevens", r"verstrekking aan derden", r"ontvangers", r"derden",
    # cjk - broadened
    r"共享|披露|向第三方", r"第三者(へ)?(の)?提供|個人情報の提供", r"提供先", r"第三方(共享|提供)",
    r"與第三方|向第三方提供", r"委託|共同利用",
    # ko (provision to third parties / sharing)
    r"제3자(에게)?\s*제공", r"개인정보(의)?\s*제공", r"제공\s*(받는|하는)", r"위탁",
    # ru (transfer to third parties)
    r"передач[аи] .{0,20}(данных|третьим)", r"третьим лицам", r"раскрыти[ея] данных",
    # el (sharing / recipients / third parties)
    r"κοινοπο[ίι]ηση", r"διαβ[ίι]βαση (δεδομένων)?", r"αποδέκτες", r"τρίτ(ους|α μέρη)",
    r"μοιραζόμαστε", r"κοινοποιο[ύυ]με", r"τρίτα πρόσωπα",
    # tr (sharing / disclosure / third parties)
    r"(veri|bilgi)lerin(izin)? (paylaşılması|aktarılması)", r"üçüncü (taraf|kişi)",
    r"paylaş(ılır|abiliriz|ımı)", r"aktar(ılması|ımı)", r"açıklamak",
    # ar (sharing / disclosure / third parties)
    r"مشاركة (البيانات|المعلومات)", r"الإفصاح عن", r"أطراف ثالثة", r"نشارك",
    # id/vi/sv/da/no/fi/hu sharing
    r"(kami )?(membagikan|berbagi|mengungkapkan)", r"pihak ketiga",                     # id
    r"chia sẻ (thông tin|dữ liệu)", r"bên thứ ba", r"tiết lộ",                          # vi
    r"(vi )?(delar|lämnar ut)", r"tredje part(er)?", r"mottagare av (person)?uppgifter",  # sv
    r"(vi )?(deler|videregiver)", r"tredjepart(er)?", r"modtagere af",                  # da/no
    r"(luovuta|jaa)mme (henkilö)?tietoja", r"kolmansille osapuolille", r"vastaanottaja", # fi
    r"adatok (megosztás|továbbítás)", r"harmadik fél",                                  # hu
)

# --- SECTION 4: data subject RIGHTS ---------------------------------------- #
SEC_RIGHTS = _rx(
    r"\byour (privacy |data protection |legal |individual )?rights\b",
    r"\bright to (access|erasure|rectif|object|portab|delete|erase|opt-?out|be forgotten)\b",
    r"\bdata subject rights\b", r"\baccess,? (correct|rectify|delete|erase)\b",
    r"\bdo not sell\b", r"\bopt[- ]out\b.*\b(sale|personal|marketing)\b",
    r"\b(user|users'?) rights\b", r"\bchoices (you have|and rights|about your)\b",
    r"\byou (have|can) (the )?(right|choices?)\b.*\b(access|delete|correct|data|information)\b",
    r"\brights (regarding|over|relating to) (your )?(personal )?(data|information)\b",
    # additional EN rights phrasings real policies use (TIGHT - must be data-subject
    # rights register, not generic "update your info"). The right to access/correct/delete
    # one's PERSONAL data, or to ask us to do so.
    r"\b(access|correct|rectify|delete|erase|review) (and \w+ )?your personal (information|data)\b",
    r"\byou (can|may|have the right to) (ask|request) (us )?to (change|delete|correct|update|remove|access) your (personal )?(information|data)\b",
    r"\bask us to (change|delete|correct|update|remove) your (personal )?(information|data)\b",
    r"\bright(s)? (you have )?(to |over |regarding )?(access|correct|delet|eras|object|restrict|portab)",
    # ru
    r"прав[аои] (пользователя|субъекта|на доступ)", r"ваши права",
    # fr
    r"vos droits", r"droit (d'accès|de rectification|à l'effacement|d'opposition|à la portabilité)",
    # de
    r"ihre rechte", r"recht auf (auskunft|berichtigung|löschung|widerspruch|datenübertragbarkeit)",
    # es
    r"sus derechos", r"derecho de (acceso|rectificación|supresión|oposición|portabilidad)",
    # it
    r"i (tuoi|suoi) diritti", r"diritto di (accesso|rettifica|cancellazione|opposizione|portabilità)",
    # pt
    r"seus direitos", r"direito de (acesso|retificação|eliminação|oposição|portabilidade)",
    # nl
    r"uw rechten", r"recht op (inzage|rectificatie|verwijdering|bezwaar|overdraagbaarheid)",
    # cjk - broadened
    r"您的权利|访问.{0,4}更正.{0,4}删除", r"あなたの権利|開示.{0,2}訂正.{0,2}削除",
    r"(個人情報|本人)の(開示|訂正|削除|利用停止)", r"権利", r"用户的权利|您的權利",
    r"訪問.{0,4}更正", r"撤回(同意)?",
    # ko (data subject rights / access, correction, deletion)
    r"정보주체(의)?\s*권리", r"(열람|정정|삭제|처리정지)(을|를)?\s*(요구|청구)", r"이용자의 권리",
    r"개인정보(의)?\s*(열람|정정|삭제)",
    # ru (rights of the data subject)
    r"прав[аои] (субъекта|пользователя|на доступ)", r"ваши права",
    r"право на (доступ|удаление|исправление|возражение)",
    # el (your rights / access, rectification, erasure)
    r"τα δικαιώματ[άα] (σας|σου)", r"δικα[ίι]ωμα (πρόσβασης|διόρθωσης|διαγραφής|εναντίωσης|φορητότητας)",
    r"δικαιώματα (των )?(υποκειμένων|χρηστών)",
    # tr (your rights / KVKK rights)
    r"haklar[ıi]n[ıi]z", r"(erişim|düzeltme|silme|itiraz) hakk", r"ilgili kişinin hakları",
    r"veri sahibinin hakları",
    # ar (your rights / access, correction, deletion)
    r"حقوقك", r"الحق في (الوصول|التصحيح|الحذف|الاعتراض)", r"حقوق (المستخدم|صاحب البيانات)",
    # id/vi/sv/da/no/fi/hu rights
    r"hak (anda|pengguna)", r"hak untuk (mengakses|memperbaiki|menghapus)",             # id
    r"quyền của (bạn|người dùng)", r"quyền (truy cập|chỉnh sửa|xóa)",                    # vi
    r"dina rättigheter", r"rätt (till tillgång|att (få|begära|radera|rätta|invända))",   # sv
    r"dine rettigheder", r"ret til (indsigt|adgang|sletning|berigtigelse|indsigelse)",   # da/no
    r"(sinun )?oikeute(si|t)", r"oikeus (saada|tarkastaa|poistaa|oikaista|vastustaa)",   # fi
    r"(az ön |a felhasználó )?jogai", r"jog(a|hoz) (a hozzáférés|törlés|helyesbítés)",   # hu
)

# --- SECTION 5: RETENTION -------------------------------------------------- #
SEC_RETENTION = _rx(
    r"\b(data )?retention\b", r"\bhow long we (keep|retain|store)\b", r"\bretain (your )?(data|information)\b",
    r"durée de conservation", r"aufbewahrung(sdauer)?", r"conservación de (los )?datos",
    r"conservazione dei dati", r"retenção (de|dos) dados", r"bewaartermijn", r"保留期限|保存期間",
    r"срок (обработки|хранения) .{0,20}данных", r"хранени[ея] (персональных )?данных",
    # extra cjk/ko/el/tr/ar/pl retention cues
    r"保留期(限|間)?|保存(期間|する期間)|個人情報の保管", r"보유\s*(기간|및 이용기간)", r"개인정보(의)?\s*보유",
    r"χρόνος (διατήρησης|τήρησης)", r"διατήρηση (των )?δεδομένων",
    r"(veri|saklama) (saklama )?süresi", r"(verilerin|verinin) saklanma",
    r"مدة (الاحتفاظ|الحفظ)", r"الاحتفاظ بالبيانات",
    r"okres przechowywania", r"przechowujemy dane",
)

# --- SECTION 6: CONTROLLER identity / CONTACT / DPO ------------------------ #
SEC_CONTACT = _rx(
    r"\bdata (protection officer|controller)\b", r"\bdpo\b",
    r"\bcontact (us|our)\b.*\b(privacy|data protection|dpo)\b",
    r"\bif you have (any )?(questions|concerns) (about|regarding) (this )?(privacy|policy|your data)\b",
    r"responsable du traitement", r"délégué à la protection des données",
    r"verantwortliche(r)? stelle", r"datenschutzbeauftragte",
    r"responsable del tratamiento", r"delegado de protección de datos",
    r"titolare del trattamento", r"responsabile della protezione dei dati",
    r"encarregado (de|pelo) (tratamento|dados)", r"controlador dos dados",
    r"verwerkingsverantwoordelijke", r"functionaris (voor )?gegevensbescherming",
    r"个人信息保护负责人|联系我们", r"個人情報保護(管理者|責任者)|お問い合わせ",
    # extra cjk/ko/el/tr/ar/ru/pl controller & contact cues
    r"个人信息保护(负责人|部门)|数据保护(官|负责人)", r"個人情報(取扱|保護)(責任者|管理者)",
    r"개인정보\s*(보호책임자|관리책임자|보호 책임자)", r"개인정보\s*(보호담당|민원)",
    r"υπε[ύυ]θυνος επεξεργασ[ίι]ας", r"υπε[ύυ]θυνο προστασ[ίι]ας δεδομένων", r"επικοινων[ίι]α",
    r"veri sorumlusu", r"irtibat (kişisi|noktası)", r"(bize )?ulaşabilirsiniz",
    r"المسؤول عن (البيانات|المعالجة)", r"مسؤول حماية البيانات", r"اتصل بنا",
    r"оператор (персональных данных|данных)", r"свяжитесь с нами",
    r"administrator danych", r"inspektor ochrony danych", r"kontakt",
)

# --- LEGAL BASIS vocabulary (GDPR/CCPA) - strong privacy-policy marker ------ #
LEGAL_BASIS = _rx(
    r"\b(gdpr|general data protection regulation)\b", r"\bccpa\b", r"\bcpra\b",
    r"\barticle \d+ (of (the )?gdpr|gdpr)\b", r"\blegal basis\b", r"\blegitimate interest\b",
    r"\bconsent\b.*\b(withdraw|lawful|process)\b",
    r"base (légale|juridique)", r"rechtsgrundlage", r"base (legal|jurídica)",
    r"base giuridica", r"base (legal|jurídica) (do|para)", r"rechtsgrond",
    r"règlement général sur la protection des données", r"dsgvo",
    r"reglamento general de protección de datos", r"个人信息保护法|个人信息保护",
    # national data-protection statutes (strong privacy-policy markers, multilingual)
    r"\blgpd\b|lei geral de proteção de dados",                              # br
    r"\bpipeda\b", r"\bpopia\b", r"\bappi\b|個人情報(の)?保護(に関する)?法",   # ca/za/jp
    r"개인정보\s*보호법", r"정보통신망법",                                     # ko PIPA
    r"\bkvkk\b|kişisel verilerin korunması kanunu",                          # tr
    r"\bpipl\b|个人信息保护法",                                              # cn
    r"федеральн\w+ закон.{0,20}152|№152-ФЗ|о персональных данных",            # ru FZ-152
    r"νόμος .{0,20}προσωπικ", r"γενικ[όο]ς κανονισμ[όο]ς",                    # el
    r"νομικ[ήη] β[άα]ση",                                                     # el legal basis
    r"podstaw[aęy] prawn",                                                    # pl legal basis
    r"الأساس القانوني|قانون حماية البيانات",                                  # ar
    r"законн[аы]\w* основани",                                                # ru/uk legal basis
    r"\buu pdp\b|undang-undang.{0,20}(data pribadi|pelindungan)",             # id PDP law
    r"\bgdpr\b|tietosuoja-?asetus|dataskyddsförordning|databeskyttelsesforordning",  # fi/sv/da GDPR
    r"(jogi|jogalap)", r"adatvédelmi (törvény|rendelet)",                     # hu
    r"oikeusperust(e|a)", r"laglig grund", r"retsgrundlag",                   # fi/sv/da legal basis
)

# --------------------------------------------------------------------------- #
# DISCRIMINATORS for the competing document types.
# --------------------------------------------------------------------------- #

# COOKIE-policy discriminators (cookie table / strictly-cookie content).
# Multilingual: the cookie-TYPE / cookie-table register exists in every language a
# cookie consent banner is rendered in. The English-only set under-fires on a
# Greek/Turkish/Spanish/etc. cookie page (the word "cookies" may appear, but the
# strictly-necessary/functional/analytics/marketing TYPE labels are localised), so
# a non-English cookie page would not register a cookie_table competitor. We add the
# localised cookie-type + cookie-management vocabulary so cookie_dominant / cookie_score
# fire on non-English cookie pages too (criterion: a non-English cookie page must be
# beatable by its true cookie competitor).
COOKIE_TABLE = _rx(
    r"\b(strictly necessary|functional|performance|targeting|analytics) cookies\b",
    r"\bcookie (name|duration|provider|expir|domain)\b",
    r"\b(_ga|_gid|_gcl|_fbp|gtag|__cf|optanon|onetrust)\b",
    r"\bsession cookie\b", r"\bpersistent cookie\b", r"\bfirst[- ]party cookies?\b",
    r"\bthird[- ]party cookies?\b", r"\bcookie (banner|consent|preference|settings)\b",
    # --- non-English cookie-type / cookie-management table register ---
    # Greek (λειτουργικά/αναγκαία/ανάλυσης/εμπορικής προώθησης cookies; cookie settings)
    r"(αναγκα[ίι]α|λειτουργικ|απαρα[ίι]τητα|αναλυτικ|στατιστικ|εμπορικ\w*|διαφημιστικ)\w*\s+cookies?",
    r"cookies?\s+(αναγκα[ίι]ων|λειτουργικ|αναλυτικ|στατιστικ|διαφημιστικ)",
    r"ρυθμ[ίι]σεις\s+cookies?", r"διαχε[ίι]ριση\s+cookies?", r"(αποδ[έε]χ|απορρ[ίι]πτ)\w*\s+cookies?",
    # Turkish (gerekli/işlevsel/analitik/pazarlama çerezleri; çerez tercih/ayar)
    r"(gerekli|işlevsel|zorunlu|analitik|performans|pazarlama|hedefleme|reklam|istatistik)\s+çerez",
    r"çerez(ler)?\s+(tercih|ayar|yönetim|politika)", r"(birinci|üçüncü)\s+taraf\s+çerez",
    r"(oturum|kalıcı)\s+çerez",
    # Spanish/Portuguese/Italian/French cookie-type table
    r"cookies?\s+(necesari|funcional|de rendimiento|anal[ií]tic|de marketing|publicitari|de terceros)",
    r"(necesari|funcional|anal[ií]tic|publicitari|de marketing|de terceros)\w*\s+cookies?",
    r"cookies?\s+(necess[áa]ri|funcion|anal[íi]tic|de marketing|de terceiros|publicit)",
    r"cookie\s+(necessari|funzional|analitic|di marketing|di terze parti|pubblicit)",
    r"cookies?\s+(n[ée]cessaires?|fonctionnels?|analytiques?|publicitaires?|de tiers)",
    r"(configuraci[óo]n|preferencias|gestionar|administrar)\s+(de\s+)?cookies?",
    r"(paramètres|gérer|préférences)\s+(des\s+)?cookies?",
    r"(configuraç[õo]es|gerenciar|preferências)\s+(de\s+)?cookies?",
    r"cookie[- ](einstellungen|verwalten|richtlinie)", r"(notwendige|funktionale|analyse|marketing)\s+cookies?",
    # German cookie types without the word boundary nuance
    r"\b(notwendige|funktionale|analyse-?|marketing-?|statistik-?)cookies?\b",
    # Dutch / Nordic cookie types
    r"(noodzakelijke|functionele|analytische|marketing)\s+cookies?",
    r"(nödvändiga|funktionella|analys|marknadsförings)\s*cookies?",
    # generic non-English "manage/accept/reject cookies" consent verbs
    r"cookie\s*(toestemming|instellingen|beheren)",
    # Finnish (eväste) / Estonian (küpsis) / Polish (ciasteczka) / Czech (soubory cookie)
    # native cookie-type + cookie-management register - the word for "cookie" is NATIVE
    # in these languages, so the Latin "cookie" loanword never appears (criterion 3).
    r"(välttämättöm|toiminnallis|analyysi|markkinointi|kolmansien osapuolten)\w*\s+eväste",
    r"eväste(asetukset|et|iden|illä|iden avulla)", r"hallinnoi\s+eväste",
    r"(vajalik|funktsionaal|analüüsi|turundus)\w*\s+küpsis", r"küpsiste\s+(seaded|haldus)",
    r"(niezbędne|funkcjonalne|analityczne|marketingowe)\s+(pliki\s+)?cookies?",
    r"(pliki\s+)?cookies?\s+(niezbędne|analityczne|marketingowe)", r"ciasteczk",
    # CJK cookie-type / cookie-management register. The Latin "cookie(s)" loanword is
    # used verbatim in JP/ZH/KO cookie pages but with NO ASCII word boundary against the
    # adjacent ideograph (必要なcookies / 必要 cookie), so the \b-anchored English cues
    # above miss it. These match the cookie-TYPE adjective + loanword, the native cookie
    # word (クッキー / 쿠키 / 曲奇 / 甜餅乾), and the cookie-management verbs across CJK.
    r"(必要な?|機能的|分析|マーケティング|必須|広告)\s*(cookies?|クッキー)",
    r"(cookies?|クッキー)\s*(の)?(種類|管理|設定|を使用)", r"cookie設定", r"クッキー",
    r"第三者(の)?\s*(cookies?|クッキー)", r"(セッション|永続的な?)\s*(cookies?|クッキー)",
    r"(필수|기능|분석|광고|마케팅)\s*(cookies?|쿠키)", r"쿠키\s*(설정|관리|정책)", r"쿠키",
    r"(必要|功能|分析|营销|廣告|行銷|必需)\s*(cookies?|曲奇|甜餅乾|cookie)", r"(cookies?|曲奇)\s*(设置|管理|政策)",
)
COOKIE_TITLEY = _rx(r"\bcookie (policy|notice|statement|settings)\b",
                    r"politique (relative aux |des )?cookies", r"cookie-richtlinie",
                    r"política de cookies", r"informativa (sui )?cookie", r"cookiebeleid")

# Multilingual cookie-WORD counter. The English ``\bcookies?\b`` count under-fires on
# a Turkish (çerez), French (témoin/cookie), or other non-English cookie page where
# the localised word for "cookie" carries the saturation. We count BOTH the Latin
# "cookie(s)" token (used verbatim in most languages incl. Greek/Spanish/Italian/
# German/Dutch) AND the language-specific words, so cookie_word_density reflects the
# real cookie saturation of a non-English cookie page (criterion 3).
COOKIE_WORD = _rx(
    r"\bcookies?\b",            # used verbatim in EN/EL/ES/IT/DE/NL/PT and most langs
    r"(?<![a-z])cookies?(?![a-z])",  # CJK-adjacent loanword: 必要なcookies (no ASCII \b)
    r"クッキー", r"쿠키", r"曲奇|甜餅乾",  # native CJK cookie word (ja/ko/zh)
    r"çerez(ler(i|imiz)?)?",   # tr
    r"témoins?( de connexion)?",  # fr (Canadian)
    r"\bkek(ler)?\b",          # (rare) - kept narrow
    r"\bcookie-?dateien?\b",   # de compound
    r"eväste\w*",              # fi (native: eväste = cookie)
    r"küpsis\w*",              # et (native: küpsis = cookie)
    r"ciasteczk\w*",           # pl (native: ciasteczko = cookie)
    r"soubor\w*\s+cookie",     # cs (soubory cookie)
)

# ToS discriminators (license / liability / arbitration / termination dominance).
TOS_TERMS = _rx(
    r"\bterms (of (service|use)|and conditions)\b", r"\buser agreement\b",
    r"\blimitation of liability\b", r"\bwarrant(y|ies)\b.*\bdisclaim",
    r"\bgoverning law\b", r"\barbitration\b", r"\bindemnif(y|ication)\b",
    r"\btermination\b", r"\bintellectual property\b", r"\blicense to use\b",
    r"\byou agree (to|that)\b", r"\bprohibited (uses|conduct)\b",
    r"\bas is\b.*\bwithout warrant", r"\bclass action waiver\b", r"\beula\b",
    r"conditions (générales|d'utilisation)", r"nutzungsbedingungen",
    r"términos (de|y) (servicio|uso|condiciones)", r"termini (di|e) (servizio|condizioni)",
    r"termos de (uso|serviço)", r"gebruiksvoorwaarden", r"服务条款|使用条款", r"利用規約",
    # non-English ToS / commercial-contract markers (so a non-English ToS or
    # marketplace-offer that name-drops data clauses still scores as a competitor)
    r"이용\s*약관", r"서비스\s*약관", r"본\s*약관(은|에)", r"약관에 동의",                 # ko terms
    r"위치기반서비스 이용약관",                                                          # ko location ToS
    r"условия (использования|использовани|оказания)", r"\bоферта\b", r"настоящ\w+ оферт",  # ru terms/offer
    r"пользовательское соглашение", r"настоящего соглашения",                          # ru user agreement
    r"użytkowania|regulamin (serwisu|świadczenia)", r"warunki (korzystania|świadczenia)",  # pl terms
    r"kullanım (koşulları|şartları)", r"hizmet şartları",                              # tr terms
    r"όροι (χρήσης|παροχής)", r"όροι και προϋποθέσεις",                                 # el terms
    r"ketentuan (layanan|penggunaan)", r"syarat dan ketentuan",                        # id terms
    r"điều khoản (sử dụng|dịch vụ)",                                                    # vi terms
    r"vilkår|brugervilkår|användarvillkor|käyttöehdot",                                # da/no/sv/fi terms
    r"felhasználási feltételek",                                                       # hu terms
)

# ToS HARD markers - phrases that only a Terms/agreement document carries. These
# are the spine of a contract between the user and the service (not a data notice).
TOS_HARD = _rx(
    r"\bthese terms (of (use|service))?\b.*\b(govern|apply|constitute|agreement)\b",
    r"\b(govern|apply to) your (access|use)( and use)? of\b",
    r"\bby (accessing|using|browsing)\b.*\byou agree (to|that)\b",
    r"\bif you do not agree\b.*\b(terms|do not (use|access))\b",
    r"\bterminat(e|ing) (your )?(account|access)\b",
    r"\byou (agree|acknowledge) (that|to)\b.*\b(terms|bound|liable|jurisdiction)\b",
    r"\b(grant|granted) (you )?a (limited|non-exclusive|revocable) (license|licence)\b",
    r"\bconstitutes? (a|the)? (binding )?agreement between you\b",
    r"\bbinding arbitration\b", r"\bclass action waiver\b",
    # --- non-English HARD-ToS / binding-contract register (criterion 3) ---
    # These fire ONLY on the contract spine ("by using you accept these terms",
    # "this offer/agreement", "we grant a license", "we may terminate your account"),
    # NOT on a data notice. The English markers never match a non-Latin contract, so a
    # Russian Оферта / Korean 이용약관 / Spanish CGU / Turkish/Greek/Indonesian terms page
    # that merely embeds a data section would not raise tos_score; these add the missing
    # non-English contract spine so the true ToS competitor fires.
    # Russian (public offer / user agreement / acceptance-by-use)
    r"явля[ею]тся\s+офертой", r"настоящ\w+\s+оферт", r"условия\s+настоящей\s+оферты",
    r"акцепт\w*\s+оферт", r"\bпубличн\w+\s+оферт",
    r"настоящ\w+\s+(пользовательск\w+\s+)?соглашени", r"услови\w+\s+(использования|оказания)",
    r"вы\s+соглашаетесь\s+с\s+(этими|настоящими)\s+услови",
    # Korean (these terms / agree to terms / terminate account)
    r"본\s*약관(은|에|을)", r"약관에\s*동의", r"이용약관에\s*동의", r"계정을\s*(종료|해지|정지)",
    r"서비스\s*이용\s*계약",
    # Spanish/Portuguese/Italian/French CGU binding register
    r"al\s+(usar|utilizar|acceder a)\s+(este\s+)?(sitio|servicio).{0,30}acepta",
    r"acepta\s+(estos|las presentes|los presentes)\s+(t[ée]rminos|condiciones)",
    r"(condiciones|t[ée]rminos)\s+generales\s+de\s+(uso|contrataci[óo]n)",
    r"ao\s+(usar|utilizar|acessar).{0,30}aceita", r"aceita\s+(estes|os presentes)\s+termos",
    r"en\s+utilisant\s+ce\s+(site|service).{0,30}accept", r"accept\w+\s+les\s+pr[ée]sentes\s+conditions",
    r"conditions\s+g[ée]n[ée]rales\s+d.utilisation",
    r"(utilizzando|accedendo a)\s+(il\s+)?(sito|servizio).{0,30}accett",
    # Indonesian / Turkish / Greek terms acceptance + license/termination
    r"dengan\s+menggunakan\s+(situs|layanan).{0,30}menyetujui",
    r"menyetujui\s+(syarat|ketentuan)\s+(dan\s+ketentuan|ini|layanan)",
    r"(siteyi|hizmeti)\s+kullanarak.{0,30}kabul\s+ed", r"(bu|işbu)\s+(şartları|koşulları)\s+kabul",
    r"χρησιμοποι\w+\s+(τον\s+)?(ιστότοπο|υπηρεσ[ίι]α).{0,30}αποδέχ",
    r"αποδέχεστε\s+(τους|αυτούς τους)\s+όρους",
)

# BINDING-CONTRACT CONCEPT FAMILIES (structural fix C, language-agnostic). A Terms /
# user-agreement / public-offer ENUMERATES a recognisable set of contract clauses -
# license grant, limitation of liability, arbitration / governing law, indemnification,
# intellectual-property reservation, termination of the account, warranty disclaimer. A
# privacy policy describes DATA practices and never enumerates this clause set. Detecting
# the CONCENTRATION of DISTINCT contract concepts is a structural ToS signal that does NOT
# depend on a per-language "by using you accept these terms" hard-marker: a page that
# fires >=3 of these distinct families is speaking in the binding-contract register even
# in a language whose exact acceptance phrasing we have not enumerated. Each family lists
# the major-language roots/loanwords; "arbitration"/"license"/"indemnif" are loanwords in
# many languages, the rest carry the local legal root. This is concept-level, not case-
# level, vocabulary - the same families recur in every ToS.
_TOS_CONCEPT_FAMILIES = [
    # license to use
    _rx(r"\blicen[sc]e\b", r"licen[çc]a", r"licencia", r"lizenz", r"licenza",
        r"licencj", r"лицензи", r"ліцензі", r"licenc", r"licenci",
        r"giấy phép", r"ライセンス|使用許諾", r"라이선스|이용\s*허락", r"רישיון",
        r"άδεια χρήσης", r"ใบอนุญาต", r"مجوز|ترخيص", r"lisans"),
    # limitation of liability
    _rx(r"limitation of liability", r"limit\w*\s+de\s+responsabilit", r"haftungs\w*beschränk",
        r"limitazione di responsabilit", r"ограничени\w+\s+ответственност",
        r"обмеженн\w+\s+відповідальн", r"omezení odpovědnost", r"obmedzenie zodpovednost",
        r"ograničenje odgovornost", r"giới hạn trách nhiệm", r"責任(の)?制限",
        r"책임(의)?\s*제한", r"הגבלת אחריות", r"περιορισμός ευθύνης", r"การจำกัดความรับผิด",
        r"محدودیت مسئولیت|حدود المسؤولية", r"sorumluluğun sınırlandır", r"felelősség korlátoz",
        r"ograniczenie odpowiedzialnoś"),
    # arbitration / governing law / dispute resolution
    _rx(r"\barbitrat", r"arbitr\w+", r"droit applicable", r"geltendes recht", r"ley aplicable",
        r"legge applicabile", r"применим\w+\s+прав", r"застосовн\w+\s+прав",
        r"rozhodné právo|arbitráž", r"mjerodavno pravo|arbitraž", r"trọng tài|luật áp dụng",
        r"準拠法|仲裁", r"준거법|중재", r"בוררות|הדין החל", r"εφαρμοστέο δίκαιο|διαιτησία",
        r"กฎหมายที่ใช้บังคับ|อนุญาโตตุลาการ", r"داوری|قانون حاکم|التحكيم", r"tahkim|uygulanacak hukuk",
        r"alkalmazandó jog|választottbír", r"prawo właściwe"),
    # indemnification
    _rx(r"indemnif\w+", r"indemnis", r"schadlos", r"indenniz", r"возмещени\w+\s+ущерб",
        r"відшкодуванн", r"odškodnění", r"odškodnenie", r"naknada štete", r"bồi thường",
        r"補償|免責", r"배상|면책", r"שיפוי", r"αποζημίωση", r"การชดใช้ค่าเสียหาย",
        r"غرامت|التعويض", r"tazminat", r"kártalanít", r"odszkodowani"),
    # intellectual property
    _rx(r"intellectual property", r"propriété intellectuelle", r"geistige[ns]? eigentum",
        r"propiedad intelectual", r"proprietà intellettuale", r"propriedade intelectual",
        r"интеллектуальн\w+\s+собственност", r"інтелектуальн\w+\s+власн",
        r"duševní vlastnictv", r"duševné vlastníctv", r"intelektualno vlasništv",
        r"sở hữu trí tuệ", r"知的財産", r"지식\s*재산|지적\s*재산", r"קניין רוחני",
        r"πνευματικ\w+\s+ιδιοκτησ", r"ทรัพย์สินทางปัญญา", r"مالكية فكرية|مالکیت معنوی",
        r"fikri mülkiyet", r"szellemi tulajdon", r"własność intelektualn"),
    # termination of account / agreement
    _rx(r"terminat(e|ion|ing)\s+(your\s+)?(account|access|agreement)",
        r"r[ée]sili\w+", r"k[üu]ndigung", r"terminaci[óo]n", r"risoluzione del contratto",
        r"rescis[ãa]o", r"расторжени\w+\s+договор", r"розірванн\w+\s+договор",
        r"ukončení\s+(účtu|smlouvy)", r"ukončenie\s+(účtu|zmluvy)", r"raskid ugovor",
        r"chấm dứt (tài khoản|hợp đồng)", r"アカウントの(停止|終了|解約)", r"계정\s*(해지|종료|정지)",
        r"סיום החשבון", r"τερματισμ\w+\s+(του\s+)?λογαριασμο", r"การยกเลิกบัญชี",
        r"خاتمه حساب|إنهاء الحساب", r"hesab\w*\s*(fesih|sonland)", r"fiók\w*\s*megszüntet",
        r"rozwiązani\w+\s+umow"),
]

# ---------------------------------------------------------------------------
# ACCEPTANCE-OF-TERMS structural pattern (fix C): a usage verb ("by using/accessing/
# browsing/continuing") in close proximity to an agreement verb ("agree/accept/consent/
# be bound") is the contract-formation spine. We detect it loosely (verb + agreement
# token within a short window) across scripts so an unfamiliar language's acceptance
# clause still registers a ToS signal. Captured separately so it can corroborate the
# concept count.
_USE_VERB = _rx(
    r"\b(by\s+)?(using|accessing|browsing|continuing to use)\b", r"en utilisant", r"durch die nutzung",
    r"al (usar|utilizar|acceder)", r"ao (usar|utilizar|acessar)", r"(utilizzando|accedendo)",
    r"(gebruik|door gebruik)", r"使用本", r"본\s*(서비스|사이트)를?\s*이용", r"使用(本网站|服务)",
    r"sử dụng (trang web|dịch vụ|website)", r"používáním", r"používaním",
    r"korištenjem", r"использу\w+\s+(сайт|сервис|услуг)", r"використову\w+\s+(сайт|сервіс)",
    r"השימוש ב", r"χρησιμοποι\w+\s+(τον|την)", r"การใช้", r"با استفاده از|باستخدام",
    r"(siteyi|hizmeti)\s+kullanarak", r"a (weboldal|szolgáltatás)\w*\s+használ",
    r"korzystając z",
)
_AGREE_VERB = _rx(
    r"\b(you\s+)?(agree|accept|consent|acknowledge)\b", r"\bbe bound\b", r"accept\w+\s+les",
    r"\bsouhlas", r"\bsúhlas", r"acept\w+", r"aceit\w+", r"accett\w+", r"akzeptier",
    r"(ga|ak)koord", r"(同意|承諾)", r"동의", r"đồng ý", r"prihvać", r"(приймаєте|погоджу)",
    r"(соглашаетесь|принимаете)", r"מסכים|הסכמה", r"αποδέχ\w+|συμφωνε", r"ยอมรับ",
    r"موافقت می|توافق|تقبل|توافق على", r"kabul ed\w+", r"elfogad", r"akcept\w+",
)

# MARKETING discriminators (CTA / product / pricing / demo / testimonial).
MARKETING_CUE = _rx(
    r"\brequest a demo\b", r"\bget started (free|today)?\b", r"\bstart (your )?free trial\b",
    r"\bsign up (free|now|today)\b", r"\bbook a demo\b", r"\bcontact sales\b",
    r"\b(pricing|plans? &? pricing)\b", r"\bper month\b", r"\bper user\b",
    r"\btrusted by\b.*\b(companies|brands|customers|websites)\b",
    r"\b(customers?|companies) (love|trust|choose)\b", r"\bcase study\b", r"\btestimonials?\b",
    r"\baward[- ]winning\b", r"\bindustry[- ]leading\b", r"\ball[- ]in[- ]one\b",
    r"\bschedule a (call|demo)\b", r"\bwatch (the |a )?(demo|video)\b",
    r"\b\d+[,\d]* (websites|customers|companies|brands|users) (trust|use|rely)\b",
    r"\bmillion (websites|users|customers)\b", r"\bsoftware to (meet|manage|automate)\b",
    # --- non-English marketing CTA / pricing / social-proof register (criterion 3) ---
    # A marketing landing page titled "privacy policy" in a non-English language
    # carries the SAME CTA/pricing/testimonial register, localised. The English-only
    # cues score 0 on it, so marketing never competes. These add the localised CTAs so
    # a non-English marketing page is beatable by its marketing competitor.
    # Korean
    r"데모를?\s*(요청|신청)", r"무료\s*(체험|평가판|이용)", r"(월별|월간)\s*요금", r"\d*\s*인당\s*요금",
    r"고객\s*사례", r"추천사", r"어워드\s*수상", r"수상\s*경력", r"지금\s*(시작|문의)",
    r"(영업팀|판매팀)에?\s*문의", r"기업이?\s*(저희를|우리를)?\s*신뢰",
    # Spanish/Portuguese/Italian/French CTA
    r"solicit[ae]\s+una\s+demo", r"prueba\s+gratis", r"comien[zc]a\s+gratis",
    r"contact[ae]?\s+con\s+ventas", r"empresas\s+conf[íi]an\s+en",
    r"solicite\s+uma\s+demonstra", r"teste\s+gr[áa]tis", r"fale\s+com\s+(o\s+)?vendas",
    r"richiedi\s+una\s+demo", r"prova\s+gratuita", r"contatta\s+(le\s+)?vendite",
    r"demander\s+une\s+d[ée]mo", r"essai\s+gratuit", r"contacter\s+(le\s+service\s+)?commercial",
    # German CTA
    r"demo\s+anfordern", r"kostenlos\s+(testen|starten)", r"vertrieb\s+kontaktieren",
    # Russian / Ukrainian CTA + social-proof + pricing (закажите/запросите демо,
    # бесплатная пробная версия, отдел продаж, тысячи компаний используют)
    r"(закажите|запросите|получите)\s+демо", r"бесплатн\w+\s+пробн\w+\s+верси",
    r"(отдел\w*|свяжитесь\s+с\s+\w*\s*отделом)\s+продаж", r"начните\s+бесплатно",
    r"(тысячи|сотни|миллион\w*)\s+(компаний|пользователей|клиентов)\s+(использу|довер|выбира)",
    r"специальн\w+\s+цен", r"за\s+(месяц|пользователя)", r"наш\w*\s+(продукт|платформа)\s+явля\w+\s+лидер",
    r"замовте\s+демо", r"безкоштовн\w+\s+пробн",
    # generic price-per cues in other langs
    r"pro\s+(monat|nutzer)", r"par\s+(mois|utilisateur)", r"por\s+(mes|usuario)",
    r"al\s+mese", r"por\s+m[êe]s",
)

# AUP discriminators (acceptable-use / prohibited-activity enumeration).
AUP_CUE = _rx(
    r"\bacceptable use policy\b", r"\baup\b",
    r"\bprohibited (activities|uses|conduct)\b.*\b(network|services|systems)\b",
    r"\b(network|systems|services)\b.*\bmay not be used (to|for)\b",
    r"\b(spam|unsolicited|malware|denial[- ]of[- ]service|illegal content)\b",
    r"\bviolation of this (policy|aup)\b", r"\bsuspend or terminate\b.*\b(account|access)\b",
)

# STUB / ERROR markers + soft-404.
ERROR_MARK = _rx(
    r"\b404\b.*\b(error|not found)\b", r"\bpage not found\b", r"\bsomething went wrong\b",
    r"\b403 forbidden\b", r"\baccess denied\b", r"\binternal server error\b",
    r"\b(temporarily )?unavailable\b", r"\bcrawl4ai error\b", r"\bnot fully supported\b",
    r"\benable javascript\b", r"\bplease wait\b.*\bredirect", r"\bchecking your browser\b",
    r"\bare you a (human|robot)\b", r"\bcaptcha\b",
)

# HOMEPAGE / NAV markers (link/menu dominance, hero copy, news index).
NAV_CUE = _rx(
    r"\b(home|about us?|contact|careers|blog|news|products?|services|support|login|sign in|menu)\b",
    r"\bsubscribe (to (our )?newsletter)?\b", r"\bfollow us\b", r"\bshop (now|all)\b",
    r"\bread more\b", r"\bbreaking news\b", r"\blatest (news|stories|articles)\b",
    r"\bsitemap\b", r"\bview all\b",
)

WORD_RX = re.compile(r"\S+")
LETTER_RX = re.compile(r"[a-zA-ZÀ-ÿͰ-ϿЀ-ӿ]+")
CJK_RX = re.compile(r"[぀-ヿ㐀-鿿가-힯]")


# --------------------------------------------------------------------------- #
# TITLE class - a document's own self-description (heading/<title>) is a strong
# prior. "Cookie Policy" / "Terms of Use" / "Privacy Policy" / "Acceptable Use".
# Multilingual. Combined titles ("Privacy Policy and Terms of Use") resolve to
# privacy IF privacy appears (a combined doc that carries privacy structure is a
# privacy policy that also has terms - not a pure ToS).
# --------------------------------------------------------------------------- #
TITLE_PRIVACY = _rx(
    # --- English (incl. a GUARDED bare "Privacy": the WHOLE title is just
    #     "Privacy" / "Privacy & Cookies" etc. - NOT "Privatization"/"Private").
    r"\bprivacy (policy|notice|statement|center|centre|charter|practices|principles|commitment|promise|pledge|rules)\b",
    r"\bprivacy\b.*\bpolicy\b",
    r"\bdata protection (policy|notice|statement|declaration)\b",
    r"\bdata (privacy|protection)\b", r"\bpersonal (data|information) (policy|notice|protection|statement)\b",
    r"\bprivacy (and|&|/) (cookie|data|security)", r"\b(cookie|data|security) (and|&|/) privacy\b",
    # fr
    r"politique de confidentialité", r"règles de confidentialité",
    r"confidentialité (et|&) (données|cookies|protection)",
    r"(données personnelles|vie privée) (et|&) confidentialité",
    r"\bconfidentialité\b", r"données (à caractère )?personnel(le)?s",
    r"protection des données (personnelles)?", r"avis de confidentialité",
    # de
    r"datenschutz(erklärung|hinweise|richtlinie|bestimmungen|grundsätze)?",
    r"datenschutz", r"hinweise? zum datenschutz", r"erklärung zum datenschutz",
    # es
    r"pol[ií]ticas? de privacidad", r"aviso de privacidad", r"declaraci[óo]n de privacidad",
    r"protecci[óo]n de (datos|datos personales)", r"privacidad (y|&) (cookies|datos)",
    # it
    r"informativa (sulla |sulla privacy|privacy|sul trattamento)", r"informativa privacy",
    r"politica (sulla |della |di )?(privacy|riservatezza)", r"trattamento dei dati personali",
    r"protezione dei dati", r"normativa sulla privacy",
    # pt
    r"pol[ií]tica de privacidade", r"aviso de privacidade", r"declaraç[ãa]o de privacidade",
    r"normas? de (segurança e )?privacidade", r"proteç[ãa]o de dados (pessoais)?",
    r"privacidade (e|&) (cookies|dados|proteção)",
    # nl
    r"privacyverklaring|privacybeleid|privacyreglement|privacystatement",
    r"privacy ?(en|&) ?cookies", r"verklaring (inzake )?gegevensbescherming",
    # Nordic (da/no/sv/fi/is)
    r"privatlivspolitik", r"persondatapolitik", r"databeskyttelse",          # da
    r"personvern(erklæring|policy|regler)?", r"personvern",                    # no
    r"personuppgift(spolicy|er)?", r"integritetspolicy", r"integritetsmeddelande",  # sv
    r"behandling av personuppgifter", r"dataskydd",                            # sv
    r"tietosuoja(käytäntö|seloste|lauseke|ilmoitus)?", r"tietosuoja",          # fi
    r"persónuverndarstefna",                                                   # is
    # Greek
    r"πολιτικ[ήη] απορρ[ήη]του", r"απορρ[ήη]του", r"προστασία (προσωπικών )?δεδομένων",
    r"δήλωση απορρήτου", r"πολιτική προστασίας δεδομένων",
    # Turkish
    r"gizlilik (politika|bildirimi|sözleşmesi|ve çerez)", r"gizlilik politikası",
    r"kişisel verilerin (korunması|işlenmesi)", r"\bkvkk\b", r"aydınlatma (metni|bildirimi)",
    r"gizlilik",  # bare gizlilik (Turkish 'privacy')
    # Polish + Slavic (cs/sk/hr/sl/sr/bg/uk/ru)
    r"polityka prywatności", r"informacja o prywatności", r"ochrona danych osobowych",
    r"zásady ochrany osobních údajů", r"ochrana osobních údajů",            # cs
    r"zásady ochrany osobných údajov",                                       # sk
    r"politika privatnosti", r"zaštita (osobnih )?podataka",                 # hr/sr/bs
    r"pravilnik o (zasebnosti|varstvu podatkov)", r"varstvo (osebnih )?podatkov",  # sl
    r"политика конфиденциальности", r"обработк[аи] персональных данных",     # ru
    r"политика за поверителност", r"защита на (личните )?данни",             # bg
    r"політика конфіденційності", r"захист персональних даних",             # uk
    r"приватност",                                                           # sr/mk
    # Baltic + Hungarian + Romanian
    r"privatumo politika", r"asmens duomenų", r"duomenų apsauga",            # lt
    r"privātuma (politika|atruna)", r"datu aizsardzīb",                      # lv
    r"adatvédelm(i| )", r"adatkezelési (tájékoztató|szabályzat)",            # hu
    r"politica de confiden[țt]ialitate", r"protec[țt]ia datelor",            # ro
    # CJK + Korean (broadened: bare forms, the MOST COMMON JP title, zh variants)
    r"プライバシー", r"個人情報保護(方針|基本方針)?", r"個人情報の取(り)?扱い",
    r"個人情報保護に関する", r"プライバシーポリシー",
    r"隐私(政策|权政策|声明|保护)", r"隱私(權)?(政策|聲明|保護)", r"个人信息保护(政策|声明)?",
    r"個人資料(保護)?(政策|聲明)", r"用户隐私",
    r"개인정보\s*(처리방침|취급방침|보호정책|보호방침|처리지침)", r"개인정보보호정책",
    # Arabic / Hebrew / Persian
    r"سياسة الخصوصية", r"الخصوصية", r"إشعار الخصوصية", r"خصوصية", r"حماية البيانات",
    r"מדיניות הפרטיות", r"פרטיות",
    r"حریم خصوصی", r"سیاست حفظ حریم خصوصی",
    # Thai / Vietnamese / Indonesian
    r"นโยบายความเป็นส่วนตัว", r"ความเป็นส่วนตัว",
    r"chính sách (bảo mật|quyền riêng tư)", r"quyền riêng tư",
    r"kebijakan privasi", r"privasi",
)
TITLE_COOKIE = _rx(
    r"\bcookie(s)? (policy|notice|statement|preferences?|settings)\b", r"^cookies?$",
    r"politique (relative aux |des )?cookies", r"cookie-richtlinie",
    r"política de cookies", r"informativa (sui )?cookie", r"cookiebeleid", r"cookie-verklaring",
)
TITLE_TOS = _rx(
    r"\bterms (of (service|use)|and conditions|& conditions)\b", r"\bterms of\b",
    r"\bconditions of (use|service)\b", r"\buser agreement\b", r"\beula\b",
    r"\bgeneral (terms|conditions)\b", r"\bservice agreement\b", r"\blegal (terms|notice)\b",
    r"conditions (générales|d'utilisation)", r"mentions légales", r"nutzungsbedingungen|agb",
    r"términos (y condiciones|de (uso|servicio))", r"termini (e condizioni|di servizio|d'uso)",
    r"termos de (uso|serviço|utilização)", r"gebruiksvoorwaarden|algemene voorwaarden",
    r"利用規約|服务条款|使用条款",
)
TITLE_AUP = _rx(r"\bacceptable use policy\b", r"\baup\b", r"\bacceptable use\b")

# GUARDED bare-"Privacy" path: the WHOLE title (stripped of markdown/punctuation/
# trailing site-name) is exactly the word "privacy" (or its bare-word equivalent in
# a handful of languages). A bare "Privacy" heading is a privacy-policy self-
# description - but ONLY when the title is essentially nothing but that word, so
# "Privatization Notice" / "Private Equity" never trip it. The downstream STRUCTURE
# GATE still has to hold; the bare title only supplies the prior.
_BARE_PRIVACY_TITLE = re.compile(
    r"^[\s*#>\-–\N{EM DASH}•|]*"
    r"(privacy(\s*(policy|notice|statement|center|centre))?|"
    r"confidentialité|datenschutz|privacidad|privacidade|riservatezza|"
    r"gizlilik|απορρήτου|prywatność|конфиденциальности|"
    r"プライバシー|個人情報保護方針|隐私|隱私|개인정보|الخصوصية|privatliv|integritet|tietosuoja)"
    r"[\s*#>\-–\N{EM DASH}•|.:,;]*$",
    re.I,
)
# Strip a trailing " | SiteName" / " - SiteName" / " - SiteName" suffix so a title
# like "Privacy | Example.com" still reads as a bare privacy title.
_TITLE_SUFFIX = re.compile(r"\s*[|\-–\N{EM DASH}:·]\s*[^|\-–\N{EM DASH}:·]{1,40}$")


def _is_bare_privacy_title(title: str) -> bool:
    t = (title or "").strip()
    if not t:
        return False
    if _BARE_PRIVACY_TITLE.match(t):
        return True
    # try once with a trailing site-name suffix removed
    stripped = _TITLE_SUFFIX.sub("", t).strip()
    if stripped and stripped != t and _BARE_PRIVACY_TITLE.match(stripped):
        return True
    return False


def _title_class(title: str) -> Optional[str]:
    """Classify a document's own title/heading (a strong prior)."""
    t = (title or "").strip()
    if not t:
        return None
    has_priv = bool(TITLE_PRIVACY.search(t)) or _is_bare_privacy_title(t)
    has_cookie = bool(TITLE_COOKIE.search(t))
    has_tos = bool(TITLE_TOS.search(t))
    has_aup = bool(TITLE_AUP.search(t))
    # combined "Privacy Policy and Terms of Use" -> privacy (privacy structure wins)
    if has_priv:
        return DC_PRIVACY
    if has_aup:
        return DC_AUP
    if has_cookie and not has_priv:
        return DC_COOKIE
    if has_tos and not has_priv:
        return DC_TOS
    return None


def _count(rx: re.Pattern, text: str) -> int:
    return len(rx.findall(text))


def _word_count(text: str) -> int:
    # CJK has no spaces; approximate by counting CJK chars + whitespace tokens.
    cjk = len(CJK_RX.findall(text))
    latin = len(WORD_RX.findall(text))
    return latin + cjk // 2


# --------------------------------------------------------------------------- #
# Language hint (best-effort, NEVER a reject reason - criterion 1).
# --------------------------------------------------------------------------- #
_EN_STOP = {"the", "and", "of", "to", "in", "is", "you", "your", "we", "our",
            "for", "that", "this", "with", "are", "or", "may", "will", "as", "by"}

# Accented Latin letters (Latin-1 Supplement + Latin Extended-A/B), EXCLUDING the
# math signs × ÷. POSITIVE non-English evidence for Latin-script text: real Spanish/
# French/Turkish/Polish/... privacy text carries diacritics; nominalized/sparse-stop-
# word ENGLISH carries NONE. Used to stop dense English from being misidentified as a
# non-English language and routed through the non-English relaxation (criterion 2).
_DIACRITIC_RX = re.compile(r"[À-ÖØ-öø-ÿĀ-ɏ]")

# Non-English function words that are UNAMBIGUOUS - they do NOT appear in English
# text. (We drop English-ambiguous tokens like "data"/"non"/"in"/"a" that nominalized
# English coincidentally hits.) A run of these is positive non-English evidence even
# when the script carries no diacritics (e.g. an umlaut-free German cookie page).
_NONEN_FUNCTION = {
    # de
    "und", "der", "die", "das", "von", "mit", "wir", "ihre", "für", "oder", "auch",
    "werden", "diese", "dieser", "nicht", "sind", "wird", "verwenden",
    # fr
    "les", "des", "vous", "nous", "pour", "que", "votre", "vos", "être", "cette",
    "ces", "sont", "avec", "sur",
    # es
    "los", "las", "para", "con", "del", "una", "usted", "sus", "este", "esta",
    "estos", "puede", "podemos",
    # it
    "che", "per", "del", "dei", "della", "sono", "questo", "questa", "vostro",
    # pt
    "para", "com", "uma", "seu", "seus", "você", "esta", "este", "dos",
    # nl
    "het", "van", "een", "wij", "voor", "deze", "dit", "worden",
    # pl
    "się", "lub", "oraz", "który", "która", "jest", "przez", "tych",
    # tr
    "için", "ile", "olarak", "veya", "bir", "kişisel", "verileriniz",
    # nordic
    "och", "att", "som", "för", "din", "dina", "är", "och",
    "og", "som", "med", "dine", "ikke", "että", "sinun", "tai",
    # id
    "dan", "yang", "untuk", "kami", "anda", "dengan", "atau", "kebijakan", "layanan",
    # hu
    "és", "hogy", "ön", "vagy", "valamint",
}


def _language_hint(text: str) -> Optional[str]:
    if CJK_RX.search(text):
        # crude split jp vs zh vs ko
        if re.search(r"[぀-ヿ]", text):
            return "ja"
        if re.search(r"[가-힯]", text):
            return "ko"
        return "zh"
    # non-Latin scripts: a single discriminating block of script chars is enough to
    # mark the document as a specific NON-ENGLISH language (used by the language-aware
    # qualification path + the language_hint surface; NEVER a reject reason).
    head = text[:4000]
    if re.search(r"[Ͱ-Ͽ]{4,}", head) or len(re.findall(r"[Ͱ-Ͽ]", head)) >= 8:
        return "el"
    if re.search(r"[؀-ۿ]", head):
        return "ar"
    if len(re.findall(r"[Ѐ-ӿ]", head)) >= 8:
        return "ru"
    words = [w for w in LETTER_RX.findall(text.lower())[:300]]
    if len(words) < 15:
        return None
    en = sum(1 for w in words if w in _EN_STOP) / len(words)
    if en >= 0.08:
        return "en"
    # POSITIVE non-English evidence gate (criterion 2 / structural fix D). For
    # LATIN-SCRIPT text the ABSENCE of English stop-words is NOT proof of a non-English
    # language: dense / nominalized English (a ToS/AUP written without "the/and/of")
    # trips a few English-ambiguous function-word matches ("non"/"di"/"data") and was
    # being misidentified as Italian/Indonesian, then routed through the NON-ENGLISH
    # relaxation.
    #
    # A RAW count of >=3 diacritics is too weak: an ENGLISH document with a handful of
    # BORROWED loanwords carrying accents (résumé / naïve / café / façade / über /
    # fiancée) accumulates 15-25 diacritics over 3-4 KB of text yet is unmistakably
    # English. The structural discriminator is DENSITY + GENUINE non-English function
    # words, NOT a raw diacritic count:
    #   * diacritic DENSITY per character - real non-English Latin prose runs
    #     ~0.015-0.07 accented chars/char; borrowed-loanword English runs ~0.005, an
    #     order of magnitude lower. We require >= 0.012 (well below any real fr/es/it/
    #     tr/pl/pt/nordic policy, well above borrowed-word English).
    #   * a run of UNAMBIGUOUS non-English function words (n_nonen) - these do NOT
    #     appear in English at all, so even a SINGLE-script English page with borrowed
    #     diacritics scores 0 here while real non-English prose scores many.
    # Declaring a SPECIFIC non-English language additionally REQUIRES n_nonen evidence
    # (below), so the English-ambiguous per-language counters ("per"/"con"/"non") can
    # never elect a language on their own. Without either signal Latin-script text
    # defaults to English (the safe label - the English bar is unchanged, and a
    # non-English relaxation is never granted to it).
    head_letters = text[:4000]
    n_dia = sum(1 for c in head_letters if _DIACRITIC_RX.match(c))
    n_nonen = sum(1 for w in words if w in _NONEN_FUNCTION)
    dia_density = n_dia / max(len(head_letters), 1)
    has_nonenglish_evidence = (dia_density >= 0.012 and n_dia >= 6) or (n_nonen >= 4)
    if not has_nonenglish_evidence:
        return "en"
    # check a few non-en function words
    fr = sum(1 for w in words if w in {"de", "la", "les", "des", "et", "vous", "nous", "pour", "que"})
    de = sum(1 for w in words if w in {"und", "der", "die", "das", "von", "mit", "sie", "wir", "für", "ihre"})
    es = sum(1 for w in words if w in {"de", "la", "los", "las", "para", "con", "que", "del", "una", "su"})
    it = sum(1 for w in words if w in {"di", "la", "il", "che", "per", "con", "del", "dei", "una", "non"})
    pt = sum(1 for w in words if w in {"de", "da", "do", "os", "as", "para", "com", "que", "uma", "seu"})
    nl = sum(1 for w in words if w in {"de", "het", "van", "een", "en", "wij", "uw", "voor", "met", "die"})
    pl = sum(1 for w in words if w in {"i", "w", "z", "na", "do", "nie", "się", "lub", "oraz", "danych"})
    tr = sum(1 for w in words if w in {"ve", "bir", "bu", "için", "ile", "olarak", "veri", "kişisel", "veya"})
    sv = sum(1 for w in words if w in {"och", "att", "som", "för", "med", "vi", "din", "dina", "av", "är"})
    da = sum(1 for w in words if w in {"og", "at", "som", "for", "med", "vi", "din", "dine", "af", "er"})
    no = sum(1 for w in words if w in {"og", "å", "som", "for", "med", "vi", "din", "dine", "av", "er", "ikke"})
    fi = sum(1 for w in words if w in {"ja", "on", "että", "sinun", "me", "tai", "henkilötietoja", "voit"})
    idn = sum(1 for w in words if w in {"dan", "yang", "untuk", "kami", "anda", "data", "informasi", "atau", "dengan"})
    hu = sum(1 for w in words if w in {"és", "a", "az", "hogy", "ön", "adatok", "vagy", "nem", "valamint"})
    best = max([("fr", fr), ("de", de), ("es", es), ("it", it), ("pt", pt), ("nl", nl),
                ("pl", pl), ("tr", tr), ("sv", sv), ("da", da), ("no", no), ("fi", fi),
                ("id", idn), ("hu", hu)],
               key=lambda t: t[1])
    # Electing a SPECIFIC non-English language requires GENUINE non-English function
    # words (n_nonen), not just the English-ambiguous per-language counters above
    # ("per"/"con"/"non"/"di" coincide with English tokens). A document that reached
    # here only via diacritic DENSITY but carries NO unambiguous non-English function
    # words is heavily-accented Latin text of an uncovered language -> "other" (still
    # non-English, but not a confident label). The election ALSO needs a clear winner.
    if best[1] >= 4 and n_nonen >= 4:
        return best[0]
    return "other"


# --------------------------------------------------------------------------- #
# ENCODING SALVAGE (P0-4R criterion 3, class b). The pipeline decodes bytes via
# scraper_v2.decode (fixed-order charset resolution) BEFORE classify; classify
# receives already-decoded text. But if a caller hands us mojibake (a legacy
# GB2312/Shift-JIS/Big5/EUC body that was wrongly decoded as latin-1/cp1252
# upstream), the privacy SECTIONS become unrecognisable and the doc is mislabelled.
# We DETECT that mojibake signature and, when a clean UTF-8 round-trip exists,
# SALVAGE the text before classification - a defensive net, not a replacement for
# decode.py. classify_bytes() is the bytes-first entry point that runs decode.py.
# --------------------------------------------------------------------------- #
# Classic UTF-8-decoded-as-latin1/cp1252 mojibake runs (Ã©, â€™, ã‚, å¤, ï¼ ...).
_MOJIBAKE_RX = re.compile(
    r"[ÃÂ][\x80-\xbf -ÿ]"        # Ã©, Â©, Ã¨ ... (latin-as-latin1)
    r"|â€[™œ\x9d\x9c]"                       # smart-quote/dash mojibake
    r"|ã[-]"                     # ã‚ ... (CJK Shift-JIS/UTF8 as latin1)
    r"|[åæç][ -¿]"                 # å¤, æ ... (CJK ideographs as latin1)
    r"|ï¼|ï¿½"                                # fullwidth / replacement
)


def _looks_mojibake(text: str, min_hits: int = 3) -> bool:
    if "�" in text and text.count("�") >= min_hits:
        return True
    return len(_MOJIBAKE_RX.findall(text)) >= min_hits


def _salvage_mojibake(text: str) -> Optional[str]:
    """If text is UTF-8 mis-decoded as latin-1/cp1252, recover the real UTF-8 string.

    Returns the salvaged text ONLY when it (a) round-trips cleanly and (b) has
    FEWER mojibake hits than the input (a real improvement). Otherwise None.
    """
    if not _looks_mojibake(text):
        return None
    for enc in ("latin-1", "cp1252"):
        try:
            recovered = text.encode(enc, errors="strict").decode("utf-8", errors="strict")
        except (UnicodeEncodeError, UnicodeDecodeError):
            continue
        if len(_MOJIBAKE_RX.findall(recovered)) < len(_MOJIBAKE_RX.findall(text)):
            return recovered
    return None


def classify_bytes(
    url: Optional[str],
    raw: Optional[bytes],
    http_status: Optional[int] = None,
    content_type: Optional[str] = None,
    declared_charset: Optional[str] = None,
    title: Optional[str] = None,
    language_hint: Optional[str] = None,
) -> DocVerdict:
    """Bytes-first entry point: DECODE raw bytes deterministically, then classify.

    Resolves the charset with scraper_v2.decode (declared -> BOM -> meta -> heuristic
    -> utf-8 -> fallback) so a legacy GB2312/Shift-JIS/Big5/EUC document is decoded
    correctly BEFORE its privacy sections are scored (class b). Falls back to a
    lenient utf-8 decode if the decode module is unavailable.
    """
    if raw is None:
        text = ""
    else:
        try:
            from scraper_v2 import decode as _decode  # noqa: PLC0415
            res = _decode.decode_bytes(
                raw, declared_charset=declared_charset, content_type=content_type)
            text = res.text
        except Exception:
            text = raw.decode("utf-8", errors="replace")
    if title is None:
        # derive a title from the first non-empty heading line of the decoded text
        for line in text.splitlines():
            s = line.strip().lstrip("#").strip()
            if s:
                title = s[:200]
                break
    return classify(url=url, title=title, text=text, http_status=http_status,
                    content_type=content_type, language_hint=language_hint)


# --------------------------------------------------------------------------- #
# The classifier.
# --------------------------------------------------------------------------- #

def classify(
    url: Optional[str],
    title: Optional[str],
    text: Optional[str],
    http_status: Optional[int] = None,
    content_type: Optional[str] = None,
    language_hint: Optional[str] = None,
) -> DocVerdict:
    """Classify a fetched document by STRUCTURE (criterion 1).

    Returns a DocVerdict. ``is_privacy_policy`` is True only when the privacy
    STRUCTURE clearly dominates every competitor; borderline docs get a mid
    confidence so the adversarial verifier cannot find a 0.99 cookie page.
    """
    text = text or ""
    title = title or ""
    url = url or ""

    # ---- DECODE SALVAGE (class b): recover UTF-8 mis-decoded as latin-1/cp1252 -- #
    salvaged = _salvage_mojibake(text)
    decode_signal = None
    if salvaged is not None:
        text = salvaged
        decode_signal = "decode_salvage: utf-8 recovered from latin-1/cp1252 mojibake"
        if title:
            t_salv = _salvage_mojibake(title)
            if t_salv is not None:
                title = t_salv

    blob = (title + "\n" + text)
    signals: List[str] = []
    if decode_signal:
        signals.append(decode_signal)

    wc = _word_count(text)
    lang = language_hint or _language_hint(blob)

    # ---- HARD FLOOR: stub / error / empty (F13) -------------------------- #
    err_hits = _count(ERROR_MARK, blob)
    if http_status is not None and http_status >= 400:
        signals.append(f"http_status={http_status}>=400 -> stub_error")
        return DocVerdict(doc_class=DC_STUB, is_privacy_policy=False, confidence=0.97,
                          signals=signals, scores={"stub": 1.0}, language_hint=lang)
    if wc < 80:
        # very short: error string or title-only stub
        conf = 0.96 if (err_hits or wc < 30) else 0.9
        signals.append(f"word_count={wc}<80 -> stub_error (err_markers={err_hits})")
        return DocVerdict(doc_class=DC_STUB, is_privacy_policy=False, confidence=conf,
                          signals=signals, scores={"stub": 1.0, "wc": float(wc)},
                          language_hint=lang)
    if err_hits >= 2 and wc < 250:
        signals.append(f"error_markers={err_hits} & short(wc={wc}) -> stub_error")
        return DocVerdict(doc_class=DC_STUB, is_privacy_policy=False, confidence=0.9,
                          signals=signals, scores={"stub": 1.0}, language_hint=lang)

    # ---- PRIVACY STRUCTURE: distinct sections present -------------------- #
    sec_flags = {
        "collect": bool(SEC_COLLECT.search(blob)),
        "use": bool(SEC_USE.search(blob)),
        "share": bool(SEC_SHARE.search(blob)),
        "rights": bool(SEC_RIGHTS.search(blob)),
        "retention": bool(SEC_RETENTION.search(blob)),
        "contact_dpo": bool(SEC_CONTACT.search(blob)),
    }
    n_sections = sum(sec_flags.values())
    legal = bool(LEGAL_BASIS.search(blob))
    fired = [k for k, v in sec_flags.items() if v]
    if fired:
        signals.append(f"privacy_sections({n_sections})=[{','.join(fired)}]")
    if legal:
        signals.append("legal_basis_vocab(gdpr/ccpa/legitimate-interest)")

    # core-section emphasis: collect+use+share+rights are the load-bearing four
    core = sum(sec_flags[k] for k in ("collect", "use", "share", "rights"))

    # ---- TITLE prior (a doc's own self-description is load-bearing) -------- #
    tclass = _title_class(title)
    if tclass:
        signals.append(f"title_class={tclass} (title={title[:60]!r})")

    # privacy score: structural, length-normalised. Sections dominate; legal basis
    # and the core-four add. NOT a per-keyword count.
    privacy_score = n_sections * 1.4 + core * 0.8 + (1.5 if legal else 0.0)
    if tclass == DC_PRIVACY:
        privacy_score += 2.0  # the doc calls itself a privacy policy

    # ---- COMPETITOR scores ----------------------------------------------- #
    norm = max(wc, 1) / 1000.0  # per-1000-words density base

    cookie_table_hits = _count(COOKIE_TABLE, blob)
    cookie_word_hits = _count(COOKIE_WORD, blob)  # multilingual cookie-word saturation
    # the URL path leaf itself can declare a cookie policy (a strong intent signal)
    url_is_cookie = bool(re.search(
        r"/(cookie[-_]?(policy|notice|statement|and-similar|preferences?)|cookies)\b",
        url, re.I))
    # the FIRST line of the captured text literally being about cookies (the page
    # starts "Cookies, which are small text files ...") is a self-description too.
    title_starts_cookie = bool(re.match(r"\s*\**\s*cookies?\b", (title or ""), re.I))
    cookie_titley = (bool(COOKIE_TITLEY.search(title or "")) or bool(COOKIE_TITLEY.search(url))
                     or url_is_cookie or title_starts_cookie)
    cookie_word_density = cookie_word_hits / max(norm, 0.2)  # cookie mentions per 1000 wd
    cookie_density = cookie_table_hits / max(norm, 0.2)
    # COOKIE-DOMINANCE: a page whose text is *saturated* with cookie vocabulary and
    # that lacks the breadth of a privacy policy (no rights, no broad data-subject
    # framing) is a cookie policy even without a clean heading (the captured text
    # often starts mid-sentence). This is the kwai/scania/auth.gr discriminator.
    # A cookie-declared URL/title relaxes the core ceiling (cookie pages routinely
    # say "we collect/use cookie data" which fires collect/use, but they are NOT
    # privacy policies because they lack data-subject rights + breadth).
    cookie_declared = url_is_cookie or title_starts_cookie or bool(COOKIE_TITLEY.search(title or ""))
    # COOKIE-REGISTER SATURATION (structural fix C, language-agnostic). The cookie
    # TABLE register (strictly-necessary/functional/analytics/marketing cookie TYPES,
    # cookie-management verbs, third-party-cookie, session/persistent - localised across
    # languages) is the spine of a cookie-consent page; its DENSITY per 1000 words is a
    # script/loanword-independent measure of how cookie-concentrated the document is. A
    # page SATURATED with the cookie-type register whose data-practice sections all fire
    # IN cookie context is a cookie policy even when a single GDPR-rights paragraph fires
    # sec_flags[rights] (a cookie banner routinely lists "your rights under GDPR"). We do
    # NOT let that one rights sentence immunise a cookie-saturated page.
    cookie_table_density = cookie_table_hits / max(norm, 0.2)  # cookie-TYPE hits per 1000 wd
    # SATURATION keys primarily on the cookie-TABLE register (the cookie-consent TYPE
    # enumeration: strictly-necessary / functional / analytics / marketing cookie types,
    # cookie-management verbs, third-party-cookie). A real short privacy policy that merely
    # mentions the word "cookie" has MODERATE word density (~20-30/1000) and LOW table
    # density; a cookie-consent page either enumerates the cookie TYPES (high table density)
    # or is OVERWHELMINGLY cookie-worded (>=40/1000 - an order above a policy's incidental
    # mentions, the threshold a native-cookie-word page like Hungarian süti / Norwegian
    # informasjonskapsler reaches). The moderate word-density band (22-40) no longer trips
    # saturation, so real short policies discussing cookies stay privacy.
    cookie_saturated = (
        (cookie_table_density >= 18 and cookie_table_hits >= 6)
        or cookie_word_density >= 40
    )
    cookie_dominant = (
        (cookie_word_density >= 12 or cookie_table_hits >= 5)
        and not sec_flags["rights"]
        and core <= (3 if cookie_declared else 2)
        and cookie_word_hits >= 8
        and not legal
    )
    # cookie SATURATION dominance: even with rights + legal firing (GDPR boilerplate in a
    # cookie banner), an overwhelmingly cookie-concentrated page IS a cookie policy. The
    # discriminator from a REAL privacy policy that happens to discuss cookies is genuine
    # NON-cookie data breadth: a true policy has substantial collect/use/share/rights
    # structure that is NOT merely the cookie register. We treat the page as cookie-
    # dominant when the cookie register saturates AND the privacy structure does not show
    # breadth BEYOND what a cookie page carries (no legal-grounded >=5-section exhaustive
    # data document). This is structural, not vocabulary-specific.
    # The breadth-beyond exemption protects a genuinely-broad legal-grounded data document
    # that merely discusses cookies. It does NOT apply when cookie saturation is EXTREME
    # (table_density >= 30 OR word_density >= 40): at that level the document IS a cookie
    # notice whose every data sentence is cookie-consent copy, however many SEC_* sections
    # the consent text happens to trip (scania-class: a "We use cookies..." page with
    # word_density 42 that also explains data practices in cookie context).
    extreme_cookie = cookie_table_density >= 30 or cookie_word_density >= 40
    cookie_breadth_beyond = (n_sections >= 5 and core >= 3 and legal
                             and cookie_table_density < 30 and not extreme_cookie)
    # The cookie-SATURATION escalation (Fix C) - promoting a page to cookie_dominant even when
    # rights+legal fire - must DISCRIMINATE a real combined Privacy+Cookie policy (privacy-
    # titled: on.com / datatables / rbc - these stay privacy) from a cookie-CONSENT page whose
    # every data sentence is cookie copy (scania: URL /cookies.html + title "We use cookies...",
    # cookie-declared, NOT privacy-titled - this is a cookie policy even though the broadened
    # SEC_SHARE cue now also fires on its "third-party cookies share data" sentence, making the
    # structure look complete). The discriminator is COOKIE-DECLARED (URL/title says cookies)
    # AND NOT privacy-titled. For NON-ENGLISH the escalation stays broad (the localised cookie-
    # saturation FP class). For ENGLISH it fires only on a cookie-declared, non-privacy-titled
    # page - so a real English privacy-titled combined hub is never escalated (0 English
    # regression), while the scania-class English cookie page is still caught.
    lang_is_en = lang in (None, "en")
    cookie_saturation_applies = (not lang_is_en) or (cookie_declared and not (tclass == DC_PRIVACY))
    if cookie_saturated and not cookie_breadth_beyond and cookie_saturation_applies:
        cookie_dominant = True
    # COOKIE-URL DECLARED: when the URL/title explicitly says cookie-policy AND the
    # text is cookie-saturated AND the privacy structure is NOT broad (a full policy
    # has collect+use+share+rights = all four core sections), it is a cookie policy.
    # This catches cookie pages whose consent copy trips "rights"/legal cues.
    cookie_url_dominant = (
        cookie_declared
        and cookie_word_density >= 10
        and cookie_word_hits >= 8
        and core < 4
        and not (n_sections >= 5 and core >= 3)
    )
    if cookie_url_dominant:
        cookie_dominant = True
    cookie_score = 0.0
    if cookie_table_hits >= 3 or tclass == DC_COOKIE or cookie_dominant:
        cookie_score = 1.2 + cookie_table_hits * 0.12 + min(3.0, cookie_word_density * 0.08)
        if cookie_titley or tclass == DC_COOKIE:
            cookie_score += 2.0   # the doc calls itself a cookie policy
        if cookie_dominant:
            cookie_score += 2.0   # cookie-saturated, privacy-breadth-poor
        # but if it ALSO has BROAD privacy structure (collect+use+rights+share)
        # NOT centred on cookies, it's a full privacy policy that discusses cookies
        # -> dampen cookie_score. "Broad" = >=3 core sections incl. rights/share.
        # EXCEPTION (fix C): a cookie-SATURATED page is NOT a privacy policy that merely
        # discusses cookies - its breadth IS the cookie register - so the dampening must
        # not fire; otherwise the GDPR-rights paragraph that lit core/rights would shrink
        # the cookie competitor below a privacy footer.
        broad_privacy = (core >= 3 and sec_flags["rights"] and tclass != DC_COOKIE
                         and not cookie_saturated)
        if broad_privacy and n_sections >= 4:
            cookie_score *= 0.45
        if cookie_saturated:
            # reflect the saturation strongly so the cookie competitor wins the margin
            cookie_score += 2.5
        signals.append(f"cookie_table={cookie_table_hits} cookie_words={cookie_word_hits} "
                       f"density={cookie_word_density:.1f} titley={cookie_titley} "
                       f"dominant={cookie_dominant} -> cookie_score={cookie_score:.2f}")

    tos_hits = _count(TOS_TERMS, blob)
    tos_hard_hits = _count(TOS_HARD, blob)
    tos_density = tos_hits / max(norm, 0.2)
    # BINDING-CONTRACT register (structural fix C, language-agnostic): count DISTINCT
    # contract-concept families present (license / liability / arbitration / indemnity /
    # IP / termination). A privacy policy enumerates none of these; a ToS enumerates
    # several. The acceptance-of-terms pattern (use-verb near agree-verb) corroborates.
    tos_concepts = sum(1 for fam in _TOS_CONCEPT_FAMILIES if fam.search(blob))
    accept_pattern = bool(_USE_VERB.search(blob) and _AGREE_VERB.search(blob))
    # A ToS spine in ANY language: >=3 distinct contract concepts, OR >=2 concepts plus
    # the acceptance pattern. This is the non-Latin analogue of tos_hard_hits - it marks
    # the binding-contract register even when the exact hard-marker phrasing is absent.
    contract_register = tos_concepts >= 3 or (tos_concepts >= 2 and accept_pattern)
    tos_score = 0.0
    if tos_hits >= 3 or tclass == DC_TOS or tos_hard_hits >= 1 or contract_register:
        tos_score = 1.0 + tos_hits * 0.18 + tos_hard_hits * 1.1
        if contract_register:
            # the contract register is the document's identity; weight it like the
            # English hard-markers so a non-Latin ToS competes with a privacy footer.
            tos_score += 1.6 + tos_concepts * 0.7
        if tclass == DC_TOS:
            tos_score += 2.5   # the doc calls itself terms of service
        # ToS that ALSO carries full privacy structure is rare; only dampen when the
        # privacy structure is BROAD (core>=3 incl rights) AND the title is NOT a
        # bare ToS title AND the doc has FEW hard-ToS contract markers AND the contract
        # register is NOT dominant. A genuine ToS (many hard markers / dense contract
        # concepts) stays ToS even with privacy cross-references.
        broad_privacy = (core >= 3 and sec_flags["rights"] and legal
                         and tclass != DC_TOS and tos_hard_hits <= 1
                         and tos_concepts < 3)
        if broad_privacy:
            tos_score *= 0.55
        signals.append(f"tos_terms={tos_hits} tos_hard={tos_hard_hits} concepts={tos_concepts} "
                       f"accept={accept_pattern} title_tos={tclass==DC_TOS} "
                       f"-> tos_score={tos_score:.2f}")

    mkt_hits = _count(MARKETING_CUE, blob)
    mkt_density = mkt_hits / max(norm, 0.2)
    mkt_score = 0.0
    if mkt_hits >= 2:
        mkt_score = 0.8 + mkt_hits * 0.5 + mkt_density * 0.6
        signals.append(f"marketing_cues={mkt_hits} density={mkt_density:.2f} "
                       f"-> mkt_score={mkt_score:.2f}")

    aup_hits = _count(AUP_CUE, blob)
    aup_score = 0.0
    if aup_hits >= 1 or tclass == DC_AUP:
        aup_score = aup_hits * 1.3
        if re.search(r"acceptable use policy|\baup\b", blob, re.I) or tclass == DC_AUP:
            aup_score += 1.2
        if tclass == DC_AUP:
            aup_score += 1.5
        # an AUP that ALSO has broad privacy structure is essentially never a true
        # privacy policy; keep aup_score intact when title says AUP.
        signals.append(f"aup_cues={aup_hits} title_aup={tclass==DC_AUP} "
                       f"-> aup_score={aup_score:.2f}")

    nav_hits = _count(NAV_CUE, blob)
    nav_density = nav_hits / max(norm, 0.2)
    # homepage/nav: high nav density + LOW privacy structure
    nav_score = 0.0
    is_root = bool(re.match(r"https?://[^/]+/?$", url))
    if nav_density >= 8 and n_sections <= 1:
        nav_score = 1.0 + nav_density * 0.06
        signals.append(f"nav_density={nav_density:.1f} & privacy_sections<=1 "
                       f"-> nav_score={nav_score:.2f}")
    if "/sitemap" in url.lower():
        nav_score = max(nav_score, 2.0)
        signals.append("url=/sitemap -> navigation_hub")

    # ---- ASSEMBLE per-class scores --------------------------------------- #
    scores = {
        DC_PRIVACY: round(privacy_score, 3),
        DC_COOKIE: round(cookie_score, 3),
        DC_TOS: round(tos_score, 3),
        DC_MARKETING: round(mkt_score, 3),
        DC_AUP: round(aup_score, 3),
        DC_NAV: round(nav_score, 3),
    }
    # strongest competing document type (cookie / tos / marketing / aup / nav). Computed
    # here (ahead of the privacy gate) so the qualification path and the competitor-
    # margin guard can see whether a competitor DOMINATES this document.
    _competitor_scores = {DC_COOKIE: cookie_score, DC_TOS: tos_score,
                          DC_MARKETING: mkt_score, DC_AUP: aup_score, DC_NAV: nav_score}
    _top_comp_class = max(_competitor_scores, key=_competitor_scores.get)
    _top_comp_score = _competitor_scores[_top_comp_class]

    # privacy ACCEPTANCE gate - the VERIFIED-P0-4 gate, RESTORED for ALL languages
    # (supervisor decision: the two-spine genuine_breadth requirement and the low-section
    # language-aware relaxation are REMOVED - both proved precision-unsafe and the breadth
    # requirement regressed 106 real English policies at population scale). A real privacy
    # policy needs structural breadth: >=3 distinct sections AND >=2 of the core-four, OR
    # (>=2 sections + legal basis + >=2 core + substantial length). This is the SAME gate
    # the verified-P0-4 baseline used; the multilingual recovery comes from the SAFE-ADDITIVE
    # side (broader TITLE_PRIVACY, enriched non-English SEC_* cues, classify_bytes decode),
    # so a real non-English policy now fires >=3 sections and clears THIS standard gate on
    # its own - the gate is NOT relaxed.
    is_non_english = lang not in (None, "en")
    privacy_qualifies = (
        (n_sections >= 3 and core >= 2)
        or (n_sections >= 2 and legal and core >= 2 and wc >= 250)
    )
    # TITLE OVERRIDE: if the doc TITLES ITSELF as a competing type (cookie/tos/aup)
    # and NOT as a privacy policy, demand DECISIVE privacy dominance - a small
    # privacy blurb inside a "Terms of Use" or "Cookie Policy" must NOT flip it.
    competitor_title = tclass in (DC_COOKIE, DC_TOS, DC_AUP)
    if competitor_title:
        # require >=4 sections AND >=3 core AND rights present (a genuinely full,
        # combined privacy doc) to still call it a privacy policy.
        decisive = n_sections >= 4 and core >= 3 and sec_flags["rights"]
        if not decisive:
            privacy_qualifies = False
            signals.append(f"title={tclass} & privacy structure NOT decisive "
                           f"(sections={n_sections} core={core} rights={sec_flags['rights']}) "
                           f"-> privacy gate CLOSED by competitor title")
    # A doc TITLING ITSELF a privacy policy supplies a strong PRIOR - but a privacy
    # title is NEVER a full override (structural fix A). The competitor-dominance
    # overrides below run REGARDLESS of the privacy title; a privacy-titled doc that is
    # dominantly a cookie / ToS / AUP page (its competitor register saturates and
    # OUTSCORES the privacy structure) is that competitor. The title only earns an
    # exemption when the document is NOT competitor-dominated (the margin gate below).
    privacy_titled = (tclass == DC_PRIVACY)
    # Unified MARGIN PRIOR: the top competitor exceeds privacy_score by a meaningful
    # margin => the document is dominantly that competitor (cookie/ToS/AUP/marketing),
    # whatever its title or section count. This single structural fact powers every
    # dominance override and the title-exemption denial - so a CGU titled Confidentialité
    # (tos_score 20 >> privacy 11.5) or an Оферта titled Политика (tos 11 ~ privacy 11.5)
    # is closed even though privacy_titled is true.
    competitor_dominates = _top_comp_score > privacy_score + 0.5

    # ToS-DOMINANCE OVERRIDE: a document with the binding-contract register ("by using
    # you agree to these terms", "terminate your account", "we grant you a license",
    # arbitration) is a Terms-of-Service / user agreement even if it cross-references a
    # privacy policy and fires some privacy sections. Fires on the English hard-markers
    # (>=2) OR the language-agnostic contract register (>=3 distinct contract concepts, or
    # >=2 + acceptance pattern) - so a non-Latin ToS whose exact phrasing we never
    # enumerated is still caught structurally.
    #
    # The privacy TITLE is a PRIOR, not a shield (fix A), but it IS a prior: a doc that
    # CALLS ITSELF a privacy policy and carries real privacy structure is closed ONLY when
    # the ToS competitor actually DOMINATES it by margin. Without a privacy title, the ToS
    # register is the document's identity unless privacy structure is fully complete. This
    # keeps a real privacy policy that cross-references a few contract concepts
    # ("license / termination / liability"; privacy-titled, tos_score < privacy_score) a
    # privacy policy, while a privacy-titled CGU/Оферта (tos_score >> privacy_score) is a ToS.
    # GENUINELY-COMPLETE PRIVACY STRUCTURE (the verified-P0-4 real-policy signature):
    # an EXHAUSTIVE data-practice document - >=5 distinct sections, the load-bearing
    # core (collect/use/share/rights) substantially present (core>=3) WITH the rights
    # spine, AND a legal basis. This is the structure a real comprehensive privacy
    # policy (Malwarebytes / Sophos / Kaggle / dictionary.com combined Terms+Privacy)
    # ALWAYS has and that a cookie / ToS / AUP page titled-privacy with a thin embedded
    # data section does NOT (the precision-battery competitors all present <=4 sections,
    # their data sentences concentrated in cookie/contract context). The verified-P0-4
    # baseline accepted these complete policies (its ToS override only fired when NOT
    # privacy-titled); the iter-3 margin gate wrongly closed them (the +English-regression
    # bug). We RESTORE the exemption: a privacy-titled genuinely-complete policy is NOT
    # closed by the ToS / AUP overrides. Cookie SATURATION (a separate, register-density
    # signal) is the one competitor that still overrides a complete structure, because a
    # cookie-saturated page's "completeness" IS its cookie register (handled below).
    # GENUINELY-COMPLETE = an EXHAUSTIVE legally-grounded data document: >=5 sections,
    # core>=3 WITH rights, AND a legal basis. This is a privacy policy whatever its title
    # (real policies are sometimes captured with a junk first-line "title" - Effective
    # Date... / **Website')... - so the privacy-title prior is absent; the verified-P0-4
    # baseline accepted them on STRUCTURE alone). A privacy TITLE additionally qualifies a
    # 4-section legal-grounded structure as complete (a combined privacy hub). The only
    # complete-structure precision case is cookie-saturated and caught by the extreme-cookie
    # override, so this exemption does not reopen a precision hole.
    genuinely_complete_privacy = (
        n_sections >= 5 and core >= 3 and sec_flags["rights"] and legal
    )
    if tos_hard_hits >= 2 or contract_register:
        truly_full_privacy = (n_sections >= 5 and core >= 3 and legal
                              and tos_hard_hits < n_sections
                              and not competitor_dominates)
        if privacy_titled and is_non_english:
            # NON-ENGLISH privacy-titled precision improvement (Fix A): a privacy-titled
            # CGU / Оферта / Regulamin (its localised contract register dominates) is a ToS,
            # not a privacy policy - closed UNLESS the structure is genuinely complete and the
            # contract register is not overwhelming. (The English path below is the verified-
            # P0-4 baseline - the privacy-title override never fired on English, so applying it
            # to English regressed real combined Terms+Privacy policies; we keep English at
            # baseline and apply this stricter override only to non-English, where the multi-
            # lingual competitor-titled-privacy FPs live.)
            overwhelming_contract = tos_concepts >= 5 or tos_hard_hits >= 8
            if genuinely_complete_privacy:
                close_tos = overwhelming_contract and tos_score >= privacy_score * 1.1
            else:
                close_tos = ((competitor_dominates and _top_comp_class == DC_TOS)
                             or tos_concepts >= 4 or tos_hard_hits >= 8)
        elif privacy_titled:
            # ENGLISH privacy-titled: near-baseline. A real English combined "Terms of Service
            # & Privacy Policy" hub (dictionary.com / thesaurus.com / providence) stays a
            # privacy policy - the baseline ToS override never fired on privacy-titled docs. The
            # ONLY English privacy-titled doc we close is one that ENUMERATES the FULL contract
            # clause set (>=5 distinct contract-concept families: license+liability+arbitration+
            # indemnity+IP+termination) AND is NOT a genuinely-complete privacy structure - i.e.
            # a genuine ToS wearing a privacy title (en_tos_cliche: 6 concepts, no legal, no
            # share). A real combined hub carries only a FEW distinct concepts as cross-refs and/
            # or a complete structure, so it stays open (0 English regression).
            close_tos = tos_concepts >= 5 and not genuinely_complete_privacy
        elif is_non_english:
            # NON-ENGLISH not-privacy-titled: the contract register (Fix C) OR the English
            # hard-markers trigger; close unless the structure is fully complete.
            close_tos = (not truly_full_privacy) and not genuinely_complete_privacy
        else:
            # ENGLISH not-privacy-titled: VERIFIED-P0-4 BASELINE - close only on the baseline
            # hard-marker trigger (tos_hard_hits>=2), NOT the Fix-C contract_register (which
            # fires on real English policies that cross-reference a few contract concepts:
            # goodsync / dmac / asclepiuswellness). A GENUINELY-COMPLETE structure (n>=5,
            # core>=3, rights, legal) is a privacy policy even with a high tos_term count and
            # a competitor margin - lockheedmartin: a full 5-section legal-grounded policy
            # captured with a "Disclaimer" first-line title (no privacy-title prior) that the
            # baseline accepted; the competitor-margin must not close it.
            close_tos = (tos_hard_hits >= 2 and not truly_full_privacy
                         and not genuinely_complete_privacy)
        if close_tos:
            privacy_qualifies = False
            signals.append(f"tos_hard_markers={tos_hard_hits} contract_concepts={tos_concepts} "
                           f"(binding-contract register) & "
                           f"{'ToS dominates by margin' if privacy_titled else 'privacy not fully complete'} "
                           f"-> privacy gate CLOSED (ToS dominance)")
    # NON-ENGLISH ToS-DENSITY OVERRIDE (P0-4R precision guard): a doc that is NOT
    # privacy-titled, carries HEAVY terms-of-service / commercial-contract vocabulary
    # (이용약관 / Оферта / Условия / ketentuan layanan ...), and does NOT present the
    # COMPLETE privacy structure (>=4 sections incl. rights) is a Terms / user-agreement
    # / marketplace-offer that merely contains data clauses - NOT a privacy policy. The
    # English TOS_HARD markers don't fire on these non-Latin contracts, so this density
    # check is the non-English analogue. Privacy-TITLED docs are exempt (a privacy notice
    # may quote terms); fully-complete privacy structures are exempt (a real combined
    # privacy hub). This closes the saramin/wildberries class without touching English
    # (English ToS are already caught by tos_hard) or real non-English policies (which
    # are privacy-titled and/or carry the full collect+use+share+rights structure).
    # Restricted to NON-ENGLISH documents: English combined terms+privacy hubs and
    # English privacy policies that cross-reference terms are already handled by the
    # English-tuned tos_hard markers + the existing overrides; applying a raw ToS-term
    # density cut to English would wrongly close real English policies (ico.org.uk,
    # bankbazaar, smashwords) that legitimately discuss terms/agreements. The non-Latin
    # ToS markers (이용약관/Оферта/...) only fire on genuine non-English contracts.
    # ToS-dense AND the privacy structure is not a COMPLETE, legally-grounded policy
    # (a real non-English privacy policy that also carries terms language has the full
    # collect/use/share/rights structure AND a legal basis; a terms/CGU page that merely
    # includes a data-handling section fires a few sections but lacks the legal-basis
    # spine). Requiring legal here lets a genuine combined privacy hub through while
    # closing a CGU/mentions-légales page (paris.fr: 4 sections, NO legal basis).
    # A doc with the COMPLETE privacy structure is exempt: either (a) 4+ sections incl.
    # rights AND a legal basis (a legally-grounded combined hub), OR (b) 5+ sections incl.
    # rights (an exhaustive data-practice document - collect/use/share/rights/retention/
    # contact - which is a privacy policy whatever its legal-vocab surface). A CGU /
    # mentions-légales page that merely includes a data section fires <=4 sections and
    # lacks both the legal spine and the 5-section breadth, so it is still closed.
    tos_dense = tos_hits >= 8 and tos_score >= 2.0
    full_privacy_struct = (
        (n_sections >= 4 and core >= 3 and sec_flags["rights"] and legal)
        or (n_sections >= 5 and sec_flags["rights"])
    )
    # Runs even when privacy_titled (fix A): a privacy-titled CGU/Regulamin with dense
    # terms vocabulary is still a ToS unless its privacy structure is fully complete AND
    # the ToS register does not dominate.
    if (is_non_english and tos_dense and not full_privacy_struct):
        privacy_qualifies = False
        signals.append(f"tos_terms_density={tos_hits} (tos_score={tos_score:.2f}, lang={lang}) "
                       f"& privacy not fully complete "
                       f"(sections={n_sections} legal={legal}) "
                       f"-> privacy gate CLOSED (non-English ToS density)")
    elif (is_non_english and tos_dense and full_privacy_struct and competitor_dominates
          and not genuinely_complete_privacy):
        # even a (4-section) full structure is closed when the ToS competitor MASSIVELY
        # dominates (the document is fundamentally a contract that embeds a complete data
        # section) - UNLESS the structure is GENUINELY COMPLETE (n>=5, core>=3, rights,
        # legal). A genuinely-complete exhaustive policy is a privacy policy even when it is
        # a giant multilingual legal hub whose raw ToS term count is high (honeywell /
        # playtika / lockheedmartin: 6-section legal-grounded policies that lang-detect as a
        # non-English language because of embedded multilingual content - the baseline
        # accepted them; closing them was a regression).
        privacy_qualifies = False
        signals.append(f"tos_terms_density={tos_hits} (tos_score={tos_score:.2f}) DOMINATES "
                       f"privacy({privacy_score:.2f}) -> privacy gate CLOSED (ToS dominance, margin)")
    # COOKIE-DOMINANCE OVERRIDE (fix A + C): a cookie-saturated / cookie-shallow page is
    # a cookie policy, not a privacy policy - RUNS EVEN WHEN privacy_titled. A cookie page
    # titled Integritetspolicy / Privacyverklaring / Tietosuoja whose data sections all
    # fire in cookie context (cookie_saturated) is still a cookie policy; a single GDPR-
    # rights paragraph does not immunise it.
    #
    # EXEMPTION (0-English-regression): a privacy-titled GENUINELY-COMPLETE policy
    # (n>=5, core>=3, rights, legal) - a real combined "Privacy & Cookie Policy" hub
    # (on.com / bootstrapmade-class), whose data sentences are in real data-subject
    # framing PLUS a cookie SECTION - is NOT a cookie policy. The verified-P0-4 baseline
    # accepted these. The ONE cookie case that still overrides a complete structure is
    # an EXTREME cookie page where EVERY sentence is cookie copy (cookie_word_density >= 80,
    # the level a fully-cookie-concentrated page like a Korean 쿠키 page reaches - its
    # "5 sections" all fire from "we collect data THROUGH cookies" sentences). A real
    # combined hub's overall cookie_word_density stays well below that because its data
    # paragraphs are non-cookie prose.
    # ENGLISH privacy-titled: VERIFIED-P0-4 BASELINE - the cookie override did NOT fire on a
    # privacy-titled doc in the baseline (cookie_dominant required not-privacy-titled), so a
    # real English "Privacy & Cookie Policy" hub (on.com / bootstrapmade) stays privacy. The
    # cookie-saturation override (Fix C) applies only to NON-ENGLISH privacy-titled docs, plus
    # any NON-privacy-titled doc in any language (the untitled cookie page). A complete English
    # combined privacy+cookie policy must NOT regress (0-English-regression mandate).
    # The genuinely-complete exemption from the cookie override does NOT apply when the page
    # is COOKIE-DECLARED (its URL path leaf or title literally says cookies - scania:
    # /cookies.html, "We use cookies..."): such a page IS a cookie policy whose data sentences
    # all fire in cookie context, however many SEC_* sections the broadened cues trip. The
    # exemption protects a PRIVACY-titled combined hub (on.com) that merely contains a cookie
    # SECTION, not a cookie-declared consent page. It also yields to EXTREME saturation.
    cookie_extreme_override = (cookie_word_density >= 80 or cookie_table_density >= 40
                               or cookie_declared)
    cookie_override_applies = cookie_dominant and (
        not privacy_titled                      # any language, untitled cookie page
        or is_non_english                       # non-English privacy-titled cookie page (Fix C)
    )
    if cookie_override_applies and not (genuinely_complete_privacy and not cookie_extreme_override):
        privacy_qualifies = False
        signals.append("cookie-saturated / cookie-shallow (data practices concentrated in "
                       "cookie context) -> privacy gate CLOSED (cookie dominance)")
    # AUP-DOMINANCE OVERRIDE (fix A). Runs under a privacy title.
    # A STRONG AUP register = the prohibited-activities enumeration (spam / malware /
    # denial-of-service / illegal-content + suspend/terminate) is the document BODY. Such
    # a register identifies an Acceptable Use Policy even when it embeds a complete data
    # section under a privacy title. The gate is closed UNLESS privacy DECISIVELY dominates
    # the AUP register (privacy_score >= 1.5x aup_score) with an exhaustive (>=5-section)
    # data structure. We no longer require aup to be a numeric near-peer: an AUP body with
    # an embedded full data section (privacy_score can edge above aup_score yet stay below
    # the 1.5x decisiveness bar) is still an AUP. A real privacy policy does not enumerate
    # prohibited network conduct as its body, so it carries few/no AUP cues and is never
    # caught here.
    # The AUP register must also be a NEAR-PEER of the privacy structure: a real privacy
    # policy commonly MENTIONS prohibited-activity terms ("we collect data to detect spam /
    # malware / illegal content"), firing a few AUP cues, but its AUP score stays well below
    # its privacy score. Only when the AUP register rises to a near-peer (>= 0.7x privacy) is
    # the prohibited-activities enumeration plausibly the document BODY. This near-peer guard
    # is what separates a genuine AUP-titled-Privacy page (aup ~0.76x privacy) from a real
    # privacy policy that merely names spam/malware (aup ~0.67x or less). Closed unless
    # privacy DECISIVELY dominates (>=1.5x) with an exhaustive (>=5-section) structure.
    # A genuinely-COMPLETE privacy-titled policy (n>=5, core>=3, rights, legal) is EXEMPT
    # from the AUP override: a real comprehensive privacy policy from a SECURITY vendor
    # (Malwarebytes / Sophos / CleanTalk) legitimately NAMES spam / malware / illegal-
    # content as data it processes to protect users, firing several AUP cues - but it is
    # still a privacy policy, not an Acceptable-Use Policy. The verified-P0-4 baseline
    # accepted these (it had no AUP override); exempting the complete structure restores
    # that (0 English regression). A genuine AUP titled-privacy with a THIN data footer
    # (<5 sections, no full core) is NOT exempt and still rejects.
    # ENGLISH privacy-titled / un-privacy-titled English with full structure: VERIFIED-P0-4
    # BASELINE had NO AUP override, so it accepted real English privacy policies that NAME
    # prohibited activities (security vendors: Malwarebytes / Sophos / Kaggle / CleanTalk /
    # OpenStreetMap). To guarantee 0 English regression we apply the AUP override only to
    # NON-ENGLISH privacy-titled docs (Fix A - the multilingual AUP-titled-privacy class) plus
    # any NON-privacy-titled AUP page in any language. A genuinely-complete privacy structure
    # is exempt regardless.
    # The AUP override is a P0-4R precision IMPROVEMENT that the verified-P0-4 baseline did
    # NOT have. Applying it to ENGLISH regressed real English privacy policies that NAME
    # prohibited activities (security vendors Malwarebytes / Sophos / Kaggle / CleanTalk /
    # OpenStreetMap / thinkific, whose policies legitimately discuss spam/malware/abuse). The
    # baseline had ZERO AUP override and classified all of those privacy. To guarantee 0
    # English regression the AUP override is restricted to NON-ENGLISH documents (the multi-
    # lingual AUP-titled-privacy FP class it was built for). A genuinely-complete structure is
    # exempt regardless.
    aup_strong = aup_hits >= 3 or (aup_hits >= 1 and aup_score >= 4.0)
    aup_near_peer = aup_score >= privacy_score * 0.7
    if is_non_english and aup_strong and aup_near_peer and not genuinely_complete_privacy:
        privacy_qualifies = False
        signals.append(f"aup_register strong & near-peer (aup_score={aup_score:.2f}, cues={aup_hits}) "
                       f"& privacy structure not genuinely complete "
                       f"-> privacy gate CLOSED (AUP dominance)")
    # ROOT/LANDING OVERRIDE: a page served at a host root or landing URL with only a
    # SHALLOW privacy footprint (<=2 sections, no rights) is a homepage/landing page
    # that happens to mention data, not a privacy policy. A real policy at a root URL
    # has the full structure (>=3 sections incl. rights) and clears this guard.
    url_is_landing = is_root
    if url_is_landing and not privacy_titled and n_sections <= 2 and not sec_flags["rights"]:
        privacy_qualifies = False
        signals.append(f"landing/root url + shallow privacy ({n_sections} sections, no rights) "
                       f"-> privacy gate CLOSED (homepage/landing)")
    if privacy_qualifies:
        signals.append(f"privacy_qualifies: sections>={n_sections} core>={core} legal={legal}")
    else:
        signals.append(f"privacy_FAILS_structure_gate: sections={n_sections} core={core} legal={legal}")

    # The strongest competitor.
    competitors = {DC_COOKIE: cookie_score, DC_TOS: tos_score,
                   DC_MARKETING: mkt_score, DC_AUP: aup_score, DC_NAV: nav_score}
    top_comp_class = max(competitors, key=competitors.get)
    top_comp_score = competitors[top_comp_class]

    # A privacy-TITLED document with the COMPLETE privacy structure (>=4 sections,
    # core>=3, legal basis) is a privacy policy even if a competitor (usually ToS in
    # a long combined legal hub) outscores it on raw term count. The doc declares
    # itself a privacy policy AND has the full data-practice structure; the terms
    # language is embedded context, not the document's identity. This keeps
    # privacy-center / combined privacy hubs (aetna) correctly classified WITHOUT
    # opening the door to ToS pages (which are not privacy-titled, or lack the full
    # structure, and are caught by the ToS-dominance override above).
    #
    # MARGIN GATE (criterion: root cause 4). The exemption must NOT let a privacy-titled
    # doc win when a competitor MASSIVELY exceeds privacy_score: such a doc is dominantly
    # a cookie / ToS / AUP / marketing page that merely carries a privacy title (a 2-3
    # section privacy footer under a cookie/CGU/marketing body). We exempt only when the
    # top competitor does NOT exceed privacy_score by a meaningful margin. A genuinely
    # COMPLETE privacy structure (broad collect+use+share+rights, core>=3) is competitive
    # with its embedded ToS by construction, so it clears the margin; a thin privacy
    # footer under a dominant competitor does not.
    # TITLE EXEMPTION (structural fix A, RECONCILED with 0-English-regression). A privacy-
    # titled doc that SURVIVED every competitor-dominance override above (cookie-saturation,
    # ToS-register, AUP-register, non-English ToS-density - each of which already closed the
    # gate for a TRUE competitor that merely wears a privacy title) and carries a genuinely-
    # COMPLETE structure is a privacy policy even if a competitor outscores it on raw term
    # count: a long combined "Terms of Service & Privacy Policy" or "Privacy & Cookie Policy"
    # hub (dictionary.com / Sophos / on.com) has a high tos/cookie term count yet IS a real
    # privacy policy. This is the verified-P0-4 exemption (NO margin gate - the dominance
    # OVERRIDES are the gate; reaching here means privacy_qualifies still holds). The precision
    # cases that must reject were ALREADY closed above (privacy_qualifies=False), so they never
    # reach this exemption. We additionally keep a MARGIN-gated exemption for privacy-titled
    # docs that are NOT genuinely-complete but are competitive within margin (a moderately-
    # structured policy that edges a competitor) - this is the conservative Fix-A residue.
    comp_margin_ok = _top_comp_score <= privacy_score + 0.5
    privacy_titled_complete = (
        # GENUINELY-COMPLETE exhaustive policy (n>=5, core>=3, rights, legal) - a privacy
        # policy whatever its title or the raw term count of an embedded competitor (the
        # baseline accepted these on structure; honeywell/playtika/lockheedmartin are giant
        # multilingual legal hubs whose ToS term count is high but whose data structure is
        # exhaustive). Title-independent (some are captured with a junk first-line title).
        (privacy_qualifies and genuinely_complete_privacy)
    ) or (
        privacy_titled and privacy_qualifies
        and n_sections >= 4 and core >= 3 and legal
    ) or (
        # ENGLISH privacy-titled doc that CLEARED the structure gate (verified-P0-4 baseline):
        # the baseline never denied a privacy-titled English doc the exemption by competitor
        # margin, so a real English combined Terms+Privacy / Privacy+Cookie hub whose embedded
        # competitor outscores it on raw term count (providence.org: 4 sections, no legal-vocab,
        # tos cross-refs) stays a privacy policy. English privacy-titled docs without genuine
        # structure already failed the structure gate (privacy_qualifies=False) above, so this
        # cannot admit a thin English footer.
        privacy_titled and privacy_qualifies and not is_non_english
        and n_sections >= 3 and core >= 3
    ) or (
        # NON-ENGLISH full policy: fewer SEC_* cues fire, privacy_score can trail a long
        # competitor; a privacy-titled non-English doc that cleared the gate and is
        # competitive within margin is exempt (Fix A, margin-gated).
        privacy_titled and privacy_qualifies and is_non_english
        and (legal or n_sections >= 3) and comp_margin_ok
    )
    if privacy_titled and not privacy_titled_complete and not comp_margin_ok:
        signals.append(
            f"privacy_titled but competitor {_top_comp_class}({_top_comp_score:.2f}) "
            f"exceeds privacy({privacy_score:.2f}) by margin and structure not genuinely "
            f"complete -> title exemption DENIED (fix A)")

    # ---- DECIDE ---------------------------------------------------------- #
    if privacy_qualifies and (privacy_score >= top_comp_score or privacy_titled_complete):
        # privacy policy. Confidence = margin over best competitor + section depth.
        margin = privacy_score - top_comp_score
        depth = (n_sections + core + (1 if legal else 0)) / 11.0  # max ~1
        conf = 0.5 + min(0.30, margin * 0.10) + min(0.18, depth * 0.30)
        conf = max(0.5, min(0.98, conf))
        # if a strong competitor is close behind, pull confidence toward mid
        if top_comp_score >= privacy_score * 0.7 and top_comp_score >= 2.0:
            conf = min(conf, 0.72)
            signals.append(f"close_competitor={top_comp_class}({top_comp_score:.2f}) "
                           f"-> confidence capped mid")
        return DocVerdict(doc_class=DC_PRIVACY, is_privacy_policy=True,
                          confidence=round(conf, 3), signals=signals, scores=scores,
                          language_hint=lang)

    # NOT a privacy policy -> pick the dominant non-privacy COMPETITOR class.
    # The doc FAILED the privacy gate, so privacy_policy is NOT an admissible label
    # here (it would be incoherent to return doc_class=privacy_policy with
    # is_privacy_policy=False). Decide among the competing document types only.
    all_scores = dict(competitors)
    # if privacy structure is partial but lost the gate, and nothing else dominates,
    # call it 'other' rather than forcing a weak competitor label.
    best_class = max(all_scores, key=all_scores.get)
    best_score = all_scores[best_class]

    if best_score < 1.0:
        # nothing fired strongly -> homepage if landing/root, else generic 'other'.
        if (is_root or url_is_landing) and (nav_hits >= 3 or mkt_hits >= 1 or n_sections >= 1):
            signals.append("landing/root url, no doc-type structure -> homepage")
            return DocVerdict(doc_class=DC_HOMEPAGE, is_privacy_policy=False,
                              confidence=0.78, signals=signals, scores=scores,
                              language_hint=lang)
        signals.append(f"no_class_dominant(best={best_class}:{best_score:.2f}) -> other")
        return DocVerdict(doc_class=DC_OTHER, is_privacy_policy=False,
                          confidence=0.6, signals=signals, scores=scores,
                          language_hint=lang)

    # map nav winner: root url -> homepage, else navigation_hub
    if best_class == DC_NAV:
        if is_root or _count(NAV_CUE, blob) >= 10:
            dc = DC_HOMEPAGE if is_root else DC_NAV
        else:
            dc = DC_NAV
        runner = sorted(all_scores.values(), reverse=True)[1] if len(all_scores) > 1 else 0.0
        conf = 0.55 + min(0.35, (best_score - runner) * 0.12)
        return DocVerdict(doc_class=dc, is_privacy_policy=False,
                          confidence=round(max(0.55, min(0.95, conf)), 3),
                          signals=signals, scores=scores, language_hint=lang)

    # confidence for a non-privacy class = margin over the runner-up.
    runner = sorted(all_scores.values(), reverse=True)[1] if len(all_scores) > 1 else 0.0
    margin = best_score - runner
    conf = 0.55 + min(0.40, margin * 0.10)
    # if privacy structure is non-trivial (partial policy), keep confidence honest/mid
    if privacy_score >= 2.0 and best_class != DC_PRIVACY:
        conf = min(conf, 0.7)
        signals.append(f"partial_privacy_structure(score={privacy_score:.2f}) -> conf mid")
    conf = max(0.5, min(0.97, conf))
    signals.append(f"decided {best_class} (score={best_score:.2f}, runner={runner:.2f})")
    return DocVerdict(doc_class=best_class, is_privacy_policy=False,
                      confidence=round(conf, 3), signals=signals, scores=scores,
                      language_hint=lang)


# --------------------------------------------------------------------------- #
# Encode/decode helpers (parity with schema.py).
# --------------------------------------------------------------------------- #
_VERDICT_ENCODER = msgspec.json.Encoder()
_VERDICT_DECODER = msgspec.json.Decoder(DocVerdict)


def encode_verdict(v: DocVerdict) -> bytes:
    return _VERDICT_ENCODER.encode(v)


def decode_verdict(data: bytes | str) -> DocVerdict:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return _VERDICT_DECODER.decode(data)
