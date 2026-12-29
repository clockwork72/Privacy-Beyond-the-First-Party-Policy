"""Direct comparison prompt and response parser used for A7."""
import json
import re

PROMPT_VERSION = "a7-2026-11-07-bidirectional"
PROMPT = """You audit two privacy policies: the privacy policy of a website and the privacy policy of a third \
party that the website loads on its pages (an ad network, analytics service, widget, etc.). Use only what is \
written; do not look anything up.

List every place where the two policies are inconsistent about the same kind of data, using these definitions:

- Type 1 (contradiction): the website statement covers its partners or third parties: it says what its \
partners or third parties do, may do, or must do (e.g. "our partners never sell your data", "we require our \
vendors to delete data after 30 days"). The third party's statement about data it gets through websites like \
this one contradicts it: both cannot be true at the same time for the same data.
- Type 2 (cross-policy disclosure asymmetry): the website statement speaks only about the website's own \
processing (e.g. "we do not sell your data", "we keep your data for 24 months"), and the third party discloses \
a different practice on the same kind of data that it obtains through websites like this one. \
Both can be true, but reading the website's policy alone does not show what the third party discloses.

Only four topics count: whether the practice happens at all, e.g. selling or sharing ("practice"); the \
purposes the data is used for ("purpose"); consent, i.e. whether the practice needs the user's agreement \
("consent"); how long the data is kept ("retention").

Rules:
- Same kind of data and same situation only: not "personal data" in general on one side and one specific \
data type on the other; not a section limited to one group, product or law (for example California \
residents, signed-in members, an app) against a statement about a different group; not the third party's \
statements about its own business customers, employees or account holders.
- Silence is not an inconsistency: if one side says nothing on the point, do not list it.
- Count mismatches in either direction: either the website or the third party can be the more protective side.
- Do not list pairs that are compatible.
- Quote each sentence exactly as it appears in the policy, one sentence per side.

Return ONLY a JSON array (no prose, no code fences), one object per inconsistency:
[{{"type": 1, "topic": "practice|purpose|consent|retention", "practice": "short description", \
"website_sentence": "...", "third_party_sentence": "...", "more_protective": "website|third_party|unclear"}}]
"type" is 1 or 2. Return [] if there is none.

=== WEBSITE PRIVACY POLICY ({site}) ===
{fp_text}

=== THIRD-PARTY PRIVACY POLICY ({vendor}) ===
{tp_text}
"""


def parse(text: str):
    t = (text or "").strip()
    for cand in (t, *(m.group(1) for m in [re.search(r"```(?:json)?\s*(.*?)\s*```", t, re.S)] if m)):
        try:
            v = json.loads(cand)
            if isinstance(v, list):
                return v
        except (json.JSONDecodeError, TypeError):
            pass
    i, j = t.find("["), t.rfind("]")
    if 0 <= i < j:
        try:
            v = json.loads(t[i:j + 1])
            if isinstance(v, list):
                return v
        except json.JSONDecodeError:
            pass
    return None
