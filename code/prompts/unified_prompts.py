"""Prompt registry: a single import point for every prompt the pipeline uses.

The prompts themselves live next to the code that sends them, so this module
re-exports rather than copies: there is one source of truth per prompt.

Versions are the ones that produced the corpus results reported in the paper
(pipeline commit in ``code/pipeline/COMMIT``).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import _bootstrap  # noqa: E402,F401  (puts code/pipeline on sys.path)

from config import (  # noqa: E402
    EXTRACTION_PROMPT_VERSION,
    SCOPE_PROMPT_VERSION,
    VERIFIER_PROMPT_VERSION,
)
from extractor import EXTRACTION_PROMPT  # noqa: E402
from scope_classifier import SCOPE_PROMPT  # noqa: E402
from verifier import VERIFIER_PROMPT  # noqa: E402

REGISTRY = {
    "extraction": (EXTRACTION_PROMPT_VERSION, EXTRACTION_PROMPT),
    "scope": (SCOPE_PROMPT_VERSION, SCOPE_PROMPT),
    "verifier": (VERIFIER_PROMPT_VERSION, VERIFIER_PROMPT),
}

# Table 7 used these templates in a separate extractor evaluation.
def load_evaluation_prompt(filename: str) -> str:
    """Restore the original punctuation in the plain-text Table 7 templates."""
    template = Path(__file__).with_name(filename).read_text(encoding="utf-8")
    return template.replace(" -- ", " \N{EM DASH} ")


__all__ = ["load_evaluation_prompt", "REGISTRY", "EXTRACTION_PROMPT", "SCOPE_PROMPT", "VERIFIER_PROMPT",
           "EXTRACTION_PROMPT_VERSION", "SCOPE_PROMPT_VERSION", "VERIFIER_PROMPT_VERSION"]

if __name__ == "__main__":
    import hashlib
    for name, (version, text) in REGISTRY.items():
        sha = hashlib.sha256(text.encode()).hexdigest()[:16]
        print(f"{name:10s} version={version:20s} sha256={sha}  chars={len(text)}")
